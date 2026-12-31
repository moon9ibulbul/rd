"""winproc.py - Enumerasi & kill proses Windows tanpa NtQuerySystemInformation.

psutil.Process.name()/exe() di Windows memakai
NtQuerySystemInformation(SystemProcessIdInformation), yang gagal dengan
[WinError 87] pada sebagian build Windows / proses terproteksi, dan
process_iter(attrs) tidak menelan OSError tersebut.

Modul ini memakai EnumProcesses + QueryFullProcessImageNameW.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Iterator

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
MAX_PATH_LONG = 32768

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)

_kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.QueryFullProcessImageNameW.argtypes = (
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
)
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_kernel32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
_kernel32.TerminateProcess.restype = wintypes.BOOL
_kernel32.GetExitCodeProcess.argtypes = (
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.DWORD),
)
_kernel32.GetExitCodeProcess.restype = wintypes.BOOL
_kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
_kernel32.WaitForSingleObject.restype = wintypes.DWORD
_psapi.EnumProcesses.argtypes = (
    ctypes.POINTER(wintypes.DWORD),
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
)
_psapi.EnumProcesses.restype = wintypes.BOOL


def _enum_pids() -> list[int]:
    capacity = 1024
    while True:
        buf = (wintypes.DWORD * capacity)()
        needed = wintypes.DWORD()
        if not _psapi.EnumProcesses(buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            return []
        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        if count < capacity or capacity >= 65536:
            return [buf[i] for i in range(count)]
        capacity *= 2


def _image_path(pid: int) -> str | None:
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(MAX_PATH_LONG)
        buf = ctypes.create_unicode_buffer(size.value)
        if not _kernel32.QueryFullProcessImageNameW(
            handle, 0, buf, ctypes.byref(size)
        ):
            return None
        return buf.value
    finally:
        _kernel32.CloseHandle(handle)


def iter_processes() -> Iterator[tuple[int, str]]:
    """Yield (pid, nama exe) untuk setiap proses yang bisa dibuka."""
    for pid in _enum_pids():
        if pid == 0:
            continue
        path = _image_path(pid)
        if not path:
            continue
        name = path.rsplit("\\", 1)[-1]
        if name:
            yield pid, name


def pids_by_name(name: str) -> list[int]:
    target = name.casefold()
    return [pid for pid, exe in iter_processes() if exe.casefold() == target]


def is_running(name: str) -> bool:
    target = name.casefold()
    return any(exe.casefold() == target for _pid, exe in iter_processes())


def is_alive(pid: int) -> bool:
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        _kernel32.CloseHandle(handle)


def terminate(pid: int, wait: float = 2.0) -> bool:
    handle = _kernel32.OpenProcess(
        PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        False,
        pid,
    )
    if not handle:
        return False
    try:
        if not _kernel32.TerminateProcess(handle, 1):
            return False
        _kernel32.WaitForSingleObject(handle, int(wait * 1000))
        return True
    finally:
        _kernel32.CloseHandle(handle)


def terminate_all(name: str, wait: float = 2.0) -> list[int]:
    killed: list[int] = []
    for pid in pids_by_name(name):
        if terminate(pid, wait):
            killed.append(pid)
    return killed
