"""winproc.py - Enumerasi & kill proses Windows tanpa NtQuerySystemInformation."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Iterator

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
MAX_PATH_LONG = 32768
TH32CS_SNAPPROCESS = 0x00000002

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


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_kernel32.Process32FirstW.argtypes = (
    wintypes.HANDLE,
    ctypes.POINTER(PROCESSENTRY32W),
)
_kernel32.Process32FirstW.restype = wintypes.BOOL
_kernel32.Process32NextW.argtypes = (
    wintypes.HANDLE,
    ctypes.POINTER(PROCESSENTRY32W),
)
_kernel32.Process32NextW.restype = wintypes.BOOL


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


def iter_snapshot() -> Iterator[tuple[int, int, str]]:
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not _kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            return
        while True:
            yield entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile
            if not _kernel32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        _kernel32.CloseHandle(snap)


def children_of(ppid: int, name: str) -> list[int]:
    target = name.casefold()
    return [
        pid
        for pid, parent, exe in iter_snapshot()
        if parent == ppid and exe.casefold() == target
    ]
