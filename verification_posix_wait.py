"""Observe a POSIX child without reaping its process-group leader."""

import ctypes
import errno
from functools import cache
import os
import sys


class _DarwinSignalValue(ctypes.Union):
    _fields_ = [("integer", ctypes.c_int), ("pointer", ctypes.c_void_p)]


class _DarwinSignalInfo(ctypes.Structure):
    # Darwin siginfo_t from XNU bsd/sys/signal.h.
    _fields_ = [
        ("signo", ctypes.c_int), ("error", ctypes.c_int), ("code", ctypes.c_int),
        ("pid", ctypes.c_int), ("uid", ctypes.c_uint), ("status", ctypes.c_int),
        ("address", ctypes.c_void_p), ("value", _DarwinSignalValue),
        ("band", ctypes.c_long), ("reserved", ctypes.c_ulong * 7),
    ]


@cache
def _darwin_waitid():
    waitid = ctypes.CDLL(None, use_errno=True).waitid
    waitid.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_DarwinSignalInfo), ctypes.c_int]
    waitid.restype = ctypes.c_int
    return waitid


def waitable_child_exited(pid: int) -> bool:
    if hasattr(os, "waitid"):
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    if sys.platform != "darwin":
        raise OSError(errno.ENOTSUP, "waitable child observation unavailable")
    # CPython 3.12 does not expose the Darwin syscall. Its documented flags
    # and id type are defined by XNU bsd/sys/wait.h.
    p_pid, w_exited, w_nowait = 1, 0x4, 0x20
    info = _DarwinSignalInfo()
    if _darwin_waitid()(p_pid, pid, ctypes.byref(info), w_exited | os.WNOHANG | w_nowait) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    if info.pid not in (0, pid):
        raise ChildProcessError("waitid identified a different child")
    return info.pid == pid
