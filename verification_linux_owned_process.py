"""Per-invocation Linux subreaper and bounded cleanup receipt."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import time


_RECEIPT = struct.Struct("!ci")
_LAUNCHER_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
_EXITED = os.WEXITED if hasattr(os, "WEXITED") else 0


class LinuxOwnedProcessError(RuntimeError):
    pass


def _children_file():
    pid = os.getpid()
    return Path(f"/proc/self/task/{pid}/children")


def _verify_backend():
    if not all((hasattr(os, "pidfd_open"), hasattr(os, "P_PIDFD"),
                hasattr(signal, "pidfd_send_signal"))):
        raise LinuxOwnedProcessError("PROCESS_TREE_OWNERSHIP_UNAVAILABLE")
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    _children_file().read_text()
    pidfd = os.pidfd_open(os.getpid())
    try:
        try:
            os.waitid(os.P_PIDFD, pidfd, _EXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            pass  # A process is never its own child.
    finally:
        os.close(pidfd)
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise LinuxOwnedProcessError("PROCESS_TREE_OWNERSHIP_UNAVAILABLE")


def _stop_child(pid):
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        return False
    try:
        try:
            status = os.waitid(os.P_PIDFD, pidfd, _EXITED | os.WNOHANG | os.WNOWAIT)
            if status is None:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                return True
        except (ChildProcessError, ProcessLookupError):
            pass
        return False
    finally:
        os.close(pidfd)


def _reap_adopted(deadline):
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)  # This helper owns every child it can wait for.
        except ChildProcessError:
            return
        if time.monotonic() >= deadline:
            raise LinuxOwnedProcessError("PROCESS_TREE_STOP_UNCONFIRMED")
        if pid:
            continue
        for child in _children_file().read_text().split():
            _stop_child(int(child))
        time.sleep(.01)


def _run(control, receipt, launch):
    try:
        _verify_backend()
    except (OSError, LinuxOwnedProcessError):
        os.write(receipt, _RECEIPT.pack(b"U", 0))
        return
    watcher = select.poll()
    watcher.register(control, select.POLLIN | select.POLLHUP)
    if watcher.poll(0):
        os.write(receipt, _RECEIPT.pack(b"R", -signal.SIGKILL))
        return
    with os.fdopen(launch, encoding="utf-8") as configuration:
        argv, environment = json.load(configuration)
    try:
        child = subprocess.Popen(argv, env=environment, close_fds=True)
    except OSError as exc:
        os.write(receipt, _RECEIPT.pack(b"E", exc.errno or 1))
        return
    try:
        while child.poll() is None and not watcher.poll(25):
            pass
        deadline = time.monotonic() + 4
        if child.returncode is None:
            _stop_child(child.pid)
            child.wait(timeout=max(0, deadline - time.monotonic()))
        _reap_adopted(deadline)
        os.write(receipt, _RECEIPT.pack(b"R", child.returncode))
    except (OSError, subprocess.TimeoutExpired, LinuxOwnedProcessError):
        os.write(receipt, _RECEIPT.pack(b"C", 0))


class LinuxOwnedProcess:
    """Keep the subreaper alive through cleanup and require its success receipt."""

    def __init__(self, argv):
        self.argv = tuple(argv)
        self.control_read = self.control_write = None
        self.receipt_read = self.receipt_write = None
        self.launch_fd = None

    def launch(self, options):
        self.control_read, self.control_write = os.pipe()
        self.receipt_read, self.receipt_write = os.pipe()
        os.set_blocking(self.receipt_read, False)
        try:
            self.launch_fd = os.memfd_create("deploom-process-launch", os.MFD_CLOEXEC)
        except (AttributeError, OSError) as exc:
            raise LinuxOwnedProcessError("PROCESS_TREE_OWNERSHIP_UNAVAILABLE") from exc
        # Start the supervisor with a fixed environment. Apply the caller's
        # exact environment only to the command after ownership is set up.
        with os.fdopen(os.dup(self.launch_fd), "w", encoding="utf-8") as configuration:
            json.dump([self.argv, dict(options["env"])], configuration)
        os.lseek(self.launch_fd, 0, os.SEEK_SET)
        options["env"] = _LAUNCHER_ENV
        options["pass_fds"] = (self.control_read, self.receipt_write, self.launch_fd)
        return [
            sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
            str(self.control_read), str(self.receipt_write), str(self.launch_fd),
        ]

    def attach(self):
        self._close("control_read")
        self._close("receipt_write")
        self._close("launch_fd")

    def terminate(self):
        self._close("control_write")

    def finish(self, process, deadline):
        self.terminate()
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            # The helper can still hold descendants. Leave its bounded cleanup running.
            raise LinuxOwnedProcessError("PROCESS_TREE_STOP_UNCONFIRMED") from exc
        try:
            data = os.read(self.receipt_read, _RECEIPT.size)
        except BlockingIOError as exc:
            raise LinuxOwnedProcessError("PROCESS_TREE_STOP_UNCONFIRMED") from exc
        if process.returncode or len(data) != _RECEIPT.size:
            raise LinuxOwnedProcessError("PROCESS_TREE_STOP_UNCONFIRMED")
        kind, result = _RECEIPT.unpack(data)
        if kind == b"R":
            return result
        if kind == b"E":
            raise OSError(result, os.strerror(result), self.argv[0])
        if kind == b"U":
            raise LinuxOwnedProcessError("PROCESS_TREE_OWNERSHIP_UNAVAILABLE")
        raise LinuxOwnedProcessError("PROCESS_TREE_STOP_UNCONFIRMED")

    def _close(self, name):
        fd = getattr(self, name)
        if fd is not None:
            setattr(self, name, None)
            os.close(fd)

    def close(self):
        for name in ("control_read", "control_write", "receipt_read", "receipt_write", "launch_fd"):
            self._close(name)


if __name__ == "__main__":
    _run(*map(int, sys.argv[1:]))
