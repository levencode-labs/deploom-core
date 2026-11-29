#!/usr/bin/env python3
"""Cross-platform process-tree supervision with bounded output capture.

Block Sigma closes a subtle lifetime gap: a successful parent process is not
proof that its descendants are gone.  Verification callers may release shared
filesystem leases only after the owned process tree is quiescent.
"""
from __future__ import annotations

import ctypes
import codecs
import dataclasses
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence

from verification_linux_owned_process import LinuxOwnedProcess, LinuxOwnedProcessError
from verification_observability import emit_observability_event
from windows_unc import prepare_unc_shell

ProgressCallback = Callable[[str], None]
OutputObserver = Callable[[str], None]


class ProcessSupervisionError(OSError):
    """Tree ownership/quiescence could not be proven."""


@dataclasses.dataclass(frozen=True)
class SupervisionMetadata:
    quality: str
    descendants_terminated: Optional[int] = 0
    descendants_remaining: int = 0
    quiescence_ms: int = 0
    captured_bytes: int = 0
    dropped_bytes: int = 0
    output_truncated: bool = False
    attach_before_execution: bool = False


class _BoundedOutput:
    """Bound stdout memory while retaining useful beginning and end context."""

    def __init__(self, max_bytes: int, observer: Optional[OutputObserver]) -> None:
        self.max_bytes = max(16 * 1024, int(max_bytes))
        self.head_limit = self.max_bytes // 3
        self.tail_limit = self.max_bytes - self.head_limit
        self.observer = observer
        self._head = bytearray()
        self._tail = bytearray()
        self._total = 0
        self._lock = threading.Lock()

    def feed(self, text: str) -> None:
        if not text:
            return
        if self.observer is not None:
            try:
                self.observer(text)
            except Exception:
                # Observability/classification callbacks must never own process
                # lifetime. Callers can independently fail closed on their data.
                pass
        data = text.encode("utf-8", errors="replace")
        with self._lock:
            self._total += len(data)
            if len(self._head) < self.head_limit:
                take = min(self.head_limit - len(self._head), len(data))
                self._head.extend(data[:take])
                data = data[take:]
            if data:
                self._tail.extend(data)
                if len(self._tail) > self.tail_limit:
                    del self._tail[: len(self._tail) - self.tail_limit]

    def render(self) -> tuple[str, int, int, bool]:
        with self._lock:
            head = bytes(self._head)
            tail = bytes(self._tail)
            total = int(self._total)
        kept = len(head) + len(tail)
        dropped = max(0, total - kept)
        if dropped:
            marker = (
                f"\n... [DepLoom output truncated; droppedBytes={dropped}] ...\n"
            ).encode("utf-8")
            payload = head + marker + tail
        else:
            payload = head + tail
        return payload.decode("utf-8", errors="replace"), total, dropped, bool(dropped)


class _JOBOBJECT_IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _JOBOBJECT_IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobProcessMemoryUsed", ctypes.c_size_t),
    ]


class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_longlong),
        ("TotalKernelTime", ctypes.c_longlong),
        ("ThisPeriodTotalUserTime", ctypes.c_longlong),
        ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    ]


class _WindowsJob:
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectBasicAccountingInformation = 1
    JobObjectExtendedLimitInformation = 9

    def __init__(self) -> None:
        self.handle = 0
        self.attached = False
        self.error = ""
        if os.name != "nt":
            return
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            self.error = f"CreateJobObjectW:{ctypes.get_last_error()}"
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            handle,
            self.JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            self.error = f"SetInformationJobObject:{ctypes.get_last_error()}"
            kernel32.CloseHandle(handle)
            return
        self.handle = int(ctypes.cast(handle, ctypes.c_void_p).value or 0)

    def attach(self, process: subprocess.Popen[str]) -> bool:
        if os.name != "nt" or not self.handle or process.pid <= 0:
            return False
        from ctypes import wintypes

        raw_process_handle = getattr(process, "_handle", None)
        if raw_process_handle is None:
            self.error = "Popen process handle unavailable"
            return False
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        ok = kernel32.AssignProcessToJobObject(
            wintypes.HANDLE(self.handle),
            wintypes.HANDLE(int(raw_process_handle)),
        )
        self.attached = bool(ok)
        if not self.attached:
            self.error = f"AssignProcessToJobObject:{ctypes.get_last_error()}"
        return self.attached

    def active_processes(self) -> int:
        if os.name != "nt" or not self.handle or not self.attached:
            raise ProcessSupervisionError("PROCESS_SUPERVISION_WINDOWS_JOB_UNAVAILABLE")
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPVOID,
        ]
        kernel32.QueryInformationJobObject.restype = wintypes.BOOL
        info = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        ok = kernel32.QueryInformationJobObject(
            wintypes.HANDLE(self.handle),
            self.JobObjectBasicAccountingInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
            None,
        )
        if not ok:
            raise ProcessSupervisionError(
                f"PROCESS_SUPERVISION_WINDOWS_QUERY_FAILED:{ctypes.get_last_error()}"
            )
        return int(info.ActiveProcesses)

    def terminate(self, exit_code: int = 1) -> bool:
        if os.name != "nt" or not self.handle or not self.attached:
            return False
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        return bool(
            kernel32.TerminateJobObject(
                wintypes.HANDLE(self.handle), wintypes.UINT(exit_code)
            )
        )

    def close(self) -> None:
        if os.name != "nt" or not self.handle:
            return
        from ctypes import wintypes

        handle, self.handle = self.handle, 0
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def _emit(progress: Optional[ProgressCallback], message: str) -> None:
    if progress is not None:
        progress(message)


def _enable_linux_subreaper() -> bool:
    if not (os.name == "posix" and os.path.isdir("/proc") and "linux" in os.uname().sysname.lower()):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_CHILD_SUBREAPER = 36
        return int(libc.prctl(36, 1, 0, 0, 0)) == 0
    except Exception:
        return False


_LINUX_SUBREAPER = _enable_linux_subreaper()


def _linux_token_processes(token: str) -> list[int]:
    marker = f"DEPLOOM_SUPERVISION_TOKEN={token}".encode("utf-8")
    result: list[int] = []
    if not _LINUX_SUBREAPER:
        return result
    try:
        names = os.listdir("/proc")
    except OSError as exc:
        raise ProcessSupervisionError(f"PROCESS_SUPERVISION_PROC_UNAVAILABLE:{exc}") from exc
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid():
            continue
        try:
            environ = Path(f"/proc/{pid}/environ").read_bytes()
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            continue
        if marker in environ.split(b"\0"):
            result.append(pid)
    return sorted(result)


def _stop_linux_token_process(pid: int, token: str) -> bool:
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ProcessSupervisionError("PROCESS_SUPERVISION_LINUX_PIDFD_UNAVAILABLE")
    marker = f"DEPLOOM_SUPERVISION_TOKEN={token}".encode("utf-8")
    pidfd = os.pidfd_open(pid)
    try:
        # Recheck after opening the descriptor so a stale /proc scan cannot
        # authorize a signal to a reused PID.
        environ = Path(f"/proc/{pid}/environ").read_bytes()
        if marker not in environ.split(b"\0"):
            return False
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        return True
    finally:
        os.close(pidfd)


def _pid_is_zombie(pid: int) -> bool:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    end = stat_text.rfind(")")
    fields = stat_text[end + 2 :].split() if end >= 0 else []
    return bool(fields and fields[0] == "Z")


def _posix_parent_exited(process: subprocess.Popen[str]) -> bool:
    """Observe exit while the current process still owns the group leader."""
    from verification_posix_wait import waitable_child_exited

    try:
        return waitable_child_exited(process.pid)
    except (ChildProcessError, ProcessLookupError) as exc:
        raise ProcessSupervisionError("PROCESS_SUPERVISION_POSIX_LEADER_REAPED") from exc
    except OSError as exc:
        raise ProcessSupervisionError("PROCESS_SUPERVISION_POSIX_LEADER_UNPROVEN") from exc


def _reap_linux_group_children(pgid: int) -> bool:
    """Reap adopted children in this run's private group. Return whether one is still alive."""
    # waitpid(-1) could steal another invocation's exit status in the shared server.
    if pgid <= 1:
        return False
    while True:
        try:
            pid, _ = os.waitpid(-pgid, os.WNOHANG)
        except ChildProcessError:
            return False
        if pid == 0:
            return True


def _resume_windows_process(process: subprocess.Popen[str]) -> None:
    """Resume a CREATE_SUSPENDED process only after Job Object association."""
    try:
        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        status = int(ntdll.NtResumeProcess(ctypes.c_void_p(int(process._handle))))
    except Exception as exc:
        raise ProcessSupervisionError(f"PROCESS_SUPERVISION_RESUME_FAILED: {exc}") from exc
    if status != 0:
        raise ProcessSupervisionError(
            f"PROCESS_SUPERVISION_RESUME_FAILED: NTSTATUS=0x{status & 0xffffffff:08x}"
        )


def _quiesce_owned_tree(
    process: subprocess.Popen[str],
    *,
    job: Optional[_WindowsJob],
    pgid: int,
    linux_token: str,
    progress: Optional[ProgressCallback],
    progress_label: str,
    hard_timeout_seconds: float = 12.0,
    posix_group_signals: int = 0,
) -> tuple[str, int, int, int]:
    """Terminate descendants and prove the strongest available quiescence."""
    started = time.monotonic()
    terminated = posix_group_signals

    if os.name == "nt":
        if job is None or not job.attached:
            raise ProcessSupervisionError(
                "PROCESS_SUPERVISION_UNAVAILABLE: Windows Job Object attach failed"
                + (f" ({job.error})" if job is not None and job.error else "")
            )
        active = job.active_processes()
        if active:
            if job.terminate(exit_code=1):
                terminated += max(0, active - (1 if process.poll() is None else 0))
            deadline = started + hard_timeout_seconds
            while time.monotonic() < deadline:
                active = job.active_processes()
                if active == 0:
                    break
                time.sleep(0.05)
            remaining = job.active_processes()
            if remaining:
                raise ProcessSupervisionError(
                    f"PROCESS_SUPERVISION_DESCENDANTS_REMAIN: {remaining} Windows Job process(es)"
                )
        quiescence_ms = int((time.monotonic() - started) * 1000)
        return "guaranteed-tree", terminated, 0, quiescence_ms

    if _LINUX_SUBREAPER:
        deadline = started + hard_timeout_seconds
        stable_empty = 0
        while time.monotonic() < deadline:
            owned = [pid for pid in _linux_token_processes(linux_token) if pid != process.pid]
            live = [pid for pid in owned if not _pid_is_zombie(pid)]
            group_pending = _reap_linux_group_children(pgid)
            if not live and not group_pending:
                stable_empty += 1
                if stable_empty >= 2:
                    break
                time.sleep(0.05)
                continue
            stable_empty = 0
            for pid in live:
                try:
                    terminated += _stop_linux_token_process(pid, linux_token)
                except (FileNotFoundError, ProcessLookupError):
                    pass
                except OSError as exc:
                    raise ProcessSupervisionError(
                        f"PROCESS_SUPERVISION_DESCENDANT_KILL_FAILED:{pid}:{exc}"
                    ) from exc
            time.sleep(0.05)
        remaining_pids = [
            pid for pid in _linux_token_processes(linux_token)
            if pid != process.pid and not _pid_is_zombie(pid)
        ]
        if remaining_pids:
            raise ProcessSupervisionError(
                "PROCESS_SUPERVISION_DESCENDANTS_REMAIN: "
                + ",".join(str(pid) for pid in remaining_pids[:16])
            )
        if _reap_linux_group_children(pgid):
            raise ProcessSupervisionError(
                f"PROCESS_SUPERVISION_DESCENDANTS_REMAIN: process group {pgid}"
            )
        quiescence_ms = int((time.monotonic() - started) * 1000)
        # /proc environment tokens are observable aids, not complete descendant
        # authority: descendants can scrub the token or become unreadable.
        return "best-effort", terminated, 0, quiescence_ms

    # Only the private group was signalled. Generic POSIX cannot prove closure
    # for descendants outside that group.
    quiescence_ms = int((time.monotonic() - started) * 1000)
    return "best-effort", terminated, 0, quiescence_ms


def _darwin_group_is_quiet(pgid: int) -> bool:
    """Distinguish a zombie-only group from a denied signal to a live group."""
    try:
        snapshot = subprocess.run(
            ["/bin/ps", "-A", "-o", "pgid=", "-o", "stat="],
            env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, encoding="ascii", timeout=1, check=True,
        )
        rows = [line.split() for line in snapshot.stdout.splitlines() if line.strip()]
        return bool(rows) and all(len(row) == 2 and row[0].isdigit() for row in rows) and all(
            int(group) != pgid or state.startswith("Z") for group, state in rows
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def terminate_process_tree(
    process: subprocess.Popen[str],
    *,
    job: Optional[_WindowsJob] = None,
    progress: Optional[ProgressCallback] = None,
    progress_label: str = "command",
) -> int:
    if os.name == "nt":
        if job is not None and job.attached and job.terminate():
            _emit(progress, f"{progress_label}: Windows Job Object termination requested; pid={process.pid}")
        elif process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        return 0

    if process.returncode is not None:
        raise ProcessSupervisionError("PROCESS_SUPERVISION_POSIX_LEADER_REAPED")
    parent_exited = _posix_parent_exited(process)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return 0
    except PermissionError as exc:
        if sys.platform == "darwin" and parent_exited and _darwin_group_is_quiet(process.pid):
            return 0
        raise ProcessSupervisionError("PROCESS_SUPERVISION_POSIX_GROUP_SIGNAL_FAILED") from exc
    except OSError as exc:
        raise ProcessSupervisionError("PROCESS_SUPERVISION_POSIX_GROUP_SIGNAL_FAILED") from exc
    return 1


def _trusted_guard_observation(guard,context,argv,launch_args,popen_kwargs,launch_environment):
    """Code-only host guard on final immutable Popen values; never a JSON API."""
    import hashlib,json,re
    from types import MappingProxyType
    def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    def hashed(value,n=64):return isinstance(value,str) and re.fullmatch('[0-9a-f]{'+str(n)+'}',value) is not None
    fields={'invocationId','operation','commandIndex','sealedCommandHash','profileDigest','argvDigest'}
    if (not callable(guard) or not isinstance(context,dict) or set(context)!=fields
            or not hashed(context['invocationId'],32) or not hashed(context['profileDigest'])
            or context['argvDigest']!=digest(list(argv)) or launch_environment is None):
        raise ProcessSupervisionError('TRUSTED_PRE_POPEN_CONTEXT_INVALID')
    install=context['operation']=='strict-frozen-install'
    if (context['operation'] not in {'strict-frozen-install','project-command'}
            or (install and (context['commandIndex'] is not None or context['sealedCommandHash'] is not None))
            or (not install and (type(context['commandIndex']) is not int or context['commandIndex']<1 or not hashed(context['sealedCommandHash'])))):
        raise ProcessSupervisionError('TRUSTED_PRE_POPEN_CONTEXT_INVALID')
    result_id=uuid.uuid4().hex
    native={'schemaVersion':1,'kind':'TRUSTED_PRE_POPEN_GUARD_V1',**context,
        'launchArgvDigest':digest(launch_args),'environmentDigest':launch_environment['environmentDigest'],
        'cwdDigest':launch_environment['cwdDigest'],'nativeProcessResultId':result_id}
    observation_hash=digest(native)
    event=MappingProxyType({**context,'actualArgv':launch_args if isinstance(launch_args,str) else tuple(launch_args),
        'actualCwd':popen_kwargs['cwd'],'actualEnv':popen_kwargs['env'],
        'nativeProcessResultId':result_id,'prePopenObservationHash':observation_hash})
    approval=guard(event)  # Exceptions prevent Popen. No launch transformations follow.
    if approval is None:return None
    if (not isinstance(approval,dict) or set(approval)!={'role','inputBindingHash'}
            or approval['role'] not in {'private','final'} or not hashed(approval['inputBindingHash'])):
        raise ProcessSupervisionError('TRUSTED_PRE_POPEN_APPROVAL_INVALID')
    return {**native,**approval,'prePopenObservationHash':observation_hash}


def has_guaranteed_tree_backend() -> bool:
    """Whether this platform has a backend that can prove owned-tree closure."""
    from verification_linux_pid_namespace import linux_pid_namespace_available
    return os.name == "nt" or linux_pid_namespace_available()


def run_supervised(
    argv: Sequence[str],
    cwd: Path,
    *,
    timeout_seconds: int,
    env: Optional[Mapping[str, str]] = None,
    base_env: Optional[Mapping[str, str]] = None,
    progress: Optional[ProgressCallback] = None,
    progress_label: str = "command",
    progress_interval_seconds: int = 15,
    output_observer: Optional[OutputObserver] = None,
    max_output_bytes: int = 1024 * 1024,
    expected_project_environment_digest: Optional[str] = None,
    trusted_pre_popen_guard=None,
    trusted_pre_popen_context=None,
    require_guaranteed_tree: bool = False,
) -> subprocess.CompletedProcess[str]:
    if trusted_pre_popen_guard is None and trusted_pre_popen_context is not None:
        raise ProcessSupervisionError("TRUSTED_PRE_POPEN_CONTEXT_WITHOUT_GUARD")
    merged_env = dict(base_env) if base_env is not None else os.environ.copy()
    if env:
        merged_env.update({str(k): str(v) for k, v in env.items()})
    argv, launch_cwd, merged_env = prepare_unc_shell(argv, cwd, merged_env)
    linux_token = uuid.uuid4().hex
    namespace = None
    linux_owner = None
    if require_guaranteed_tree and os.name != "nt":
        from verification_linux_pid_namespace import LinuxPidNamespace, LinuxPidNamespaceError, linux_pid_namespace_available
        if (not linux_pid_namespace_available() or trusted_pre_popen_guard is not None
                or expected_project_environment_digest is not None):
            raise ProcessSupervisionError("PROCESS_SUPERVISION_GUARANTEED_BACKEND_UNAVAILABLE")
        namespace = LinuxPidNamespace(argv, merged_env)
    elif sys.platform == "linux" and trusted_pre_popen_guard is None and expected_project_environment_digest is None:
        linux_owner = LinuxOwnedProcess(argv)
    elif _LINUX_SUBREAPER:
        merged_env["DEPLOOM_SUPERVISION_TOKEN"] = linux_token

    started = time.monotonic()
    popen_kwargs = dict(
        cwd=str(launch_cwd),
        env=merged_env,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        bufsize=1,
    )
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        popen_kwargs["creationflags"] = (
            int(subprocess.CREATE_NEW_PROCESS_GROUP)
            | int(getattr(subprocess, "CREATE_SUSPENDED", 0x00000004))
        )

    # cmd.exe parses its own shell syntax, not the CRT argv quoting used by
    # list2cmdline. Escaping inner quotes changes `node -e "process.exit(1)"`
    # into a JavaScript string literal and can turn a failing check into PASS.
    launch_args: str | list[str] = list(argv)
    if os.name == "nt" and len(argv) >= 3 and Path(argv[0]).name.lower() in {"cmd", "cmd.exe"} and str(argv[-2]).lower() == "/c":
        launch_args = subprocess.list2cmdline(list(argv[:-1])) + ' "' + str(argv[-1]) + '"'
    launch_environment=None
    if expected_project_environment_digest is not None:
        from types import MappingProxyType
        from project_execution_environment import (native_launch_environment_observation,ProjectExecutionEnvironmentError)
        # This exact immutable mapping is passed to Popen, after UNC/token adaptation.
        popen_kwargs['env']=MappingProxyType(dict(popen_kwargs['env']))
        try:launch_environment=native_launch_environment_observation(popen_kwargs['env'],launch_cwd,expected_project_environment_digest)
        except ProjectExecutionEnvironmentError as exc:raise ProcessSupervisionError(str(exc)) from exc
    guarded_spawn=None
    if trusted_pre_popen_guard is not None:
        guarded_spawn=_trusted_guard_observation(trusted_pre_popen_guard,trusted_pre_popen_context,
            argv,launch_args,popen_kwargs,launch_environment)
    capture = _BoundedOutput(max_output_bytes, output_observer)
    interval = max(1, int(progress_interval_seconds or 15))
    if timeout_seconds > 0:
        interval = min(interval, max(1, int(timeout_seconds)))
    process = None
    job = None
    pgid = 0
    reader_thread = None
    reader_started = False
    stop_reader = threading.Event() if sys.platform == "darwin" else None
    tree_closed = False
    linux_owner_finished = False

    def finish_linux_owner():
        nonlocal linux_owner_finished
        linux_owner_finished = True
        try:
            return linux_owner.finish(process, time.monotonic() + 5)
        except LinuxOwnedProcessError as exc:
            raise ProcessSupervisionError(str(exc)) from exc

    def reader() -> None:
        stream = process.stdout
        if stream is None:
            return
        try:
            # TextIO.read(size) can wait for size characters or EOF, hiding
            # small progress messages while a package manager is still running.
            buffer = getattr(stream, "buffer", None)
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            if stop_reader is not None:
                fd = stream.fileno()
                os.set_blocking(fd, False)
            while stop_reader is None or not stop_reader.is_set():
                if stop_reader is None:
                    raw = buffer.read1(64 * 1024) if buffer is not None else stream.read(64 * 1024)
                else:
                    try:
                        raw = os.read(fd, 64 * 1024)
                    except BlockingIOError:
                        stop_reader.wait(.05)
                        continue
                if not raw:
                    if buffer is not None:
                        capture.feed(decoder.decode(b"", final=True))
                    break
                chunk = decoder.decode(raw) if isinstance(raw, bytes) else raw
                capture.feed(chunk)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def drain_output() -> None:
        reader_thread.join(timeout=3.0)
        if reader_thread.is_alive():
            if stop_reader is not None:
                stop_reader.set()
                reader_thread.join(timeout=.1)
            raise ProcessSupervisionError("PROCESS_SUPERVISION_OUTPUT_REMAINS")

    next_progress = started + interval
    timed_out = False
    return_code = 0
    metadata: Optional[SupervisionMetadata] = None

    posix_group_signals = None

    def parent_exited():
        if os.name == "nt" or namespace is not None:
            return process.poll() is not None
        return _posix_parent_exited(process)

    def terminate_owned(*, report_progress=False):
        nonlocal posix_group_signals
        if namespace is not None:
            namespace.terminate()
        elif linux_owner is not None:
            linux_owner.terminate()
        elif posix_group_signals is None:
            if os.name != "nt":
                posix_group_signals = 0
            signals = terminate_process_tree(
                process, job=job, progress=progress if report_progress else None,
                progress_label=progress_label,
            )
            if os.name != "nt":
                posix_group_signals = signals

    try:
        if linux_owner is not None:
            try:
                process = subprocess.Popen(linux_owner.launch(popen_kwargs), **popen_kwargs)
                linux_owner.attach()
            except LinuxOwnedProcessError as exc:
                raise ProcessSupervisionError(str(exc)) from exc
        elif namespace is None:
            process = subprocess.Popen(launch_args, **popen_kwargs)
        else:
            try:
                process = subprocess.Popen(namespace.launch(popen_kwargs), **popen_kwargs)
                namespace.attach(process, started + (timeout_seconds if timeout_seconds > 0 else 5))
            except (OSError, LinuxPidNamespaceError) as exc:
                raise ProcessSupervisionError("PROCESS_SUPERVISION_LINUX_NAMESPACE_UNPROVEN") from exc

        # Historical minimal Popen doubles expose communicate but no wait/stdout.
        if not hasattr(process, "wait") or not hasattr(process, "stdout"):
            tree_closed = True
            stdout, _stderr = process.communicate(timeout=None if timeout_seconds == 0 else max(1, int(timeout_seconds)))
            completed = subprocess.CompletedProcess(
                list(argv), int(getattr(process, "returncode", 0) or 0),
                stdout=stdout or "", stderr=None,
            )
            setattr(completed, "supervision", SupervisionMetadata(quality="test-double"))
            setattr(completed, "captured_bytes", len((stdout or "").encode("utf-8", errors="replace")))
            setattr(completed, "dropped_bytes", 0)
            setattr(completed, "output_truncated", False)
            return completed

        if os.name == "nt":
            job = _WindowsJob()
            if not job.attach(process):
                raise ProcessSupervisionError(
                    "PROCESS_SUPERVISION_UNAVAILABLE: Windows Job Object attach failed"
                    + (f" ({job.error})" if job.error else "")
                )
            _resume_windows_process(process)
            backend = "windows-job-object; attachBeforeExecution=true"
        else:
            pgid = process.pid
            if namespace is not None:
                backend = "linux-pid-namespace; attachBeforeExecution=true"
            elif linux_owner is not None:
                backend = "linux-owned-subreaper"
            elif _LINUX_SUBREAPER:
                backend = "linux-subreaper-session"
            else:
                backend = "posix-process-group-best-effort"

        reader_thread = threading.Thread(
            target=reader,
            name=f"deploom-output-{process.pid}",
            daemon=True,
        )
        reader_thread.start()
        reader_started = True
        _emit(progress, f"{progress_label}: process supervisor={backend}; pid={process.pid}")
        while not parent_exited():
            now = time.monotonic()
            elapsed = now - started
            if timeout_seconds > 0 and elapsed >= timeout_seconds:
                timed_out = True
                _emit(
                    progress,
                    f"{progress_label}: HARD_TIMEOUT after {int(elapsed)}s; "
                    f"terminating owned process tree pid={process.pid}",
                )
                terminate_owned(report_progress=True)
                break
            if now >= next_progress:
                _emit(
                    progress,
                    f"{progress_label}: running; elapsed={int(elapsed)}s; "
                    f"hardTimeout={timeout_seconds}s; pid={process.pid}",
                )
                next_progress = now + interval
            time.sleep(0.05)

        if linux_owner is not None:
            closure_started = time.monotonic()
            return_code = finish_linux_owner()
            # The subreaper proves adoption and exit, while guarded proof
            # consumers still require the separate kernel-isolation backend.
            quality, killed, remaining = "best-effort", None, 0
            quiescence_ms = int((time.monotonic() - closure_started) * 1000)
        else:
            if namespace is None and os.name != "nt":
                terminate_owned()
            try:
                process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                terminate_owned()
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired as exc:
                    raise ProcessSupervisionError(
                        f"PROCESS_SUPERVISION_PARENT_REMAINS: pid={process.pid}"
                    ) from exc
            return_code = int(process.returncode or 0)

        if namespace is None and linux_owner is None:
            quality, killed, remaining, quiescence_ms = _quiesce_owned_tree(
                process, job=job, pgid=pgid, linux_token=linux_token,
                progress=progress, progress_label=progress_label,
                posix_group_signals=posix_group_signals or 0,
            )
        elif namespace is not None:
            closure_started = time.monotonic()
            if not namespace.closed(3):
                raise ProcessSupervisionError("PROCESS_SUPERVISION_LINUX_NAMESPACE_INIT_REMAINS")
            quality, killed, remaining = "guaranteed-tree", None, 0
            quiescence_ms = int((time.monotonic() - closure_started) * 1000)
        tree_closed = True
        drain_output()
        output, captured_bytes, dropped_bytes, truncated = capture.render()
        metadata = SupervisionMetadata(
            quality=quality,
            descendants_terminated=killed,
            descendants_remaining=remaining,
            quiescence_ms=quiescence_ms,
            captured_bytes=captured_bytes,
            dropped_bytes=dropped_bytes,
            output_truncated=truncated,
            attach_before_execution=(os.name == "nt" or namespace is not None or linux_owner is not None),
        )
        emit_observability_event(
            "process.supervision",
            quality=metadata.quality,
            attachBeforeExecution=metadata.attach_before_execution,
            descendantsKilled=metadata.descendants_terminated,
            descendantsRemaining=metadata.descendants_remaining,
        )
        if timed_out:
            exc = subprocess.TimeoutExpired(list(argv), timeout_seconds, output=output)
            setattr(exc, "supervision", metadata)
            if launch_environment is not None:setattr(exc, 'project_execution_environment', launch_environment)
            raise exc
        completed = subprocess.CompletedProcess(
            list(argv), return_code, stdout=output, stderr=None
        )
        setattr(completed, "supervision", metadata)
        if launch_environment is not None:setattr(completed, 'project_execution_environment', launch_environment)
        if guarded_spawn is not None:
            setattr(completed,'guarded_spawn_witness',{**guarded_spawn,'spawnStarted':True,'nativePid':process.pid})
        setattr(completed, "captured_bytes", captured_bytes)
        setattr(completed, "dropped_bytes", dropped_bytes)
        setattr(completed, "output_truncated", truncated)
        return completed
    finally:
        try:
            if namespace is not None:
                try:
                    if namespace.pidfd is not None and not tree_closed:
                        namespace.terminate()
                        if not namespace.closed(3):
                            raise ProcessSupervisionError("PROCESS_SUPERVISION_LINUX_NAMESPACE_INIT_REMAINS")
                finally:
                    namespace.cleanup(process)
            elif linux_owner is not None:
                if process is not None and not tree_closed and not linux_owner_finished:
                    finish_linux_owner()
            elif process is not None and not tree_closed:
                # Do not call a failed progress callback or signal a recycled POSIX group.
                try:
                    if process.returncode is None or (job is not None and job.attached):
                        terminate_owned()
                finally:
                    try:
                        process.wait(timeout=5.0)
                    except subprocess.TimeoutExpired as exc:
                        raise ProcessSupervisionError(
                            f"PROCESS_SUPERVISION_PARENT_REMAINS: pid={process.pid}"
                        ) from exc
                if os.name != "nt" or (job is not None and job.attached):
                    _quiesce_owned_tree(
                        process, job=job, pgid=pgid, linux_token=linux_token,
                        progress=None, progress_label=progress_label,
                        posix_group_signals=posix_group_signals or 0,
                    )
        finally:
            if linux_owner is not None:
                linux_owner.close()
            if job is not None:
                job.close()
            if process is not None and not tree_closed and process.stdout is not None:
                if reader_started:
                    drain_output()
                else:
                    process.stdout.close()
