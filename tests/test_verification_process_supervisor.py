"""Exercise progress failures with native, finite child processes."""

import os
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from verification_process_supervisor import (
    ProcessSupervisionError, run_supervised, terminate_process_tree,
)


class ProgressFailureTests(unittest.TestCase):
    def test_progress_failure_reaps_child_and_closes_output(self):
        for marker, timeout in (
            ("process supervisor=", 5),
            ("running; elapsed=", 5),
            ("HARD_TIMEOUT", 1),
        ):
            with self.subTest(marker=marker):
                started = subprocess.Popen
                processes = []
                failure = BrokenPipeError(marker)

                def spawn(*args, **kwargs):
                    process = started(*args, **kwargs)
                    processes.append(process)
                    return process

                def progress(message):
                    if marker in message:
                        raise failure

                with patch("verification_process_supervisor.subprocess.Popen", side_effect=spawn):
                    try:
                        with self.assertRaises(BrokenPipeError) as caught:
                            run_supervised(
                                [sys.executable, "-c", "import time; time.sleep(8)"],
                                Path.cwd(),
                                timeout_seconds=timeout,
                                progress=progress,
                                progress_interval_seconds=1,
                            )
                        self.assertIs(caught.exception, failure)
                        self.assertEqual(len(processes), 1)
                        self.assertIsNotNone(processes[0].returncode)
                        self.assertTrue(processes[0].stdout.closed)
                    finally:
                        for process in processes:
                            if process.poll() is None:
                                process.kill()
                                process.wait(timeout=3)
                            process.stdout.close()

    def test_lost_process_identity_never_signals_group(self):
        proc = Mock(pid=42, returncode=None)
        for error in (ProcessLookupError, ChildProcessError):
            with self.subTest(error=error), \
                 patch("verification_process_supervisor.os.name", "posix"), \
                 patch("verification_posix_wait.waitable_child_exited", side_effect=error), \
                 patch("verification_process_supervisor.os.killpg", create=True) as kill:
                with self.assertRaisesRegex(ProcessSupervisionError, "PROCESS_SUPERVISION_POSIX_LEADER_REAPED"):
                    terminate_process_tree(proc)
                kill.assert_not_called()

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "waitid"), "requires waitid")
    def test_posix_cleanup_signals_only_before_reaping_the_group_leader(self):
        killpg = os.killpg
        for code, timeout, expected_exit in (
            ("print('normal completion')", 5, True),
            ("import time; time.sleep(8)", 1, False),
        ):
            with self.subTest(expected_exit=expected_exit):
                observed = []

                def signal_while_owned(pgid, sig):
                    status = os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    observed.append((pgid, sig, status is not None))
                    return killpg(pgid, sig)

                direct_profile = "posix-direct-profile" if sys.platform == "linux" else sys.platform
                with patch("verification_process_supervisor.sys.platform", direct_profile), \
                     patch("verification_process_supervisor.os.killpg", side_effect=signal_while_owned):
                    argv = [sys.executable, "-c", code]
                    if expected_exit:
                        completed = run_supervised(argv, Path.cwd(), timeout_seconds=timeout)
                        self.assertEqual(completed.returncode, 0)
                        self.assertIn("normal completion", completed.stdout)
                    else:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            run_supervised(argv, Path.cwd(), timeout_seconds=timeout)
                self.assertEqual(len(observed), 1)
                pid, sent, had_exited = observed[0]
                self.assertEqual(sent, signal.SIGKILL)
                self.assertEqual(had_exited, expected_exit)
                with self.assertRaises(ChildProcessError):
                    os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "requires Linux pidfds")
    def test_owned_subreaper_cleans_independent_session_on_exit_and_callback_failure(self):
        child_code = "import time; time.sleep(8)"
        parent_code = """
import os, subprocess, sys, time
from pathlib import Path
ready = Path(sys.argv[1])
child = subprocess.Popen([sys.executable, '-c', sys.argv[2]], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pending = ready.with_suffix('.tmp')
pending.write_text(f'{os.getpid()} {child.pid}')
pending.replace(ready)
deadline = time.monotonic() + 6
while not ready.with_suffix('.exit').exists() and time.monotonic() < deadline:
    time.sleep(.01)
print('worker complete')
"""
        for fail_callback in (False, True):
            with self.subTest(fail_callback=fail_callback), tempfile.TemporaryDirectory() as raw:
                ready = Path(raw) / "child.pid"
                pidfd = None

                def on_progress(message):
                    nonlocal pidfd
                    if "process supervisor=" not in message:
                        return
                    deadline = time.monotonic() + 5
                    while not ready.is_file():
                        self.assertLess(time.monotonic(), deadline, "child fixture failed to start")
                        time.sleep(.01)
                    parent, child = (int(value) for value in ready.read_text().split())
                    pidfd = os.pidfd_open(child)
                    watcher = select.poll()
                    watcher.register(pidfd, select.POLLIN)
                    self.assertFalse(watcher.poll(0))
                    self.assertEqual(os.getsid(child), child)
                    self.assertNotEqual(os.getsid(parent), child)
                    if fail_callback:
                        raise BrokenPipeError("fixture first progress")
                    ready.with_suffix(".exit").touch()

                argv = [sys.executable, "-c", parent_code, str(ready), child_code]
                with subprocess.Popen([sys.executable, "-c", child_code]) as control:
                    try:
                        if fail_callback:
                            with self.assertRaisesRegex(BrokenPipeError, "fixture first progress"):
                                run_supervised(argv, Path(raw), timeout_seconds=8, progress=on_progress)
                        else:
                            result = run_supervised(argv, Path(raw), timeout_seconds=8, progress=on_progress)
                            self.assertEqual(result.returncode, 0)
                            self.assertIn("worker complete", result.stdout)
                            self.assertTrue(result.supervision.attach_before_execution)
                        self.assertIsNotNone(pidfd)
                        watcher = select.poll()
                        watcher.register(pidfd, select.POLLIN)
                        self.assertTrue(watcher.poll(0))
                        self.assertIsNone(control.poll(), "unrelated child must stay alive")
                    finally:
                        if pidfd is not None:
                            try:
                                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            os.close(pidfd)
                        control.kill()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux subreaper")
    def test_owned_subreaper_preserves_target_environment(self):
        environment = {"LANG": "C", "OWNERSHIP_TEST": "preserved"}
        result = run_supervised(
            ["/usr/bin/env"], Path.cwd(), timeout_seconds=5, base_env=environment,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(set(result.stdout.splitlines()), {"LANG=C", "OWNERSHIP_TEST=preserved"})

    @unittest.skipUnless(sys.platform == "darwin", "requires native macOS")
    def test_live_inherited_output_causes_bounded_refusal_and_closes_reader(self):
        child = """
from pathlib import Path
import sys, time
root = Path(sys.argv[1])
(root / "ready").touch()
deadline = time.monotonic() + 8
while not (root / "stop").exists() and time.monotonic() < deadline:
    time.sleep(.01)
(root / "done").touch()
"""
        parent = """
from pathlib import Path
import subprocess, sys, time
root = Path(sys.argv[1])
subprocess.Popen([sys.executable, "-c", sys.argv[2], str(root)], start_new_session=True)
deadline = time.monotonic() + 5
while not (root / "ready").exists() and time.monotonic() < deadline:
    time.sleep(.01)
assert (root / "ready").exists()
"""
        spawn = subprocess.Popen
        roots = []

        def track_root(argv, **kwargs):
            process = spawn(argv, **kwargs)
            if argv[0] == sys.executable:
                roots.append(process)
            return process

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            try:
                started = time.monotonic()
                with patch("verification_process_supervisor.subprocess.Popen", side_effect=track_root):
                    with self.assertRaisesRegex(ProcessSupervisionError, "PROCESS_SUPERVISION_OUTPUT_REMAINS"):
                        run_supervised(
                            [sys.executable, "-c", parent, str(root), child], root, timeout_seconds=8,
                        )
                self.assertLess(time.monotonic() - started, 7)
                self.assertEqual(len(roots), 1)
                self.assertEqual(roots[0].returncode, 0)
                self.assertTrue(roots[0].stdout.closed)
                self.assertFalse((root / "done").exists(), "fixture was still holding the inherited pipe")
            finally:
                (root / "stop").touch()
                deadline = time.monotonic() + 2
                while (root / "ready").exists() and not (root / "done").exists() and time.monotonic() < deadline:
                    time.sleep(.01)
