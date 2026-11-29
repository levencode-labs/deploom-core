"""Exercise progress failures with native, finite child processes."""

import os
import signal
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from verification_process_supervisor import run_supervised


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

                with patch("verification_process_supervisor.os.killpg", side_effect=signal_while_owned):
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
