"""Exercise progress failures with native, finite child processes."""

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
