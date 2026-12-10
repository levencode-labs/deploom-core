"""Run the fixed P3-B contract subset against one source tree."""
import json
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import unittest

root = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(root), str(root / 'tests')]
os.chdir(root)
patterns = [
    'test_registry*.py', 'test_plan_registry*.py',
    'test_workspace_registry*.py', 'test_public_evidence_policy.py',
    'test_draft_supervisor_deadline.py', 'test_transport_boundaries.py',
]
files = sorted({p for pattern in patterns for p in (root / 'tests').glob(pattern)})
from run_tool_tests import load_files
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2).run(load_files(files))
receipt = {
    'sourceCommit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'sourceTree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], text=True).strip(),
    'workingTreeChanges': subprocess.check_output(['git', 'status', '--porcelain'], text=True).splitlines(),
    'productFileSha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.glob('*.py'))},
    'python': sys.version, 'platform': platform.platform(), 'machine': platform.machine(),
    'files': [p.relative_to(root).as_posix() for p in files],
    'testsRun': result.testsRun, 'failures': len(result.failures),
    'errors': len(result.errors), 'skipped': len(result.skipped),
    'seconds': time.monotonic() - started,
    'status': 'PASS' if result.wasSuccessful() else 'FAIL',
}
Path(sys.argv[2]).write_text(json.dumps(receipt, indent=2) + '\n')
raise SystemExit(0 if result.wasSuccessful() else 1)
