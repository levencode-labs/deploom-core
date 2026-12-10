"""Nonpublishing Core wheel readback; execute with python -I outside checkout."""
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

wheel, source, output = map(Path, sys.argv[1:])
modules = [
    'dependency_live_roadmap_generator', 'lockfile_consistency',
    'registry_candidate_diagnostics', 'registry_request_context',
    'registry_transport_policy', 'transport_download', 'transport_response',
]
checks = []
with zipfile.ZipFile(wheel) as archive:
    for name in modules:
        imported = importlib.import_module(name)
        installed = Path(imported.__file__).resolve()
        assert installed.is_relative_to(Path(sys.prefix).resolve()), installed
        original = (source / (name + '.py')).read_bytes()
        assert original == archive.read(name + '.py') == installed.read_bytes(), name
        checks.append({'module': name, 'sha256': hashlib.sha256(original).hexdigest(), 'installedUnderVenv': True})
cli = subprocess.run([sys.executable, '-I', '-m', 'dependency_live_roadmap_generator', '--help'], capture_output=True, text=True)
assert cli.returncode == 0, cli.stderr
receipt = {
    'scope': 'LOCAL_NONPUBLISHING_CORE_WHEEL_READBACK',
    'sourceCommit': subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip(),
    'wheel': wheel.name, 'bytes': wheel.stat().st_size,
    'sha256': hashlib.sha256(wheel.read_bytes()).hexdigest(),
    'python': sys.version, 'isolatedPython': bool(sys.flags.isolated),
    'checks': checks, 'cliHelpExitCode': cli.returncode, 'status': 'PASS',
}
output.write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
