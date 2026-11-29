"""Repeatable O02 work counts and wall/RSS measurements, using only local inputs."""
import argparse
from contextlib import ExitStack, closing
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dependency_live_roadmap_generator as roadmap
import osv_offline
import registry_candidate_diagnostics as diagnostics
import requests


NAME = "o02-benchmark"
REGISTRY = "https://registry.npmjs.org"
REPEATS, VERSIONS = 32, 1000
LAST = f"1.0.{VERSIONS - 1}"
CASES = ("metadata-cold", "metadata-warm", "public-warm", "prefetch-warm",
         "osv-plan", "osv-replay")


def peak_rss():
    if sys.platform != "win32":
        import resource
        count = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return count if sys.platform == "darwin" else 1024 * count

    class MemoryCounters(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD),
                    ("peak", ctypes.c_size_t), ("remaining", ctypes.c_size_t * 7)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    fn = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
    counters = MemoryCounters()
    counters.size = ctypes.sizeof(counters)
    if not fn(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.size):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.peak


def packument():
    versions = {}
    times = {}
    for number in range(VERSIONS):
        version = f"1.0.{number}"
        versions[version] = {
            "name": NAME, "version": version,
            "dist": {"tarball": f"{REGISTRY}/{NAME}/-/{NAME}-{version}.tgz",
                     "integrity": "sha512-example"},
            "engines": {"node": ">=18"}, "peerDependencies": {"peer": "^2.0.0"},
            "keywords": ["node", "dependency"], "repository": {"url": "https://example.invalid"},
        }
        times[version] = "2025-01-01T00:00:00.000Z"
    return json.dumps({"name": NAME, "versions": versions, "time": times,
                       "dist-tags": {"latest": LAST}}, separators=(",", ":")).encode()


def create_edition(root):
    digest = "a" * 64
    db = root / (digest + ".sqlite")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE advisory(name, id, severity, versions, ranges)")
        conn.execute("CREATE INDEX advisory_name ON advisory(name)")
        conn.executemany("INSERT INTO advisory VALUES(?,?,?,?,?)",
                         [(NAME, f"TEST-{index}", "HIGH", json.dumps([f"1.0.{index}"]), "[]")
                          for index in range(REPEATS)])
        conn.commit()
    raw = db.read_bytes()
    (root / "active.json").write_text(json.dumps({
        "schema": 1, "ecosystem": "npm", "sha256": digest, "unpacked": len(raw),
        "published": int(time.time()), "databaseSha256": hashlib.sha256(raw).hexdigest(),
    }), encoding="utf-8")
    return db, hashlib.sha256(raw).hexdigest()


def run_case(case):
    counts = dict(shapeValidations=0, registryResponses=0, packumentParses=0, sqliteOpens=0,
                  manifestParses=0, osvRowParses=0, diskPackumentReads=0, publicCopyParses=0, externalNetwork=0)
    packument_bytes = packument()
    original_validate = diagnostics.registry_packument_error
    original_open = sqlite3.connect
    original_loads = json.loads

    def validate(*args, **kwargs):
        counts["shapeValidations"] += 1
        return original_validate(*args, **kwargs)

    def connect(*args, **kwargs):
        counts["sqliteOpens"] += 1
        return original_open(*args, **kwargs)

    def loads(*args, **kwargs):
        caller = sys._getframe(1).f_code.co_name
        name = {"_bounded_json": "packumentParses", "load_packument": "diskPackumentReads",
                "open_edition": "manifestParses", "_run_manifest": "manifestParses",
                "_assess_connection": "osvRowParses", "_read_records": "osvRowParses",
                "<listcomp>": "osvRowParses", "mutable_copy": "publicCopyParses"}.get(caller)
        if name:
            counts[name] += 1
        return original_loads(*args, **kwargs)

    def get(session, url, **kwargs):
        assert url == f"{REGISTRY}/{NAME}"
        counts["registryResponses"] += 1
        response = requests.Response()
        response.status_code = 200
        response.url = url
        response._content = packument_bytes
        response._content_consumed = True
        response.request = session.prepare_request(requests.Request("GET", url))
        return response

    def deny_network(*args, **kwargs):
        counts["externalNetwork"] += 1
        raise AssertionError("The O02 benchmark must be local")

    with tempfile.TemporaryDirectory() as directory, ExitStack() as resources:
        root = Path(directory)
        db, digest = create_edition(root) if case.startswith("osv-") else (None, hashlib.sha256(packument_bytes).hexdigest())
        resources.enter_context(patch.object(requests.Session, "send", deny_network))
        resources.enter_context(patch.object(requests.Session, "get", get))
        client = roadmap.LiveDataClient(REGISTRY, timeout=3, batch_size=16, sleep_sec=0, use_system_proxy=False)
        resources.callback(client.session.close)
        if case.endswith("-warm"):
            client.fetch_npm_metadata(NAME)
            counts["registryResponses"] = 0
        resources.enter_context(patch.object(diagnostics, "registry_packument_error", validate))
        if hasattr(roadmap, "registry_packument_error"):
            resources.enter_context(patch.object(roadmap, "registry_packument_error", validate))
        resources.enter_context(patch.object(sqlite3, "connect", connect))
        resources.enter_context(patch.object(json, "loads", loads))
        start = time.perf_counter_ns()
        if case == "osv-plan":
            with osv_offline.open_edition(root) as edition:
                for index in range(REPEATS):
                    version = f"1.0.{index}"
                    pair = osv_offline.assess(root, NAME, [version], edition=edition)[version]
                    assert pair.findings == {f"TEST-{index}": "high"} and not pair.reason
        elif case == "osv-replay":
            for index in range(REPEATS):
                version = f"1.0.{index}"
                pair = osv_offline.assess_database(db, NAME, [version])[version]
                assert pair.findings == {f"TEST-{index}": "high"} and not pair.reason
        elif case == "prefetch-warm":
            for _ in range(REPEATS):
                assert roadmap._prefetch_registry_metadata(client, [(NAME, "direct", "1.0.0")]) == {}
        else:
            for _ in range(REPEATS):
                if case == "metadata-cold":
                    client.npm_cache.clear()
                value = (client.fetch_npm_metadata(NAME) if case == "public-warm"
                         else client._fetch_npm_metadata_result(NAME)[0])
                assert value["versions"][LAST]["version"] == LAST
        wall_ms = (time.perf_counter_ns() - start) / 1_000_000
        assert not counts["externalNetwork"]
        return {"case": case, "inputSha256": digest, "wallMs": wall_ms, "peakRssBytes": peak_rss(), **counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.case:
        print(json.dumps(run_case(args.case)))
        return
    grouped = {}
    for case in CASES:
        samples = [json.loads(subprocess.check_output([sys.executable, "-B", __file__, "--case", case],
                                                     text=True, timeout=90))
                   for _ in range(args.trials)]
        first = {key: val for key, val in samples[0].items() if key not in {"wallMs", "peakRssBytes"}}
        assert all(all(sample[key] == val for key, val in first.items()) for sample in samples)
        grouped[case] = {**first, "wallMsMedian": statistics.median(s["wallMs"] for s in samples),
                         "peakRssBytesMedian": statistics.median(s["peakRssBytes"] for s in samples),
                         "samples": [{"wallMs": s["wallMs"], "peakRssBytes": s["peakRssBytes"]} for s in samples]}
    result = {"revision": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
              "python": sys.version, "operations": REPEATS, "packumentVersions": VERSIONS,
              "trials": args.trials, "results": grouped}
    receipt = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(receipt + "\n", encoding="utf-8")
    print(receipt)


if __name__ == "__main__":
    main()
