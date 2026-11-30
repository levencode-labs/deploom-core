"""Exercise native HTTPS metadata and cookie adoption through a local CONNECT."""
from __future__ import annotations

import json
import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import dependency_live_roadmap_generator as core


REGISTRY = "https://registry.npmjs.org"
FIXTURE_HOST = "registry.npmjs.org:443"
CHALK_VERSIONS = ("4.1.2", "5.3.0", "5.6.2", "6.0.0", "6.0.1")


def _fixture_tls(root):
    openssl = shutil.which("openssl")
    if openssl is None and os.name == "nt":
        git = shutil.which("git")
        bundled = Path(git).resolve().parents[1] / "usr" / "bin" / "openssl.exe" if git else None
        if bundled and bundled.is_file():
            openssl = str(bundled)
    if openssl is None:
        raise unittest.SkipTest("native TLS fixture requires OpenSSL (system or bundled with Git for Windows)")
    config = root / "fixture.cnf"
    config.write_text(
        "[req]\nprompt = no\ndistinguished_name = subject\nx509_extensions = extensions\n"
        "[subject]\nCN = registry.npmjs.org\n[extensions]\nsubjectAltName = DNS:registry.npmjs.org\n"
        "basicConstraints = critical,CA:TRUE\n", encoding="ascii",
    )
    cert = root / "public-fixture.pem"
    key = root / "fixture-key.pem"
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", str(config),
        "-keyout", str(key), "-out", str(cert),
    ], capture_output=True, check=True, timeout=15)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return cert, context


class _FixtureRegistry(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        package = self.path.removeprefix("/")
        versions = {"chalk": CHALK_VERSIONS, "is-number": ("7.0.0",)}.get(package)
        if versions is None:
            self.send_error(404)
            return
        self.server.requests.append((package, "Cookie" in self.headers))
        packument = {
            "name": package,
            "dist-tags": {"latest": versions[-1]},
            "versions": {v: {"name": package, "version": v, "dist": {
                "tarball": f"{REGISTRY}/{package}/-/{package}-{v}.tgz",
            }} for v in versions},
            "time": {v: "2020-01-01T00:00:00Z" if v == "4.1.2" else "2026-10-02T00:00:00Z" for v in versions},
        }
        body = json.dumps(packument).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300")
        if package == "chalk" and self.server.cookie_path is not None:
            self.send_header("Set-Cookie", f"synthetic-edge=stable; Secure; Path={self.server.cookie_path}")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _LocalConnect(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        request = self.rfile.readline(4096).split()
        if len(request) < 3 or request[0:2] != [b"CONNECT", FIXTURE_HOST.encode("ascii")]:
            self.connection.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        while self.rfile.readline(4096).strip():
            pass
        with socket.create_connection(("127.0.0.1", self.server.upstream_port), timeout=5) as upstream:
            self.server.destinations.append(FIXTURE_HOST)
            self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sockets = [self.connection, upstream]
            try:
                while readable := select.select(sockets, [], [], 5)[0]:
                    for stream in readable:
                        data = stream.recv(65536)
                        if not data:
                            return
                        (upstream if stream is self.connection else self.connection).sendall(data)
            except OSError:
                pass


class _LocalProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True


class PlanRegistryNativeProxyTests(unittest.TestCase):
    def test_public_response_cookie_stays_in_its_actual_tls_request(self):
        old_version, pinned = "4.1.2", "5.3.0"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, tls = _fixture_tls(root)
            manifest = {"name": "fixture", "version": "1.0.0", "dependencies": {
                "chalk": old_version, "is-number": "7.0.0",
            }}
            (root / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
            lockfile = root / "package-lock.json"
            lockfile.write_text(json.dumps({
                "name": "fixture", "lockfileVersion": 3, "packages": {
                    "": manifest, "node_modules/chalk": {"version": old_version},
                    "node_modules/is-number": {"version": "7.0.0"},
                },
            }), encoding="utf-8")
            project = core.ProjectSpec("fixture", root)
            project.lockfile_state = {"manager": "npm", "lockfile": str(lockfile)}
            with (ThreadingHTTPServer(("127.0.0.1", 0), _FixtureRegistry) as registry,
                  _LocalProxy(("127.0.0.1", 0), _LocalConnect) as proxy):
                registry.socket = tls.wrap_socket(registry.socket, server_side=True)
                registry.requests = []
                proxy.upstream_port = registry.server_port
                proxy.destinations = []
                for server in (registry, proxy):
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                endpoint = f"http://127.0.0.1:{proxy.server_address[1]}"
                env = {key: endpoint for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
                env.update({
                    "ALL_PROXY": "", "all_proxy": "", "NO_PROXY": "127.0.0.1,localhost",
                    "no_proxy": "127.0.0.1,localhost", "REQUESTS_CA_BUNDLE": str(cert),
                    "DEPLOOM_DRAFT_OSV_DIR": "", "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "",
                    "DEPLOOM_DRAFT_PRIVATE_SCOPES": "", "DEPLOOM_DRAFT_PUBLIC_ADVISORY_FALLBACK": "",
                    "DEPLOOM_BASELINE_INTENT_JSON": json.dumps({
                        "objective": core.EXPLICIT_VERSIONS, "exactTargets": {"chalk": pinned},
                    }),
                })
                try:
                    with patch.dict(os.environ, env):
                        for cookie_path in (None, "/", "/unrelated"):
                            with self.subTest(cookie_path=cookie_path):
                                registry.cookie_path = cookie_path
                                registry.requests.clear()
                                proxy.destinations.clear()
                                self._check_plan(project, pinned, cookie_path, registry, proxy)
                finally:
                    for server in (proxy, registry):
                        server.shutdown()

    def _check_plan(self, project, pinned, cookie_path, registry, proxy):
        client = core.LiveDataClient(REGISTRY, timeout=3, batch_size=8, sleep_sec=0, use_system_proxy=True)
        client.draft = True
        client.set_deadline(core.DeadlineClock(20))
        seen_security = []

        def assess(package, versions, **options):
            seen_security.append(package)
            findings = {v: [] for v in versions}
            options["diagnostics"].update({
                v: core.severity_evidence_diagnostic([], package=package, source="ONLINE_OSV")
                for v in versions
            })
            return findings

        try:
            with client.planning_metadata(), patch.object(client, "query_osv_versions", side_effect=assess):
                rows = {project.name: core.analyze_project(project, client, {}, False, 8, tolerate_registry_failure=True)}
                health = core.enrich_project_targets(rows)
                core.apply_decision_contract_targets(rows, client)
                core.plan_executable_actions(rows, client, immutable_targets=False)
                core.capture_desired_targets(rows)
                core.enrich_registry_target_evidence(rows, client)
                core.resolve_peer_compatibility(rows, client, modes=("default",))
                core._draft_mirror_solver_resolution(rows, solved_modes=("default",))
                plan = core.build_draft_plan(rows, {project.name: project}, health)["proposals"][0]
                entries = {row["package"]: row for row in plan["rows"]}
                self.assertEqual(("proposed", pinned, False), (
                    entries["chalk"]["status"], entries["chalk"]["target"], entries["chalk"]["candidateSearchTruncated"],
                ))
                self.assertEqual(("ok", None, "7.0.0"), (
                    entries["is-number"]["status"], entries["is-number"]["target"], entries["is-number"]["current"],
                ))
                self.assertCountEqual(["chalk", "is-number"], seen_security)
                self.assertEqual([("chalk", False), ("is-number", False)], registry.requests)
                self.assertTrue(proxy.destinations)
                self.assertEqual({FIXTURE_HOST}, set(proxy.destinations))
                self.assertEqual(0, len(client.session.cookies))
                if cookie_path is not None:
                    self.assertNotIn("chalk", client.npm_cache)
                    chalk = next(row for row in rows[project.name] if row.name == "chalk")
                    facts = core._planning_registry_metadata(client, chalk)
                    self.assertFalse(core._has_direct_packument_proof(facts))
                    self.assertEqual("planning-only", chalk.registry_artifacts[pinned]["status"])
        finally:
            client.session.close()


if __name__ == "__main__":
    unittest.main()
