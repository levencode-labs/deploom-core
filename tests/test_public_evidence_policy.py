"""Public guidance helpers must respect host policy and credential origins.

All transports are intercepted before a socket can be opened. Every token,
cookie and credential below is a synthetic value used only by these tests.
"""
from __future__ import annotations

import json
import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import dependency_live_roadmap_generator as core
import migration_research


class PublicEvidencePolicyTests(unittest.TestCase):
    def setUp(self):
        self.client = core.LiveDataClient("https://mirror.example.invalid/npm", 1, 8, 0)
        self.addCleanup(self.client.session.close)

    def test_research_refuses_private_or_restricted_public_queries(self):
        cases = (
            ({"DEPLOOM_DRAFT_PRIVATE_SCOPES": "Company"}, "@company/private", "PRIVATE_SCOPE_EXCLUDED"),
            ({"DEPLOOM_MCP_PRIVATE_SCOPES": "@Company"}, "@COMPANY/private", "PRIVATE_SCOPE_EXCLUDED"),
            ({"DEPLOOM_DRAFT_PRIVATE_SCOPES": "@company,,other"}, "public-name", "INVALID_PRIVATE_SCOPES"),
            *(({key: "1"}, "public-name", "EXTERNAL_EVIDENCE_DISABLED_BY_HOST_POLICY") for key in (
                "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE", "DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE",
                "DEPLOOM_MCP_LOCAL_CACHE_ONLY", "DEPLOOM_MCP_RECORDS_MIRROR_ONLY",
            )),
        )
        for environment, package, reason in cases:
            with self.subTest(environment=environment), tempfile.TemporaryDirectory() as raw:
                fetch = Mock(return_value=({"results": [{}]}, 1, "", "intercepted"))
                with patch.dict(os.environ, environment, clear=True):
                    result = migration_research.collect(
                        package, "1.0.0", "2.0.0", repository="https://github.com/example/project",
                        include_osv=True, fetch=fetch, root=Path(raw),
                    )
                self.assertIn(reason, result["unknown"])
                fetch.assert_not_called()
                self.assertNotIn("osv", result)
                self.assertEqual([], list(Path(raw).iterdir()))

    def test_release_builder_refuses_host_policy_even_for_a_public_package(self):
        with patch.dict(os.environ, {"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1"}, clear=True), patch.object(
            self.client, "fetch_json_url", return_value=[],
        ) as json_fetch, patch.object(self.client, "fetch_text", return_value=None) as text_fetch:
            result = core.build_release_intelligence(
                self.client, "public-name", {"repository": "https://github.com/example/project"},
                "1.0.0", "2.0.0",
            )
        self.assertEqual("unavailable", result.status)
        self.assertIn("EXTERNAL_EVIDENCE_DISABLED_BY_HOST_POLICY", result.summary)
        json_fetch.assert_not_called()
        text_fetch.assert_not_called()

    def test_release_cache_cannot_bypass_a_new_private_scope_policy(self):
        cached = core.ReleaseIntelligence(target="2.0.0", status="no-breaking-found", summary="cached")
        self.client.release_intelligence_cache[("@company/private", "1.0.0", "2.0.0")] = cached
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@company"}, clear=True):
            result = self.client.fetch_release_intelligence(
                "@company/private", {}, "1.0.0", "2.0.0",
            )
        self.assertEqual("unavailable", result.status)
        self.assertIn("PRIVATE_SCOPE_EXCLUDED", result.summary)

    def test_generic_public_helpers_refuse_restricted_host_before_transport(self):
        with patch.dict(os.environ, {"DEPLOOM_MCP_LOCAL_CACHE_ONLY": "1"}, clear=True), patch.object(
            requests.Session, "send", side_effect=AssertionError("no network allowed"),
        ) as send:
            self.assertIsNone(self.client.fetch_text("https://raw.githubusercontent.com/example/project/main/README.md"))
            self.assertIsNone(self.client.fetch_json_url("https://api.github.com/repos/example/project/releases"))
        send.assert_not_called()

    def test_unrestricted_explicit_public_research_remains_available(self):
        with tempfile.TemporaryDirectory() as raw, patch.dict(os.environ, {}, clear=True):
            fetch = Mock(return_value=({"results": [{}]}, 1, "", "intercepted"))
            result = migration_research.collect(
                "public-name", "1.0.0", "2.0.0", include_osv=True, fetch=fetch, root=Path(raw),
            )
        fetch.assert_called_once()
        self.assertTrue(result["osv"]["complete"])
        self.assertEqual([], result["unknown"])


class PublicEvidenceCredentialsTests(unittest.TestCase):
    def setUp(self):
        self.client = core.LiveDataClient("https://mirror.example.invalid/npm", 1, 8, 0)
        self.addCleanup(self.client.session.close)
        self.requests = []

    def send(self, session, request, **kwargs):
        self.requests.append((request, kwargs))
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response._content = json.dumps({"ok": True}).encode()
        response._content_consumed = True
        return response

    def test_github_token_is_attached_only_to_exact_https_github_hosts(self):
        cases = (
            ("fetch_text", "https://raw.githubusercontent.com/example/project/main/README.md", True),
            ("fetch_text", "https://github.com/example/project", True),
            ("fetch_json_url", "https://api.github.com:443/repos/example/project/releases", True),
            ("fetch_text", "https://evil.invalid/github/changelog", False),
            ("fetch_json_url", "https://api.github.com.evil.invalid/releases", False),
            ("fetch_json_url", "https://evil.invalid/?next=api.github.com", False),
            ("fetch_json_url", "https://api.github.com@evil.invalid/releases", False),
            ("fetch_json_url", "http://api.github.com/repos/example/project/releases", False),
            ("fetch_json_url", "https://api.github.com:444/repos/example/project/releases", False),
        )
        for variable in ("GITHUB_TOKEN", "GH_TOKEN"):
            for method, url, authorized in cases:
                with self.subTest(variable=variable, method=method, url=url), patch.dict(
                    os.environ, {variable: "synthetic-github-token"}, clear=True,
                ), patch.object(requests.Session, "send", autospec=True, side_effect=self.send):
                    self.client.text_cache.clear()
                    self.client.json_cache.clear()
                    self.assertIsNotNone(getattr(self.client, method)(url))
                    request, _ = self.requests[-1]
                    self.assertEqual(
                        "Bearer synthetic-github-token" if authorized else None,
                        request.headers.get("Authorization"),
                    )

    def test_public_evidence_does_not_inherit_registry_credentials_or_parameters(self):
        self.client.session.auth = ("synthetic-registry-user", "synthetic-registry-password")
        self.client.session.headers["X-Registry-Api-Key"] = "synthetic-registry-key"
        self.client.session.cookies.set("registry-cookie", "synthetic-cookie")
        self.client.session.params["tenant"] = "synthetic-private-tenant"
        self.client.session.cert = ("registry-only-client.crt", "registry-only-client.key")
        self.client.session.proxies["https"] = "http://proxy.example.invalid:8080"
        self.client.session.verify = "company-ca.pem"
        with patch.dict(os.environ, {"GH_TOKEN": "synthetic-github-token"}, clear=True), patch.object(
            requests.Session, "send", autospec=True, side_effect=self.send,
        ):
            for method, url in (
                ("fetch_text", "https://raw.githubusercontent.com/example/project/main/README.md"),
                ("fetch_json_url", "https://api.github.com/repos/example/project/releases"),
            ):
                self.assertIsNotNone(getattr(self.client, method)(url))
                request, kwargs = self.requests[-1]
                self.assertEqual(url, request.url)
                self.assertEqual("Bearer synthetic-github-token", request.headers.get("Authorization"))
                self.assertNotIn("Cookie", request.headers)
                self.assertNotIn("X-Registry-Api-Key", request.headers)
                self.assertIsNone(kwargs.get("cert"))
                self.assertEqual("company-ca.pem", kwargs["verify"])
                self.assertEqual("http://proxy.example.invalid:8080", kwargs["proxies"]["https"])

    def test_real_loopback_receiver_cannot_receive_tokens_from_a_github_named_path(self):
        observations = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                observations.append((self.path, dict(self.headers)))
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.client.session.headers["X-Registry-Api-Key"] = "synthetic-registry-key"
        self.client.session.cookies.set("registry-cookie", "synthetic-cookie")
        self.client.session.params["tenant"] = "synthetic-private-tenant"
        try:
            with patch.dict(os.environ, {"GITHUB_TOKEN": "synthetic-github-token"}, clear=True):
                for method, path in (("fetch_text", "/github/changelog"),
                                     ("fetch_json_url", "/api.github.com/releases")):
                    result = getattr(self.client, method)(f"http://127.0.0.1:{server.server_port}{path}")
                    self.assertIsNotNone(result)
                    seen_path, headers = observations[-1]
                    self.assertEqual(path, seen_path)
                    self.assertNotIn("Authorization", headers)
                    self.assertNotIn("Cookie", headers)
                    self.assertNotIn("X-Registry-Api-Key", headers)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
