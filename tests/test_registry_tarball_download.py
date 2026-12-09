"""The full artifact GET must retain the origin/path proof of its range probe."""
from __future__ import annotations

import http.server
import threading
import unittest
from unittest.mock import patch

import dependency_live_roadmap_generator as core


class RegistryTarballDownloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.foreign_requests = []
        cls.source_requests = []

        class Foreign(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                cls.foreign_requests.append((self.path, self.headers.get("X-Registry-Identity")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"foreign archive")

        cls.foreign = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Foreign)

        class Source(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                ranged = self.headers.get("Range")
                cls.source_requests.append((self.path, ranged))
                if ranged:
                    self.send_response(206)
                    self.send_header("Content-Length", "1")
                    self.end_headers()
                    self.wfile.write(b"x")
                    return
                redirects = {
                    "/npm/foreign": f"http://127.0.0.1:{cls.foreign.server_port}/foreign",
                    "/npm/escape": "/outside/archive",
                    "/npm/allowed": "/npm/archive",
                    "/npm/loop": "/npm/loop",
                }
                if self.path in redirects:
                    self.send_response(302)
                    self.send_header("Location", redirects[self.path])
                    self.end_headers()
                    return
                if self.path == "/npm/error":
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b"unavailable")
                    return
                body = (self.headers.get("X-Registry-Identity", "anonymous").encode()
                        if self.path == "/npm/principal" else b"allowed archive")
                self.send_response(200)
                if self.path != "/npm/unannounced":
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        cls.source = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
        cls.threads = []
        for server in (cls.foreign, cls.source):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.threads.append(thread)
        cls.registry = f"http://127.0.0.1:{cls.source.server_port}/npm"

    @classmethod
    def tearDownClass(cls):
        for server, thread in zip((cls.foreign, cls.source), cls.threads):
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def _client(self):
        client = core.LiveDataClient(self.registry, 2, 1, 0, use_system_proxy=False)
        client.session.headers["X-Registry-Identity"] = "synthetic-registry-identity"
        self.addCleanup(client.session.close)
        return client

    def _metadata(self, route):
        return {"versions": {"1.0.0": {"dist": {"tarball": self.registry + "/" + route}}}}

    def test_full_get_rejects_foreign_redirect_after_successful_range_probe(self):
        client = self._client()
        before = len(self.foreign_requests)
        result = client.fetch_registry_tarball("fixture", self._metadata("foreign"), "1.0.0")
        self.assertEqual(before, len(self.foreign_requests), "full GET must not contact a foreign origin")
        self.assertIsNone(result)

    def test_full_get_rejects_same_origin_path_escape_after_successful_range_probe(self):
        client = self._client()
        before = len(self.source_requests)
        result = client.fetch_registry_tarball("fixture", self._metadata("escape"), "1.0.0")
        self.assertEqual([("/npm/escape", "bytes=0-0"), ("/npm/escape", None)], self.source_requests[before:])
        self.assertIsNone(result)

    def test_same_registry_redirect_remains_usable(self):
        client = self._client()
        self.assertEqual(b"allowed archive", client.fetch_registry_tarball("fixture", self._metadata("allowed"), "1.0.0"))

    def test_unrestricted_byte_cache_cannot_admit_foreign_archive(self):
        client = self._client()
        self.assertEqual(b"foreign archive", client.fetch_bytes(self.registry + "/foreign"))
        before = len(self.foreign_requests)
        self.assertIsNone(client.fetch_registry_tarball("fixture", self._metadata("foreign"), "1.0.0"))
        self.assertEqual(before, len(self.foreign_requests))

    def test_changed_registry_principal_cannot_reuse_previous_archive_bytes(self):
        client = self._client()
        metadata = self._metadata("principal")
        self.assertEqual(b"synthetic-registry-identity", client.fetch_registry_tarball("fixture", metadata, "1.0.0"))
        before = len(self.source_requests)
        self.assertEqual(b"synthetic-registry-identity", client.fetch_registry_tarball("fixture", metadata, "1.0.0"))
        self.assertEqual(before, len(self.source_requests), "unchanged context should retain cache reuse")
        client.session.headers["X-Registry-Identity"] = "synthetic-second-identity"
        self.assertEqual(b"synthetic-second-identity", client.fetch_registry_tarball("fixture", metadata, "1.0.0"))

    def test_cached_bytes_respect_each_callers_size_bound(self):
        client = self._client()
        self.assertEqual(b"allowed archive", client.fetch_bytes(self.registry + "/archive", max_bytes=15))
        self.assertIsNone(client.fetch_bytes(self.registry + "/archive", max_bytes=4))

    def test_size_refusal_does_not_poison_a_later_larger_budget(self):
        for route in ("archive", "unannounced"):
            for deadline in (False, True):
                with self.subTest(route=route, deadline=deadline):
                    client = self._client()
                    if deadline:
                        client.set_deadline(core.DeadlineClock(10))
                    url = self.registry + "/" + route
                    self.assertIsNone(client.fetch_bytes(url, max_bytes=4))
                    self.assertEqual(b"allowed archive", client.fetch_bytes(url, max_bytes=15))
                    before = len(self.source_requests)
                    self.assertEqual(b"allowed archive", client.fetch_bytes(url, max_bytes=30))
                    self.assertEqual(before, len(self.source_requests), "sufficient size limits should reuse the bytes")

    def test_full_get_redirect_loop_is_bounded_like_probe(self):
        client = self._client()
        before = len(self.source_requests)
        self.assertIsNone(client.fetch_registry_tarball("fixture", self._metadata("loop"), "1.0.0"))
        requests = self.source_requests[before:]
        self.assertEqual(1, sum(bool(ranged) for _, ranged in requests))
        self.assertLessEqual(sum(not ranged for _, ranged in requests), 6)

    def test_unsuccessful_full_get_closes_its_response(self):
        client = self._client()
        responses = []
        original = client.session.get

        def capture(*args, **kwargs):
            response = original(*args, **kwargs)
            responses.append(response)
            return response

        with patch.object(client.session, "get", side_effect=capture):
            self.assertIsNone(client.fetch_registry_tarball("fixture", self._metadata("error"), "1.0.0"))
        self.assertEqual(2, len(responses))
        self.assertTrue(all(response.raw.closed for response in responses))

    def test_size_refusal_closes_its_response(self):
        client = self._client()
        responses = []
        original = client.session.get

        def capture(*args, **kwargs):
            response = original(*args, **kwargs)
            responses.append(response)
            return response

        with patch.object(client.session, "get", side_effect=capture):
            self.assertIsNone(client.fetch_bytes(self.registry + "/archive", max_bytes=4))
        self.assertEqual(1, len(responses))
        self.assertTrue(responses[0].raw.closed)


if __name__ == "__main__":
    unittest.main()
