from __future__ import annotations
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import requests

import dependency_live_roadmap_generator as roadmap
from registry_metadata_cache import load_packument, store_packument


class RegistryContextBoundaryTests(unittest.TestCase):
    def test_future_nonfinite_and_boolean_timestamps_are_misses(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            store_packument(root, 'https://fixture.invalid', 'a', {}, now=1000)
            file = next(root.rglob('*.json'))
            entry = json.loads(file.read_text())
            for timestamp in (1001, float('inf'), float('-inf'), float('nan'), True):
                with self.subTest(timestamp=timestamp):
                    entry['fetchedAtUnix'] = timestamp
                    file.write_text(json.dumps(entry))
                    self.assertIsNone(load_packument(root, 'https://fixture.invalid', 'a', 600, now=1000))

    def test_context_keys_and_transport_changes_do_not_mix(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            store_packument(root, 'https://fixture.invalid', 'a', {'value': 1}, context='tenant-a', now=1000)
            self.assertIsNone(load_packument(root, 'https://fixture.invalid', 'a', 600, context='tenant-b', now=1001))
            self.assertEqual(load_packument(root, 'https://fixture.invalid', 'a', 600, context='tenant-a', now=1001), {'value': 1})

    def test_draft_prefetch_overlaps_requests_and_preserves_redirect_policy(self):
        client = roadmap.LiveDataClient("https://fixture.invalid/npm", timeout=2, batch_size=10, sleep_sec=0,
                                        allow_registry_metadata_redirects=False)
        client.set_deadline(roadmap.DeadlineClock(5))
        client.draft = True
        requests_started = threading.Barrier(2)
        seen = []

        def fetch(worker, name):
            self.assertIs(worker.deadline, client.deadline)
            self.assertTrue(worker.draft)
            self.assertFalse(worker.allow_registry_metadata_redirects)
            self.assertEqual(worker.registry, client.registry)
            seen.append(name)
            requests_started.wait(timeout=2)
            if name == "b":
                raise roadmap.RegistryInfrastructureError("incomplete registry")
            return {"name": name}, True

        deps = [("a", "runtime", "^1.0.0"), ("b", "runtime", "^1.0.0")]
        with patch.object(roadmap.LiveDataClient, "_fetch_npm_metadata_result", fetch):
            failures = roadmap._prefetch_draft_registry_window(client, deps)
        self.assertCountEqual(seen, ["a", "b"])
        self.assertEqual(client.npm_cache, {"a": {"name": "a"}})
        self.assertEqual(set(failures), {"b"})

    def test_draft_prefetch_expiry_does_not_publish_unobserved_metadata(self):
        client = roadmap.LiveDataClient("https://fixture.invalid/npm", timeout=2, batch_size=10, sleep_sec=0)
        client.set_deadline(roadmap.DeadlineClock(0))
        client.npm_cache["previous"] = {"name": "previous"}
        with patch.object(roadmap.LiveDataClient, "_fetch_npm_metadata_result") as fetch:
            with self.assertRaises(roadmap.DraftBudgetExceeded):
                roadmap._prefetch_draft_registry_window(
                    client, [("a", "runtime", "^1.0.0"), ("b", "runtime", "^1.0.0")],
                )
            fetch.assert_not_called()
        self.assertEqual(client.npm_cache, {"previous": {"name": "previous"}})

    def test_prefetch_preserves_response_cache_policy_and_404_reusability(self):
        for headers, status, authenticated, retained, reusable in (
            ({}, 200, False, True, True),
            ({}, 404, False, True, True),
            ({"Cache-Control": "private"}, 200, False, False, False),
            ({"Cache-Control": "no-store"}, 200, False, False, False),
            ({"Cache-Control": "no-store"}, 404, False, False, False),
            ({"Cache-Control": "no-cache"}, 200, False, False, False),
            ({"Vary": "*"}, 200, False, False, False),
            ({"Set-Cookie": "fixture=private"}, 200, False, False, False),
            ({"Cache-Control": "private"}, 200, True, True, False),
            ({"Cache-Control": "private, no-store"}, 200, True, False, False),
            ({"Cache-Control": "private, no-store"}, 404, True, False, False),
        ):
            for workers in (1, 2):
                with self.subTest(headers=headers, status=status, authenticated=authenticated, workers=workers):
                    registry = "https://fixture.invalid/npm"
                    names = ("sample", "other")
                    client = roadmap.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0)
                    self.addCleanup(client.session.close)
                    if authenticated:
                        client.session.headers["Authorization"] = "fixture-a"
                    calls = []

                    def get(session, url, **kwargs):
                        name = url.rsplit("/", 1)[1]
                        calls.append((session, name))
                        response = requests.Response()
                        response.status_code = status
                        response.url = url
                        response.headers.update(headers)
                        response._content = json.dumps({"name": name, "versions": {"1.0.0": {}}}).encode()
                        response._content_consumed = True
                        return response

                    with patch.object(requests.Session, "get", get), patch.object(
                            requests.Session, "send", side_effect=AssertionError("unexpected network")):
                        roadmap._prefetch_registry_metadata(
                            client, [(name, "runtime", "1.0.0") for name in names], max_workers=workers,
                        )
                        self.assertEqual({name for _, name in calls}, set(names))
                        self.assertEqual(set(client.npm_cache), set(names) if retained else set())
                        if authenticated:
                            self.assertCountEqual(calls, [(client.session, name) for name in names])
                        calls.clear()
                        for name in names:
                            metadata, result_reusable = client._fetch_npm_metadata_result(name)
                            self.assertEqual(result_reusable, reusable)
                            self.assertEqual(metadata and metadata["name"], name if status == 200 else None)
                        self.assertCountEqual(calls, [] if retained else [(client.session, name) for name in names])

    def test_authenticated_fetch_and_prefetch_keep_the_callers_view(self):
        principals = []
        request_paths = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                principal = self.headers.get('Authorization')
                principals.append(principal)
                request_paths.append(self.path)
                if not principal:
                    self.send_response(401); self.end_headers(); return
                version = '1.0.0' if principal == 'fixture-a' else '2.0.0'
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({'name': urlsplit(self.path).path.lstrip('/'), 'dist-tags': {'latest': version}, 'versions': {version: {}}}).encode())
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with tempfile.TemporaryDirectory() as raw:
                registry = f'http://127.0.0.1:{server.server_port}'
                client = roadmap.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0, metadata_cache_dir=Path(raw), metadata_cache_ttl=600)
                client.session.params = {'tenant': 'fixture-tenant'}
                client.session.headers['Authorization'] = 'fixture-a'
                self.assertEqual(client.fetch_npm_metadata('a')['dist-tags']['latest'], '1.0.0')
                client.session.headers['Authorization'] = 'fixture-b'
                self.assertEqual(client.fetch_npm_metadata('a')['dist-tags']['latest'], '2.0.0')
                with patch.object(roadmap, "_registry_prefetch_client", side_effect=AssertionError("private worker")):
                    roadmap._prefetch_registry_metadata(
                        client, [('b', 'runtime', '^1.0.0'), ('c', 'runtime', '^1.0.0')], max_workers=2,
                    )
                self.assertTrue(all(client.npm_cache[name]['dist-tags']['latest'] == '2.0.0' for name in ('b', 'c')))
                self.assertEqual(client.npm_cache['b']['name'], 'b')
                self.assertEqual(request_paths[:2], ['/a?tenant=fixture-tenant'] * 2)
                self.assertCountEqual(request_paths[2:], ['/b?tenant=fixture-tenant', '/c?tenant=fixture-tenant'])
                self.assertEqual(principals[:2], ['fixture-a', 'fixture-b'])
                self.assertEqual(principals[2:], ['fixture-b', 'fixture-b'])
                self.assertEqual(list(Path(raw).rglob('*.json')), [], 'authenticated data must never be persisted')
                del client.session.headers['Authorization']
                with self.assertRaises(roadmap.RegistryInfrastructureError): client.fetch_npm_metadata('a')
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=3)
