"""Observe cleanup and uncertainty through the ordinary LiveDataClient path."""
from __future__ import annotations

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import requests

import dependency_live_roadmap_generator as core


REGISTRY = "https://registry.example.invalid/npm"
URL = REGISTRY + "/fixture/-/fixture-1.0.0.tgz"


def response(*, status=200, chunks=(b"fixture",), headers=None):
    result = Mock()
    result.url = URL
    result.status_code = status
    result.headers = headers or {}
    result.iter_content.side_effect = lambda **_: iter(chunks)
    return result


class TransportBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.client = core.LiveDataClient(REGISTRY, 2, 1, 0)
        self.addCleanup(self.client.session.close)

    def test_binary_deadline_closes_response_without_caching_partial_bytes(self):
        remote = response()
        error = core.DraftBudgetExceeded("network-read")
        self.client.deadline = SimpleNamespace(check_with_reserve=Mock(side_effect=error))
        with patch.object(self.client, "_supervised", return_value=remote):
            with self.assertRaises(core.DraftBudgetExceeded) as caught:
                self.client.fetch_bytes(URL)
        self.assertIs(error, caught.exception)
        remote.close.assert_called_once_with()
        self.assertEqual({}, self.client.bytes_cache)

    def test_json_deadline_aborts_socket_without_waiting_on_buffered_reader(self):
        for close_error in (None, OSError("already closed")):
            with self.subTest(close_error=close_error):
                socket_io = SimpleNamespace(close=Mock(side_effect=close_error))
                buffered = SimpleNamespace(raw=socket_io, close=Mock())
                remote = SimpleNamespace(raw=SimpleNamespace(_fp=SimpleNamespace(fp=buffered)))
                error = core.DraftBudgetExceeded("network-read")
                self.client.set_deadline(core.DeadlineClock(10))
                with patch.object(core, "run_supervised", side_effect=error):
                    with self.assertRaises(core.DraftBudgetExceeded) as caught:
                        self.client._bounded_json(remote)
                self.assertIs(error, caught.exception)
                socket_io.close.assert_called_once_with()
                buffered.close.assert_not_called()

    def test_transfer_failure_closes_response_and_retains_negative_cache_contract(self):
        remote = response()

        def broken_body(**_):
            yield b"partial"
            raise requests.exceptions.ChunkedEncodingError("incomplete body")

        remote.iter_content.side_effect = broken_body
        with patch.object(self.client, "_supervised", return_value=remote) as fetch:
            self.assertIsNone(self.client.fetch_bytes(URL))
            self.assertIsNone(self.client.fetch_bytes(URL))
        self.assertEqual(1, fetch.call_count)
        self.assertIn(URL, self.client.bytes_cache)
        self.assertIsNone(self.client.bytes_cache[URL])
        remote.close.assert_called_once_with()

    def test_unknown_registry_context_keeps_success_nonreusable(self):
        remotes = [response(), response()]
        with patch.object(self.client, "metadata_request_context", return_value=(None, False)):
            with patch.object(self.client, "_supervised", side_effect=remotes) as fetch:
                for _ in remotes:
                    self.assertEqual(b"fixture", self.client.fetch_bytes(URL, registry_only=True))
        self.assertEqual(2, fetch.call_count)
        self.assertEqual({}, self.client.bytes_cache)
        for remote in remotes:
            remote.close.assert_called_once_with()

    def test_explicit_no_redirect_closes_response_without_reading_or_caching(self):
        remote = response(status=302, headers={"Location": REGISTRY + "/other.tgz"})
        with patch.object(self.client, "_supervised", return_value=remote) as fetch:
            self.assertIsNone(self.client.fetch_bytes(URL, registry_only=True, allow_redirects=False))
        self.assertEqual(1, fetch.call_count)
        remote.iter_content.assert_not_called()
        remote.close.assert_called_once_with()
        self.assertEqual({}, self.client.bytes_cache)


if __name__ == "__main__":
    unittest.main()
