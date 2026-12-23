import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import requests

import osv_offline


class OfflineEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.digest = "a" * 64
        db = self.root / (self.digest + ".sqlite")
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("CREATE TABLE advisory(name, id, severity, versions, ranges)")
            conn.execute("INSERT INTO advisory VALUES (?,?,?,?,?)",
                         ("example", "TEST-1", "HIGH", "[]", json.dumps([
                             ["SEMVER", [{"introduced": "0"}, {"fixed": "2.0.0"}]]])))
            conn.commit()
        self.now = int(time.time())
        self.manifest = dict(schema=1, ecosystem="npm", sha256=self.digest,
                             unpacked=db.stat().st_size, published=self.now,
                             databaseSha256=hashlib.sha256(db.read_bytes()).hexdigest())
        self.pointer = self.root / "active.json"
        self.pointer.write_text(json.dumps(self.manifest))

    def _publish_fixture_digest(self):
        db = self.root / (self.digest + ".sqlite")
        self.manifest["databaseSha256"] = hashlib.sha256(db.read_bytes()).hexdigest()
        self.pointer.write_text(json.dumps(self.manifest))

    def test_plan_reads_one_verified_image_through_replacement_and_expiry(self):
        db = self.root / (self.digest + ".sqlite")
        with patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect:
            with osv_offline.open_edition(self.root) as pinned:
                self.assertEqual(pinned.assess_recorded("example", ["1.0.0"])["1.0.0"].findings,
                                 {"TEST-1": "high"})
                replacement = self.root / "replacement"
                replacement.write_bytes(b"!" * db.stat().st_size)
                replacement.replace(db)
                self.pointer.write_text("{}")
                for _ in range(3):
                    pair = osv_offline.assess(self.root, "example", ["1.0.0"], edition=pinned)["1.0.0"]
                    self.assertEqual(pair.findings, {"TEST-1": "high"})
                with self.assertRaises(sqlite3.OperationalError):
                    pinned.connection.execute("DELETE FROM advisory")
                with patch.object(osv_offline.time, "time", return_value=self.now + 7 * 86400):
                    pair = osv_offline.assess(self.root, "example", ["1.0.0"], edition=pinned)["1.0.0"]
                    self.assertEqual(pair.reason, "SNAPSHOT_STALE")
            connect.assert_called_once()
        with self.assertRaises(sqlite3.ProgrammingError):
            pinned.connection.execute("SELECT 1")

    def test_plan_memo_reuses_only_validated_rows_and_recomputes_each_assessment(self):
        with osv_offline.open_edition(self.root) as edition:
            with patch.object(osv_offline.json, "loads", wraps=json.loads) as parse:
                vulnerable = edition.assess_recorded("example", ["1.0.0"])["1.0.0"]
                vulnerable.findings.clear()
                self.assertEqual(edition.assess_recorded("example", ["1.0.0"])["1.0.0"].findings,
                                 {"TEST-1": "high"})
                self.assertEqual(edition.assess_recorded("example", ["2.0.0"])["2.0.0"].findings, {})
                self.assertEqual(edition.assess_recorded(
                    "example", ["1.0.0"], private_scopes="example")["1.0.0"].reason, "PRIVATE_SCOPE_EXCLUDED")
                self.assertEqual(parse.call_count, 2)
        self.assertEqual(edition.assess_recorded("example", ["1.0.0"])["1.0.0"].reason,
                         "SNAPSHOT_READ_ERROR")

    def test_large_advisory_payload_is_read_but_not_retained(self):
        db = self.root / (self.digest + ".sqlite")
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("UPDATE advisory SET versions=?", (json.dumps(["x" * 65536]),))
            conn.commit()
        self.manifest["unpacked"] = db.stat().st_size
        self._publish_fixture_digest()
        with osv_offline.open_edition(self.root) as edition:
            with patch.object(osv_offline.json, "loads", wraps=json.loads) as parse:
                for _ in range(2):
                    self.assertEqual(edition.assess_recorded("example", ["1.0.0"])["1.0.0"].findings,
                                     {"TEST-1": "high"})
                self.assertEqual(parse.call_count, 4)

    def test_historical_assessment_preserves_findings_for_an_expired_pinned_image(self):
        with osv_offline.open_edition(self.root) as edition, patch.object(
                osv_offline.time, "time", return_value=self.now + 7 * 86400):
            self.assertEqual(edition.info()["status"], "stale")
            self.assertEqual(edition.assess_recorded("example", ["1.0.0"])["1.0.0"].findings,
                             {"TEST-1": "high"})

    def test_equal_size_database_change_never_clears_a_finding(self):
        db = self.root / (self.digest + ".sqlite")
        def read():
            return osv_offline.assess(self.root, "example", ["1.0.0"], public_names="example")["1.0.0"]
        self.assertEqual(read().findings, {"TEST-1": "high"})
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("UPDATE advisory SET name='changed'")
            conn.commit()
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone(), ("ok",))
        self.assertEqual(db.stat().st_size, self.manifest["unpacked"])
        self.assertEqual(read().reason, "SNAPSHOT_INTEGRITY_UNCONFIRMED")

    def test_only_confirmed_versions_receive_evidence(self):
        evidence = osv_offline.query(self.root, "example", ["1.9.0", "2.0.0-rc.1", "2.0.0", "latest"])
        self.assertEqual(evidence["1.9.0"][0]["id"], "TEST-1")
        self.assertEqual(evidence["2.0.0-rc.1"][0]["id"], "TEST-1")
        self.assertEqual(evidence["2.0.0"], [])
        self.assertNotIn("latest", evidence)
        with self.assertRaisesRegex(ValueError, "unconfirmed"):
            osv_offline.query(self.root, "other", ["1.0.0"])
        with self.assertRaisesRegex(ValueError, "private"):
            osv_offline.query(self.root, "@example/private", ["1.0.0"], "@example", "@example/private")

    def test_pinned_plan_becomes_stale_and_new_plan_rechecks_the_pointer(self):
        with patch.dict(os.environ, {"DEPLOOM_RUN_ID": "first"}):
            self.assertEqual(osv_offline.snapshot(self.root)[1]["status"], "ready")
            self.pointer.write_text("{}")
            self.assertEqual(osv_offline.snapshot(self.root)[1]["sha256"], self.digest)
            with patch.object(osv_offline.time, "time", return_value=self.now + 7 * 86400):
                with self.assertRaisesRegex(ValueError, "stale"):
                    osv_offline.query(self.root, "example", ["1.0.0"])
        with patch.dict(os.environ, {"DEPLOOM_RUN_ID": "second"}):
            self.assertEqual(osv_offline.snapshot(self.root)[1]["status"], "unavailable")

    def test_range_boundaries_and_unsupported_evidence(self):
        version = osv_offline.parse("2.0.0+build")
        def applies(end):
            return osv_offline.matches(version, [], [["SEMVER", [{"introduced": "0"}, {end: "2.0.0"}]]])
        self.assertTrue(applies("last_affected"))
        self.assertFalse(applies("fixed"))
        self.assertFalse(applies("limit"))
        self.assertTrue(osv_offline.matches(version, ["2.0.0+build"], [], raw_version="2.0.0+build"))
        with self.assertRaisesRegex(ValueError, "unsupported"):
            osv_offline.matches(version, ["2.0.0+build"], [], raw_version="2.0.0+different")
        with self.assertRaisesRegex(ValueError, "unsupported"):
            osv_offline.matches(version, [], [["GIT", [{"introduced": "0"}]]])

    def test_blocking_reasons_belong_to_exact_versions(self):
        db = self.root / (self.digest + ".sqlite")
        with closing(sqlite3.connect(db)) as conn:
            conn.executemany("INSERT INTO advisory VALUES (?,?,?,?,?)", [
                ("uncertain", "TEST-2", "low", "[]", '[["GIT",[{"introduced":"0"}]]]'),
                ("unrated", "TEST-3", None, '["1.0.0"]', "[]"),
            ])
            conn.commit()
        self._publish_fixture_digest()
        versions = ["1.0.0", "2.0.0"]
        self.assertEqual(osv_offline.assess(self.root, "uncertain", versions)["1.0.0"].reason,
                         "UNSUPPORTED_OSV_RANGE")
        unrated = osv_offline.assess(self.root, "unrated", versions)
        self.assertEqual(unrated["1.0.0"].reason, "MISSING_SEVERITY")
        self.assertEqual(unrated["1.0.0"].findings, {"TEST-3": ""})
        self.assertFalse(unrated["2.0.0"].reason)
        self.assertEqual(osv_offline.assess(self.root, "other", versions)["1.0.0"].reason,
                         "PUBLIC_PACKAGE_UNCONFIRMED")
        self.assertFalse(osv_offline.assess(self.root, "other", versions, public_names="first, other")["1.0.0"].reason)
        self.assertEqual(osv_offline.assess(self.root, "@team/one", versions, "@x, @team", "@team/one")["1.0.0"].reason,
                         "PRIVATE_SCOPE_EXCLUDED")
        self.assertEqual(osv_offline.assess(self.root, "example", ["latest"])["latest"].reason,
                         "INVALID_EXACT_VERSION")
        db.write_bytes(b"!" * db.stat().st_size)
        self.assertEqual(osv_offline.assess(self.root, "other", versions, public_names="other")["1.0.0"].reason,
                         "SNAPSHOT_INTEGRITY_UNCONFIRMED")

    def test_corporate_fallback_queries_only_exact_gaps_and_preserves_positive_ids(self):
        import dependency_live_roadmap_generator as core
        from unittest.mock import MagicMock
        registry = "https://registry.example.test/repository/npm"
        ghsa = "GHSA-2222-3333-4444"
        with closing(sqlite3.connect(self.root / (self.digest + ".sqlite"))) as conn:
            conn.execute("INSERT INTO advisory VALUES (?,?,?,?,?)",
                         ("example", ghsa, None, '["1.0.0"]', "[]"))
            conn.commit()
        self._publish_fixture_digest()
        client = core.LiveDataClient(registry, timeout=2, batch_size=16, sleep_sec=0)
        self.addCleanup(client.session.close)
        client.session.post = MagicMock()
        response = client.session.post.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [json.dumps({"example": [
            {"id": 9, "severity": "high", "url": "https://github.com/advisories/" + ghsa.lower(),
             "vulnerable_versions": "1.0.0"},
            {"id": 9, "severity": "moderate", "vulnerable_versions": "1.0.0"},
            {"id": "CVE-2026-12345", "severity": "critical", "url": "https://github.com/advisories/" + ghsa,
             "vulnerable_versions": "1.0.0"},
        ]}).encode()]
        env = {"DEPLOOM_DRAFT_OSV_DIR": str(self.root), "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
               "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": registry, "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": registry}
        with patch.dict(os.environ, env), patch("npm_semver_batch.match_npm_semver_many", return_value=[True]):
            diagnostics = {}
            result = client.query_osv_versions("example", ["1.0.0", "2.0.0", "latest"], diagnostics=diagnostics)
            self.assertEqual({item["id"] for item in result["1.0.0"]}, {ghsa, "TEST-1"})
            self.assertEqual(len(result["1.0.0"]), 2)
            self.assertEqual(core.vuln_summary(result["1.0.0"]), "C:1, H:1")
            self.assertEqual(diagnostics["1.0.0"]["findingCount"], 2)
            self.assertEqual(diagnostics["1.0.0"]["source"], "OFFLINE_OSV_NPM_AND_REGISTRY")
            self.assertEqual(diagnostics["1.0.0"]["osvReason"], "MISSING_SEVERITY")
            self.assertEqual(result["2.0.0"], [])
            self.assertEqual(diagnostics["2.0.0"], {"status": "ASSESSED", "source": "OFFLINE_OSV_NPM", "findingCount": 0})
            self.assertEqual(diagnostics["latest"]["reason"], "INVALID_EXACT_VERSION")
            self.assertEqual(client.session.post.call_args.kwargs["json"], {"example": ["1.0.0"]})
            self.assertFalse(client.session.post.call_args.kwargs["allow_redirects"])

            # A successful zero for this exact package cannot erase the known, unrated finding.
            response.iter_content.return_value = [b'{"example":[]}']
            with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                client.query_osv_versions("example", ["1.0.0"], diagnostics=diagnostics)
            self.assertEqual(diagnostics["1.0.0"]["reason"], "MISSING_SEVERITY")
            # HTTP 200 without this requested package confirms no coverage.
            response.iter_content.return_value = [b'{}']
            with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                client.query_osv_versions("missing", ["2.0.0"], diagnostics={})
            response.iter_content.return_value = [b'{"missing":[]}']
            self.assertEqual(client.query_osv_versions("missing", ["2.0.0"]), {"2.0.0": []})

    def test_public_fallback_requires_proven_exact_pair_and_only_fills_gaps(self):
        import dependency_live_roadmap_generator as core
        from registry_advisory_evidence import RegistryAdvisoryEvidence

        name, version = "lodash", "4.17.20"
        registry = core.PUBLIC_NPM_REGISTRY
        client = core.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0)
        self.addCleanup(client.session.close)
        meta = core.DirectRegistryPackument(name=name, versions={version: {
            "name": name, "version": version, "dist": {"tarball": f"{registry}/{name}/-/{name}-{version}.tgz"}}})
        client.npm_cache[name] = meta
        env = {"DEPLOOM_DRAFT_OSV_DIR": str(self.root / "absent"),
               "DEPLOOM_DRAFT_PUBLIC_ADVISORY_FALLBACK": "1"}
        reply = {(name, version): RegistryAdvisoryEvidence("NO_REPORTED_ADVISORIES", "REGISTRY_EXACT_VERSION")}
        with patch.dict(os.environ, env), patch.object(client, "metadata_request_context",
                return_value=(client._metadata_request_context, True)), patch.object(
                client, "query_registry_advisory_evidence", return_value=reply) as bulk:
            def query(**kwargs):
                return client.query_osv_versions(name, [version, "8.8.8", "latest"], diagnostics={}, **kwargs)
            self.assertEqual(query(public_fallback=True), {version: []})
            bulk.assert_called_once_with([(name, version)], registry, anonymous_public=True)
            bulk.reset_mock()
            with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                query(public_fallback=True, excluded_public_version=version)
            with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                query()
            with patch.dict(os.environ, {"DEPLOOM_DRAFT_PRIVATE_SCOPES": name}):
                with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                    query(public_fallback=True)
            with patch.dict(client.npm_cache, {name: dict(meta)}):
                with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                    query(public_fallback=True)
            with patch.dict(os.environ, {"DEPLOOM_DRAFT_OSV_DIR": str(self.root)}):
                self.assertEqual(query(public_fallback=True), {version: []})
            bulk.assert_not_called()

    def test_corporate_omission_only_for_confirmed_registry_version(self):
        import dependency_live_roadmap_generator as core
        registry = "https://registry.example.test/npm"
        name = "@team/sample"
        version = "1.0.0"
        client = core.LiveDataClient(registry, timeout=2, batch_size=8, sleep_sec=0)
        self.addCleanup(client.session.close)
        client.session.headers["Authorization"] = "fixture-a"
        packument = {"name": name, "versions": {version: {"name": name, "version": version,
            "dist": {"tarball": registry + "/@team/sample/-/sample-1.0.0.tgz"}}}}
        observed_gets = []
        advisory_status = 200

        def send(request, **kwargs):
            response = requests.Response()
            response.request = request
            response.url = request.url
            if request.method == "GET":
                observed_gets.append(request.headers["Authorization"])
                response.status_code = 200
                response._content = json.dumps(packument).encode()
            elif request.method == "POST":
                response.status_code = advisory_status
                response._content = b"{}"
            else:
                raise AssertionError("unexpected request method")
            response._content_consumed = True
            return response

        env = {"DEPLOOM_DRAFT_OSV_DIR": str(self.root), "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
               "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": registry, "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": registry,
               "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@team",
               "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": registry}
        with patch.dict(os.environ, env), patch.object(client.session, "send", side_effect=send):
            client.allow_registry_metadata_redirects = False
            self.assertEqual(client.fetch_npm_metadata(name), packument)
            self.assertIsInstance(client.npm_cache[name], core.ValidatedRegistryPackument)
            diagnostics = {}
            self.assertEqual(client.query_osv_versions(name, [version, "2.0.0"], diagnostics=diagnostics), {version: []})
            self.assertEqual(diagnostics[version]["source"], "REGISTRY_BULK_ADVISORY")
            self.assertEqual(diagnostics[version]["findingCount"], 0)
            self.assertEqual(diagnostics["2.0.0"]["registryReason"], "COVERAGE_UNCONFIRMED")
            client.session.headers["Authorization"] = "fixture-b"
            pair = (name, version)
            evidence = client.query_registry_advisory_evidence([pair], registry)[pair]
            self.assertEqual((evidence.status, evidence.reason), ("UNKNOWN", "COVERAGE_UNCONFIRMED"))
            self.assertEqual(observed_gets, ["fixture-a"])
            self.assertEqual(client.fetch_npm_metadata(name), packument)
            evidence = client.query_registry_advisory_evidence([pair], registry)[pair]
            self.assertEqual(evidence.status, "NO_REPORTED_ADVISORIES")
            self.assertEqual(observed_gets, ["fixture-a", "fixture-b"])
            advisory_status = 503
            with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                client.query_osv_versions(name, [version])

    def test_corporate_bulk_omission_requires_matching_dispatched_credentials(self):
        import dependency_live_roadmap_generator as core

        registry = "https://registry.example.test/npm"
        name, version = "@team/sample", "1.0.0"
        pair = (name, version)
        metadata_path = "/npm/@team%2Fsample"
        advisory_path = "/npm/-/npm/v1/security/advisories/bulk"
        packument = {"name": name, "versions": {version: {
            "name": name, "version": version, "dist": {"tarball": registry + "/sample.tgz"},
        }}}
        env = {"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
               "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": registry, "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": registry,
               "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@team", "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": registry}

        for cookie_path, expires_after_metadata, get_cookie, post_cookie, status in (
            (advisory_path, False, None, "tenant=fixture", "UNKNOWN"),
            (metadata_path, False, "tenant=fixture", None, "UNKNOWN"),
            (metadata_path, True, "tenant=fixture", None, "UNKNOWN"),
            ("/npm", False, "tenant=fixture", "tenant=fixture", "NO_REPORTED_ADVISORIES"),
            (None, False, None, None, "NO_REPORTED_ADVISORIES"),
        ):
            with self.subTest(cookie_path=cookie_path, expires_after_metadata=expires_after_metadata), patch.dict(os.environ, env):
                client = core.LiveDataClient(
                    registry, timeout=2, batch_size=8, sleep_sec=0,
                    metadata_cache_dir=self.root / "metadata-cache", metadata_cache_ttl=600,
                )
                self.addCleanup(client.session.close)
                if cookie_path is not None:
                    client.session.cookies.set(
                        "tenant", "fixture", domain="registry.example.test", path=cookie_path, expires=self.now + 60,
                    )
                observed = []

                def send(request, **kwargs):
                    observed.append((request.method, request.path_url, request.headers.get("Cookie")))
                    response = requests.Response()
                    response.status_code = 200
                    response.url = request.url
                    response.request = request
                    response._content = json.dumps(packument if request.method == "GET" else {}).encode()
                    response._content_consumed = True
                    return response

                with patch.object(client.session, "send", side_effect=send):
                    with patch("time.time", return_value=self.now):
                        self.assertEqual(client.fetch_npm_metadata(name), packument)
                        context = client.metadata_request_context()
                    with patch("time.time", return_value=self.now + (120 if expires_after_metadata else 0)):
                        self.assertEqual(client.metadata_request_context(), context)
                        evidence = client.query_registry_advisory_evidence([pair], registry)[pair]
                    self.assertEqual(observed, [("GET", metadata_path, get_cookie), ("POST", advisory_path, post_cookie)])
                    if cookie_path is None:
                        client.npm_cache.clear()
                        self.assertEqual(client.fetch_npm_metadata(name), packument)
                        self.assertEqual(client.metadata_cache_stats(), (1, 1))
                        warm = client.query_registry_advisory_evidence([pair], registry)[pair]
                        self.assertEqual(warm.status, "NO_REPORTED_ADVISORIES")
                        client.npm_cache.clear()
                        core._prefetch_registry_metadata(client, [(name, "runtime", version)])
                        warmed = client.query_registry_advisory_evidence([pair], registry)[pair]
                        self.assertEqual(warmed.status, "NO_REPORTED_ADVISORIES")
                        self.assertEqual([method for method, _, _ in observed], ["GET", "POST", "POST", "POST"])
                    else:
                        self.assertEqual(list((self.root / "metadata-cache").rglob("*.json")), [])
                self.assertEqual(evidence.status, status)
                if status == "UNKNOWN":
                    self.assertEqual(evidence.reason, "COVERAGE_UNCONFIRMED")

    def test_corporate_bulk_durable_cache_preserves_only_direct_get_proof(self):
        import dependency_live_roadmap_generator as core

        registry = "https://registry.example.test/npm"
        metadata = registry + "/sample"
        mirror = registry + "/mirror/sample"
        advisory = registry + "/-/npm/v1/security/advisories/bulk"
        pair = ("sample", "1.0.0")
        packument = {"name": pair[0], "versions": {pair[1]: {
            "name": pair[0], "version": pair[1], "dist": {"tarball": registry + "/sample.tgz"},
        }}}
        env = {"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1", "DEPLOOM_DRAFT_PRIVATE_SCOPES": "",
               "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": registry, "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": registry}
        proven = "NO_REPORTED_ADVISORIES"
        for label, cold_redirect, legacy, revalidation_redirect, expected in (
            ("direct", False, False, False, [proven, proven, proven, proven]),
            ("redirect", True, False, False, ["UNKNOWN"] * 4),
            ("unmarked", False, True, False, [proven, "UNKNOWN", "UNKNOWN", "UNKNOWN"]),
            ("redirected-304", False, False, True, [proven, proven, "UNKNOWN", "UNKNOWN"]),
        ):
            with self.subTest(profile=label), patch.dict(os.environ, env):
                client = core.LiveDataClient(
                    registry, timeout=2, batch_size=8, sleep_sec=0,
                    metadata_cache_dir=self.root / label, metadata_cache_ttl=20,
                )
                self.addCleanup(client.session.close)
                observed = []
                outcomes = []

                def send(request, **kwargs):
                    validator = request.headers.get("If-None-Match")
                    observed.append((request.method, request.url, validator))
                    response = requests.Response()
                    response.url = request.url
                    response.request = request
                    response.headers["ETag"] = '"fixture"'
                    response._content_consumed = True
                    if request.method == "POST":
                        self.assertEqual(request.url, advisory)
                        response.status_code, response._content = 200, b"{}"
                    else:
                        self.assertIn(request.url, (metadata, mirror))
                        redirect = revalidation_redirect if validator else cold_redirect
                        if redirect and request.url == metadata:
                            response.status_code, response._content = 302, b""
                            response.headers["Location"] = mirror
                        elif validator:
                            response.status_code, response._content = 304, b""
                        else:
                            response.status_code, response._content = 200, json.dumps(packument).encode()
                    return response

                def assert_coverage():
                    evidence = client.query_registry_advisory_evidence([pair], registry)[pair]
                    outcomes.append(evidence.status)
                    if evidence.status == "UNKNOWN":
                        self.assertEqual(evidence.reason, "COVERAGE_UNCONFIRMED")

                with patch.object(client.session.get_adapter(metadata), "send", side_effect=send):
                    with patch("time.time", return_value=self.now):
                        self.assertEqual(client.fetch_npm_metadata(pair[0]), packument)
                        assert_coverage()
                        if legacy:
                            cache_file = next((self.root / label).rglob("*.json"))
                            entry = json.loads(cache_file.read_bytes())
                            entry.pop("directAnonymousOrigin", None)
                            entry["data"]["directAnonymousOrigin"] = True
                            cache_file.write_text(json.dumps(entry), encoding="utf-8")
                        client.npm_cache.clear()
                        self.assertEqual(client.fetch_npm_metadata(pair[0])["name"], pair[0])
                        self.assertEqual(client.metadata_cache_stats(), (1, 1))
                        assert_coverage()
                    with patch("time.time", return_value=self.now + 40):
                        client.npm_cache.clear()
                        self.assertEqual(client.fetch_npm_metadata(pair[0])["name"], pair[0])
                        assert_coverage()
                        client.npm_cache.clear()
                        core._prefetch_registry_metadata(client, [(pair[0], "runtime", pair[1])])
                        assert_coverage()
                expected_gets = [("GET", metadata, None)]
                if cold_redirect:
                    expected_gets.append(("GET", mirror, None))
                expected_gets.append(("GET", metadata, '"fixture"'))
                if revalidation_redirect:
                    expected_gets.append(("GET", mirror, '"fixture"'))
                self.assertEqual([event for event in observed if event[0] == "GET"], expected_gets)
                self.assertEqual(outcomes, expected)

    def test_offline_names_never_reach_public_or_unapproved_endpoints(self):
        import dependency_live_roadmap_generator as core
        registry = "https://example.test/corporate"
        private = "@team/private"
        for selected, approval, corporate, restricted in (
            (registry, registry, "", "1"), (registry, registry + "/other", registry, "1"),
            (registry, registry, registry, "0"),
            *[(public, public, public, "1") for public in (
                "https://registry.npmjs.org", "https://Registry.Yarnpkg.com.:443/npm",
                "https://registry.npmjs．org")],
        ):
            with self.subTest(selected=selected, approval=approval, restricted=restricted):
                client = core.LiveDataClient(selected, timeout=2, batch_size=16, sleep_sec=0)
                self.addCleanup(client.session.close)
                env = {"DEPLOOM_DRAFT_OSV_DIR": str(self.root), "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": restricted,
                       "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": approval, "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": corporate,
                       "DEPLOOM_DRAFT_PUBLIC_NAMES": private, "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@team"}
                with patch.dict(os.environ, env), patch.object(client.session, "request") as request:
                    diagnostics = {}
                    with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                        client.query_osv_versions(private, ["1.0.0"], diagnostics=diagnostics)
                    self.assertEqual(diagnostics["1.0.0"]["reason"], "PRIVATE_SCOPE_EXCLUDED")
                    request.assert_not_called()


    def test_direct_osv_id_and_strongest_rating_survive_reconciliation(self):
        from registry_advisory_evidence import RegistryAdvisory, RegistryAdvisoryEvidence
        known = osv_offline.PairAssessment({"MAL-2026-1": "", "TEST-OTHER": "critical"}, "MISSING_SEVERITY")
        record = RegistryAdvisoryEvidence("AFFECTED", "REGISTRY_EXACT_VERSION", (
            RegistryAdvisory("MAL-2026-1", "low", "*"),
            RegistryAdvisory("MAL-2026-1", "high", "*"),
            RegistryAdvisory("TEST-OTHER", "low", "*"),
        ))
        merged = osv_offline.supplement(known, record)
        self.assertFalse(merged.reason)
        self.assertEqual(merged.findings, {"MAL-2026-1": "high", "TEST-OTHER": "critical"})

    def test_unrated_malware_survives_unknown_and_only_selected_versions_are_published(self):
        import dependency_live_roadmap_generator as core
        db = self.root / (self.digest + ".sqlite")
        with closing(sqlite3.connect(db)) as conn:
            for identifier, version in (("MAL-2025-21003", "1.0.0"), ("MAL-2026-2", "2.0.0"),
                                        ("MAL-2026-3", "3.0.0"), ("MAL-2026-2\\nsecret", "1.0.0")):
                conn.execute("INSERT INTO advisory VALUES (?,?,?,?,?)",
                             ("test-mal", identifier, "", json.dumps([version]), "[]"))
            conn.commit()
        self._publish_fixture_digest()
        registry = "https://example.test/npm"
        project = core.ProjectSpec("synthetic", self.root)
        (self.root / "package.json").write_text(json.dumps({"name": "synthetic", "dependencies": {"test-mal": "1.0.0"}}))
        client = core.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0)
        self.addCleanup(client.session.close)
        client.set_deadline(core.DeadlineClock(None))
        client._metadata_request_context = client.metadata_request_context()[0]
        client.npm_cache["test-mal"] = {"name": "test-mal", "dist-tags": {"latest": "3.0.0"}, "versions": {
            v: {"dist": {"tarball": f"{registry}/test-mal/-/test-mal-{v}.tgz"}} for v in ("1.0.0", "2.0.0", "3.0.0")}}
        with patch.dict(os.environ, {"DEPLOOM_DRAFT_OSV_DIR": str(self.root)}), patch.object(
                client.session, "request", side_effect=AssertionError("unexpected network")):
            with patch.object(client, "registry_version_artifact", return_value={"status": "available"}):
                rows = core.analyze_project(project, client, {}, False, 8, tolerate_registry_failure=True)
            health = core.compute_project_health(rows, "synthetic", None)
            with patch.object(core, "_draft_target_for_major", return_value="2.0.0"):
                plan = core.build_draft_plan({"synthetic": rows}, {"synthetic": project}, {"synthetic": health})
        entry = plan["proposals"][0]["rows"][0]
        evidence = entry["currentSecurityEvidence"]
        self.assertEqual((evidence["status"], evidence["reason"]), ("UNKNOWN", "MISSING_SEVERITY"))
        self.assertEqual(evidence["malwareIds"], ["MAL-2025-21003"])
        self.assertEqual(entry["targetMalwareIds"], ["MAL-2026-2"])
        self.assertNotIn("MAL-2026-3", json.dumps(entry))

    def test_online_range_floor_is_not_an_installed_version(self):
        import dependency_live_roadmap_generator as core
        registry = "https://example.test/npm"
        project = core.ProjectSpec("synthetic", self.root)
        (self.root / "package.json").write_text(json.dumps({"name": "synthetic", "dependencies": {"ranged": "^1.0.0"}}))
        client = core.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0)
        self.addCleanup(client.session.close)
        client.set_deadline(core.DeadlineClock(None))
        client._metadata_request_context = client.metadata_request_context()[0]
        client.npm_cache["ranged"] = {"name": "ranged", "dist-tags": {"latest": "1.1.0"},
            "time": {"1.0.0": "2021-01-01T00:00:00Z", "1.1.0": "2026-01-01T00:00:00Z"}, "versions": {
            v: {"dist": {"tarball": f"{registry}/ranged/-/ranged-{v}.tgz"}} for v in ("1.0.0", "1.1.0")}}
        client.osv_cache["ranged", "1.1.0"] = [{"id": "MAL-2026-2", "database_specific": {"severity": "high"}}]
        with patch.dict(os.environ, {"DEPLOOM_DRAFT_OSV_DIR": "", "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": ""}), patch.object(
                client.session, "request", side_effect=AssertionError("unexpected network")), patch.object(
                client, "registry_version_artifact", return_value={"status": "available"}):
            rows = core.analyze_project(project, client, {}, False, 8, tolerate_registry_failure=True)
            core.enrich_final_registry_security({"synthetic": rows}, client, "")
        self.assertEqual(rows[0].current_security_evidence, {"status": "UNKNOWN", "reason": "CURRENT_VERSION_UNRESOLVED"})
        self.assertEqual(rows[0].malware_by_version, {"1.1.0": ["MAL-2026-2"]})

    def test_published_rows_explain_exact_zero_unresolved_range_and_fixed_source(self):
        import dependency_live_roadmap_generator as core
        registry = "https://example.test/npm"
        project = core.ProjectSpec("synthetic", self.root)
        declarations = {"confirmed": "1.0.0", "ranged": "^1.0.0", "local": "file:../local"}
        (self.root / "package.json").write_text(json.dumps({"name": "synthetic", "dependencies": declarations}))
        client = core.LiveDataClient(registry, timeout=2, batch_size=10, sleep_sec=0)
        self.addCleanup(client.session.close)
        client.set_deadline(core.DeadlineClock(None))
        client._metadata_request_context = client.metadata_request_context()[0]
        for name in ("confirmed", "ranged"):
            client.npm_cache[name] = {"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {
                "1.0.0": {"dist": {"tarball": f"{registry}/{name}/-/{name}-1.0.0.tgz"}}}}
        with patch.dict(os.environ, {"DEPLOOM_DRAFT_OSV_DIR": str(self.root),
                                     "DEPLOOM_DRAFT_PUBLIC_NAMES": "confirmed,ranged"}), patch.object(
                client.session, "request", side_effect=AssertionError("unexpected network")):
            rows = core.analyze_project(project, client, {}, False, 2, tolerate_registry_failure=True)
            core.enrich_final_registry_security({"synthetic": rows}, client, "")
            health = core.compute_project_health(rows, "synthetic", None)
            plan = core.build_draft_plan({"synthetic": rows}, {"synthetic": project}, {"synthetic": health})
        evidence = {row["package"]: row["currentSecurityEvidence"] for row in plan["proposals"][0]["rows"]}
        self.assertEqual(evidence["confirmed"], {"status": "ASSESSED", "source": "OFFLINE_OSV_NPM", "findingCount": 0})
        self.assertEqual(evidence["ranged"], {"status": "UNKNOWN", "reason": "CURRENT_VERSION_UNRESOLVED"})
        self.assertEqual(evidence["local"], {"status": "UNKNOWN", "reason": "NON_REGISTRY_SPEC"})

    def test_private_worker_and_secondary_lookups_require_the_approved_metadata_route(self):
        import dependency_live_roadmap_generator as core
        registry = "https://fixture.example.test/npm"
        private = "@internal/dynamic-peer"
        for offline in ("", str(self.root)):
            for selected, approved, restricted in (
                ("https://registry.npmjs.org", "https://registry.npmjs.org", "1"),
                (registry, registry + "/other", "1"), (registry, "", "1"), (registry, registry, "0"),
            ):
                env = {"DEPLOOM_DRAFT_OSV_DIR": offline, "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@public, @Internal",
                       "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": approved, "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": restricted,
                       "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": selected}
                with self.subTest(offline=bool(offline), selected=selected, restricted=restricted), patch.dict(os.environ, env):
                    client = core.LiveDataClient(selected, timeout=2, batch_size=16, sleep_sec=0)
                    self.addCleanup(client.session.close)
                    worker = core._registry_prefetch_client(client)
                    self.addCleanup(worker.session.close)
                    with patch.object(worker.session, "request") as request:
                        # Includes names first discovered after the project preflight.
                        with self.assertRaisesRegex(core.RegistryInfrastructureError, "PRIVATE_METADATA"):
                            worker._fetch_npm_metadata_result(private)
                        self.assertEqual(worker.registry_exact_version_manifest(private, "1.0.0")[1],
                                         "PRIVATE_METADATA_REGISTRY_UNAPPROVED")
                        with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                            worker.query_osv_versions(private, ["1.0.0"])
                        self.assertEqual(worker.query_registry_advisory_evidence([(private, "1.0.0")], selected)
                                         [private, "1.0.0"].status, "UNKNOWN")
                        release = worker.fetch_release_intelligence(private, {"repository": "https://github.com/example/private"},
                                                                   "1.0.0", "2.0.0")
                        self.assertEqual(release.status, "unavailable")
                        request.assert_not_called()

    def test_approved_private_metadata_does_not_require_or_imply_advisory_approval(self):
        import dependency_live_roadmap_generator as core
        registry = "https://fixture.example.test/npm"
        private = "@internal/example"
        for offline in ("", str(self.root)):
            env = {"DEPLOOM_DRAFT_OSV_DIR": offline, "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@internal",
                   "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": registry, "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
                   "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": "", "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": ""}
            with self.subTest(offline=bool(offline)), patch.dict(os.environ, env):
                client = core.LiveDataClient(registry, timeout=2, batch_size=16, sleep_sec=0)
                self.addCleanup(client.session.close)
                worker = core._registry_prefetch_client(client)
                self.addCleanup(worker.session.close)
                with patch.object(worker.session, "get") as get, patch.object(worker, "_bounded_json", return_value={
                    "name": private, "versions": {"1.0.0": {"dist": {"tarball": registry + "/example.tgz"}}},
                    "dist-tags": {"latest": "1.0.0"},
                }), patch.object(worker.session, "post") as post:
                    get.return_value.status_code = 200
                    get.return_value.headers = {}
                    self.assertEqual(worker.fetch_npm_metadata(private)["name"], private)
                    self.assertFalse(get.call_args.kwargs["allow_redirects"])
                    with self.assertRaises(core.VulnerabilityEvidenceUnavailable):
                        worker.query_osv_versions(private, ["1.0.0"])
                    post.assert_not_called()
