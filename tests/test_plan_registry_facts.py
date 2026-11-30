"""Restricted registry responses can contribute facts to one complete Draft."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import requests

import dependency_live_roadmap_generator as core
from registry_metadata_cache import DirectRegistryPackument, _entry_path, store_packument


REGISTRY = "https://registry.npmjs.org"
PACKAGE = "lodash"
VERSIONS = ("4.17.20", "4.17.21", "4.17.99", "4.18.0", "4.18.1")
HIGH = {"id": "SYNTHETIC-HIGH", "database_specific": {"severity": "HIGH"}}
POLICY = json.dumps({"targetLevel": "yellow", "minLagOkPct": 80, "maxKnownCritical": 0, "maxKnownHigh": 0})


def _packument(name=PACKAGE, versions=VERSIONS, registry=REGISTRY):
    return {
        "name": name,
        "dist-tags": {"latest": versions[-1]},
        "versions": {v: {"name": name, "version": v, "dist": {
            "tarball": f"{registry}/{name}/-/{name.rsplit('/', 1)[-1]}-{v}.tgz",
        }} for v in versions},
        "time": {v: "2026-10-02T00:00:00Z" if v in VERSIONS[-2:] else "2020-01-01T00:00:00Z"
                 for v in versions},
    }


def _assessed(package, queried, **options):
    findings = {v: [HIGH] if package == PACKAGE and v not in VERSIONS[-2:] else [] for v in queried}
    options["diagnostics"].update({
        v: core.severity_evidence_diagnostic(items, package=package, source="ONLINE_OSV")
        for v, items in findings.items()
    })
    return findings


def _response(request, data, headers=None, status=200):
    response = requests.Response()
    response.url = request.url
    response.request = request
    response.status_code = status
    response.headers.update(headers or {})
    response._content = json.dumps(data).encode()
    response._content_consumed = True
    return response


class PlanRegistryFactsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, {
            "DEPLOOM_ACCEPTANCE_POLICY_JSON": POLICY,
            "DEPLOOM_DRAFT_OSV_DIR": "",
            "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "",
            "DEPLOOM_DRAFT_PRIVATE_SCOPES": "",
            "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": "",
            "DEPLOOM_DRAFT_PUBLIC_ADVISORY_FALLBACK": "",
        })
        env.start()
        self.addCleanup(env.stop)

    def _client(self, registry=REGISTRY, *, proxy=False, redirect=True):
        client = core.LiveDataClient(
            registry, timeout=2, batch_size=8, sleep_sec=0, use_system_proxy=proxy,
            metadata_cache_dir=self.root / "cache", metadata_cache_ttl=600,
            allow_registry_metadata_redirects=redirect,
        )
        self.addCleanup(client.session.close)
        client.draft = True
        client.set_deadline(core.DeadlineClock(30))
        return client

    def _project(self, deps=None, *, project_name="fixture", lock=False):
        path = self.root / project_name
        path.mkdir(exist_ok=True)
        dependencies = deps or {PACKAGE: VERSIONS[0]}
        manifest = {"name": project_name, "version": "1.0.0", "dependencies": dependencies}
        (path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
        project = core.ProjectSpec(project_name, path)
        if lock:
            lockfile = path / "package-lock.json"
            lockfile.write_text(json.dumps({
                "name": project_name, "lockfileVersion": 3,
                "packages": {"": manifest, **{
                    f"node_modules/{name}": {"version": version}
                    for name, version in dependencies.items()
                }},
            }), encoding="utf-8")
            project.lockfile_state = {"manager": "npm", "lockfile": str(lockfile)}
        return project

    @staticmethod
    def _scope(client):
        # Let the same behavior assertion run against the exact pre-fix source.
        return getattr(client, "planning_metadata", nullcontext)()

    def _analyze(self, project, client):
        return {project.name: core.analyze_project(project, client, {}, False, 8, tolerate_registry_failure=True)}

    def _plan(self, project, client, by_project):
        health = core.enrich_project_targets(by_project)
        core.apply_decision_contract_targets(by_project, client)
        core.plan_executable_actions(by_project, client, immutable_targets=False)
        core.capture_desired_targets(by_project)
        core.enrich_registry_target_evidence(by_project, client)
        core.resolve_peer_compatibility(by_project, client, modes=("default",), apply_results=True)
        core._draft_mirror_solver_resolution(by_project, solved_modes=("default",))
        core.enrich_registry_target_evidence(by_project, client, allow_target_mutation=False)
        self.assertEqual([], core.validate_final_peer_assignment(by_project, client))
        return core.build_draft_plan(by_project, {project.name: project}, health)["proposals"][0]

    def test_complete_cap8_plan_uses_fresh_nonretained_facts(self):
        project = self._project(lock=True)
        packument = _packument()
        for headers in (
            {},
            {"Cache-Control": "no-store"},
            {"Cache-Control": "no-cache"},
            {"Cache-Control": "public,max-age=300", "Set-Cookie": "test-cookie=offered"},
        ):
            with self.subTest(headers=headers):
                client = self._client(proxy=True)
                requests_seen = []

                def send(_session, request, **_kwargs):
                    self.assertEqual(("GET", f"{REGISTRY}/{PACKAGE}"), (request.method, request.url))
                    requests_seen.append(request.url)
                    return _response(request, packument, headers)

                with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                    client, "query_osv_versions", side_effect=_assessed,
                ):
                    rows = self._analyze(project, client)
                    row, = rows[project.name]
                    self.assertEqual(("package-lock.json", "H:1", "4.18.0"),
                                     (row.current_source, row.current_vulns, row.min_no_high))
                    self.assertFalse(row.candidate_search_truncated)
                    plan = self._plan(project, client, rows)
                    final, = plan["rows"]
                    self.assertEqual(("proposed", "4.18.0", "feasible"),
                                     (final["status"], final["target"], plan["health"]["postPlanGoal"]))
                    self.assertEqual("planning-only", row.registry_artifacts["4.18.0"]["status"])
                    self.assertEqual(1, len(requests_seen))
                    if headers:
                        self.assertNotIn(PACKAGE, client.npm_cache)
                        self.assertEqual({}, client.registry_artifact_cache)
                        self.assertEqual(packument, client.fetch_npm_metadata(PACKAGE))
                        self.assertEqual(packument, client.fetch_npm_metadata(PACKAGE))
                        self.assertEqual(3, len(requests_seen))
                if headers:
                    self.assertIsNone(core._planning_registry_metadata(client, row))
                    self.assertEqual([], list((self.root / "cache").rglob("*.json")))

    def test_same_plan_reads_the_peer_constraints_from_the_restricted_versions(self):
        peer = "fixture-peer"
        project = self._project({PACKAGE: VERSIONS[0], peer: "1.0.0"}, lock=True)
        packument = _packument()
        packument["versions"]["4.18.0"]["peerDependencies"] = {peer: "^2.0.0"}
        packument["versions"]["4.18.1"]["peerDependencies"] = {peer: "^1.0.0"}
        packuments = {PACKAGE: packument, peer: _packument(peer, ("1.0.0",))}

        def send(_session, request, **_kwargs):
            name = request.url.removeprefix(REGISTRY + "/")
            return _response(request, packuments[name], {"Cache-Control": "no-store"})

        client = self._client(proxy=True)
        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ):
            rows = self._analyze(project, client)
            row = next(row for row in rows[project.name] if row.name == PACKAGE)
            self.assertEqual([(peer, "^2.0.0", False)], core._peer_entries(row, "4.18.0", client))
            self.assertEqual([(peer, "^1.0.0", False)], core._peer_entries(row, "4.18.1", client))
            plan = self._plan(project, client, rows)
            final = next(item for item in plan["rows"] if item["package"] == PACKAGE)
            self.assertEqual(("proposed", "4.18.1"), (final["status"], final["target"]))

    def test_changed_context_and_project_scope_make_planning_facts_unavailable(self):
        client = self._client()
        project = self._project()

        def send(_session, request, **_kwargs):
            return _response(request, _packument(), {"Cache-Control": "no-store"})

        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ):
            row, = self._analyze(project, client)[project.name]
            self.assertEqual("4.18.0", row.min_no_high)
            self.assertIsNotNone(core._planning_registry_metadata(client, row))
            self.assertIsNone(core._planning_registry_metadata(client, replace(row, project="another")))
            self.assertIsNone(core._planning_registry_metadata(client, replace(row, package_dir=str(self.root))))
            client.session.headers["Authorization"] = "fixture-other-principal"
            self.assertIsNone(core._planning_registry_metadata(client, row))
            del client.session.headers["Authorization"]
            self.assertIsNone(core._planning_registry_metadata(client, row))
        with self._scope(client):
            self.assertIsNone(core._planning_registry_metadata(client, row))

    def test_unknown_or_authenticated_cookie_context_and_redirect_fail_closed(self):
        project = self._project()
        for profile in ("authorization", "ambient-header", "path-cookie", "proxy-auth", "unknown", "non-public", "redirect"):
            with self.subTest(profile=profile):
                registry = "https://fixture.invalid/npm" if profile == "non-public" else REGISTRY
                client = self._client(registry)
                if profile == "authorization":
                    client.session.headers["Authorization"] = "fixture-a"
                elif profile == "ambient-header":
                    client.session.headers["X-Synthetic-Token"] = "fixture-a"
                elif profile == "path-cookie":
                    client.session.cookies.set("fixture", "pre-existing", domain="registry.npmjs.org", path="/unrelated")
                elif profile == "proxy-auth":
                    client.session.proxies["https"] = "http://fixture:fixture@proxy.invalid:8080"
                elif profile == "unknown":
                    client.session.hooks["response"].append(lambda response, **_: response)
                used_active_session = []

                def send(session, request, **_kwargs):
                    used_active_session.append(session is client.session)
                    if profile == "authorization":
                        self.assertEqual("fixture-a", request.headers.get("Authorization"))
                    if profile == "ambient-header":
                        self.assertEqual("fixture-a", request.headers.get("X-Synthetic-Token"))
                    result = _response(request, _packument(registry=registry), {"Cache-Control": "no-store"})
                    if profile == "redirect":
                        result.history.append(_response(request, {}, status=302))
                    else:
                        session.cookies.set("synthetic", "accepted", path="/")
                    return result

                with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                    client, "query_osv_versions", side_effect=_assessed,
                ) as assess:
                    row, = self._analyze(project, client)[project.name]
                    self.assertEqual("registry-failed", row.draft_unknown)
                    self.assertEqual("UNKNOWN", row.current_security_evidence["status"])
                    assess.assert_not_called()
                    self.assertNotIn(PACKAGE, client.npm_cache)
                self.assertEqual([profile != "redirect"], used_active_session)

    def test_revalidated_restricted_response_has_only_in_plan_proof(self):
        client = self._client()
        project = self._project()
        packument = _packument()
        context, _ = client.metadata_request_context()
        store_packument(client.metadata_cache_dir, REGISTRY, PACKAGE, DirectRegistryPackument(packument),
                        context=context, now=time.time() - 700, validators={"ETag": '"old-fixture"'})
        entry = _entry_path(client.metadata_cache_dir, REGISTRY, PACKAGE, context)
        receipt = entry.read_bytes()

        def send(_session, request, **_kwargs):
            self.assertEqual(request.headers["If-None-Match"], '"old-fixture"')
            return _response(request, {}, {"Cache-Control": "no-store"}, status=304)

        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ):
            row, = self._analyze(project, client)[project.name]
            facts = core._planning_registry_metadata(client, row)
            self.assertEqual("4.18.0", row.min_no_high)
            self.assertFalse(core._has_direct_packument_proof(facts))
            self.assertNotIn(PACKAGE, client.npm_cache)
            self.assertEqual(receipt, entry.read_bytes())

    def test_exact_refresh_stays_scoped_to_unchanged_credentials(self):
        project = self._project(lock=True)
        initial = _packument(versions=(VERSIONS[0], VERSIONS[-1]))
        target = VERSIONS[-2]
        record = _packument()["versions"][target]
        for rotated in (None, "headers", "body"):
            with self.subTest(rotated=rotated):
                client = self._client()
                calls = []

                def send(session, request, **_kwargs):
                    calls.append(request.url)
                    if request.url == f"{REGISTRY}/{PACKAGE}":
                        return _response(request, initial, {"Cache-Control": "no-store"})
                    self.assertEqual(f"{REGISTRY}/{PACKAGE}/{target}", request.url)
                    result = _response(request, record, {"Cache-Control": "no-store"})
                    if rotated == "headers":
                        session.headers["Authorization"] = "synthetic-rotated"
                    elif rotated == "body":
                        original = result.iter_content

                        def read(*args, **kwargs):
                            session.proxies["https"] = "http://127.0.0.1:9"
                            yield from original(*args, **kwargs)

                        result.iter_content = read
                    return result

                with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                    client, "query_osv_versions", side_effect=_assessed,
                ), patch.dict(os.environ, {"DEPLOOM_BASELINE_INTENT_JSON": json.dumps({
                    "objective": core.EXPLICIT_VERSIONS, "exactTargets": {PACKAGE: target},
                })}):
                    rows = self._analyze(project, client)
                    row, = rows[project.name]
                    core.apply_decision_contract_targets(rows, client)
                    self.assertEqual(target if not rotated else core.NO_ACTION, row.target_default)
                    if rotated:
                        self.assertIn("EXACT_VERSION_REQUEST_CONTEXT_CHANGED", row.target_default_reason)
                    else:
                        self.assertIn(target, core._planning_registry_metadata(client, row)["versions"])
                    self.assertNotIn(PACKAGE, client.npm_cache)
                    self.assertEqual(2, len(calls))

    def test_exact_supplement_from_cacheable_original_is_never_reused(self):
        project = self._project(lock=True)
        initial = _packument(versions=(VERSIONS[0], VERSIONS[-1]))
        target = VERSIONS[-2]
        record = _packument()["versions"][target]
        for index, headers in enumerate((
            {},
            {"Cache-Control": "no-store"},
            {"Cache-Control": "no-cache"},
            {"Set-Cookie": "test-cookie=offered"},
        )):
            with self.subTest(headers=headers):
                client = self._client()
                client.metadata_cache_dir = self.root / f"exact-cache-{index}"
                calls = []

                def send(_session, request, **_kwargs):
                    calls.append(request.url)
                    if request.url == f"{REGISTRY}/{PACKAGE}":
                        return _response(request, initial)
                    self.assertEqual(f"{REGISTRY}/{PACKAGE}/{target}", request.url)
                    return _response(request, record, headers)

                with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                    client, "query_osv_versions", side_effect=_assessed,
                ), patch.dict(os.environ, {"DEPLOOM_BASELINE_INTENT_JSON": json.dumps({
                    "objective": core.EXPLICIT_VERSIONS, "exactTargets": {PACKAGE: target},
                })}):
                    rows = self._analyze(project, client)
                    row, = rows[project.name]
                    saved = client.npm_cache[PACKAGE]
                    core.apply_decision_contract_targets(rows, client)
                    self.assertEqual(target, row.target_default)
                    core.capture_desired_targets(rows)
                    self.assertEqual([target, VERSIONS[0]], core._candidate_domain(row, "default", client))
                    self.assertEqual(initial, client.fetch_npm_metadata(PACKAGE))
                    self.assertEqual(initial, client.fetch_npm_metadata(PACKAGE))
                    self.assertIs(saved, client.npm_cache[PACKAGE])
                    other = replace(row, project="other-project", package_dir=str(self.root))
                    self.assertNotIn(target, core._planning_registry_metadata(client, other)["versions"])
                    worker = core._registry_prefetch_client(client)
                    self.addCleanup(worker.session.close)
                    self.assertEqual(initial, worker.fetch_npm_metadata(PACKAGE))
                    self.assertEqual(2, len(calls))
                self.assertNotIn(target, core._planning_registry_metadata(client, row)["versions"])

    def test_path_scoped_credentials_block_exact_lookup_before_dispatch(self):
        project = self._project(lock=True)
        client = self._client()
        initial = _packument(versions=(VERSIONS[0], VERSIONS[-1]))
        target = VERSIONS[-2]
        record = _packument()["versions"][target]
        client.session.cookies.set("synthetic", "exact-only", domain="registry.npmjs.org",
                                   path=f"/{PACKAGE}/{target}")
        calls = []

        def send(_session, request, **_kwargs):
            calls.append(request.url)
            if request.url == f"{REGISTRY}/{PACKAGE}":
                self.assertNotIn("Cookie", request.headers)
                return _response(request, initial)
            self.assertIn("Cookie", request.headers)
            return _response(request, record, {"Cache-Control": "no-store"})

        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ), patch.dict(os.environ, {"DEPLOOM_BASELINE_INTENT_JSON": json.dumps({
            "objective": core.EXPLICIT_VERSIONS, "exactTargets": {PACKAGE: target},
        })}):
            rows = self._analyze(project, client)
            row, = rows[project.name]
            core.apply_decision_contract_targets(rows, client)
            self.assertEqual(core.NO_ACTION, row.target_default)
            self.assertIn("EXACT_VERSION_REQUEST_CONTEXT_CHANGED", row.target_default_reason)
            self.assertEqual([f"{REGISTRY}/{PACKAGE}"], calls)
            self.assertEqual(initial, client.fetch_npm_metadata(PACKAGE))

    def test_exact_absence_requires_unchanged_lookup_context(self):
        project = self._project(lock=True)
        initial = _packument(versions=(VERSIONS[0], VERSIONS[-1]))
        target = VERSIONS[-2]
        for status_code in (404, 410):
            for change in (None, "cookie", "privacy"):
                with self.subTest(status=status_code, change=change):
                    client = self._client()
                    client.metadata_cache_ttl = 0
                    calls = []
                    closed = []

                    def send(session, request, **_kwargs):
                        calls.append(request.url)
                        if request.url == f"{REGISTRY}/{PACKAGE}":
                            return _response(request, initial)
                        self.assertEqual(f"{REGISTRY}/{PACKAGE}/{target}", request.url)
                        response = _response(request, {}, status=status_code)
                        if change == "cookie":
                            session.cookies.set("synthetic", "new-principal", domain="registry.npmjs.org",
                                                path=f"/{PACKAGE}/{target}")
                        elif change == "privacy":
                            os.environ["DEPLOOM_DRAFT_PRIVATE_SCOPES"] = "@changed"
                        close = response.close

                        def close_response():
                            closed.append(status_code)
                            close()

                        response.close = close_response
                        return response

                    with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                        client, "query_osv_versions", side_effect=_assessed,
                    ), patch.dict(os.environ, {"DEPLOOM_BASELINE_INTENT_JSON": json.dumps({
                        "objective": core.EXPLICIT_VERSIONS, "exactTargets": {PACKAGE: target},
                    }), "DEPLOOM_DRAFT_PRIVATE_SCOPES": ""}):
                        rows = self._analyze(project, client)
                        row, = rows[project.name]
                        core.apply_decision_contract_targets(rows, client)
                        self.assertEqual(core.NO_ACTION, row.target_default)
                        expected = ("EXACT_VERSION_REQUEST_CONTEXT_CHANGED" if change
                                    else "EXACT_VERSION_NOT_PUBLISHED")
                        self.assertIn(expected, row.target_default_reason)
                        self.assertEqual(change is None, "EXACT_VERSION_NOT_PUBLISHED" in row.target_default_reason)
                        self.assertEqual([f"{REGISTRY}/{PACKAGE}", f"{REGISTRY}/{PACKAGE}/{target}"], calls)
                        self.assertEqual([status_code], closed)
                        self.assertNotIn(target, client.npm_cache[PACKAGE]["versions"])

    def test_transport_change_while_streaming_cannot_label_the_response_for_a_new_route(self):
        project = self._project()
        for index, headers in enumerate(({}, {"Cache-Control": "no-store"})):
            with self.subTest(headers=headers):
                client = self._client()
                client.metadata_cache_dir = self.root / f"stream-cache-{index}"
                streamed = []

                def send(session, request, **_kwargs):
                    result = _response(request, _packument(), headers)
                    original = result.iter_content

                    def read(*args, **kwargs):
                        for chunk in original(*args, **kwargs):
                            if not streamed:
                                session.proxies["https"] = "http://127.0.0.1:9"
                                streamed.append(True)
                            yield chunk

                    result.iter_content = read
                    return result

                with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
                    client, "query_osv_versions", side_effect=_assessed,
                ) as assess:
                    row, = self._analyze(project, client)[project.name]
                    self.assertEqual([True], streamed)
                    self.assertEqual("registry-failed", row.draft_unknown)
                    self.assertEqual("UNKNOWN", row.current_security_evidence["status"])
                    self.assertIsNone(core._planning_registry_metadata(client, row))
                    self.assertNotIn(PACKAGE, client.npm_cache)
                    self.assertEqual([], list(client.metadata_cache_dir.rglob("*.json")))
                    assess.assert_not_called()

    def test_same_plan_rejects_changed_typed_peer_obligations(self):
        project = self._project()
        client = self._client()
        for value in (1, True):
            packument = _packument()
            release = packument["versions"]["4.18.0"]
            release["peerDependencies"] = {"fixture-peer": "^2.0.0"}
            release["peerDependenciesMeta"] = {"fixture-peer": {"optional": value}}
            if value is True:
                after = packument
            else:
                before = packument
        self.assertEqual(before, after, "Python mappings treat 1 and True as equal")
        bodies = iter((before, after))

        def send(_session, request, **_kwargs):
            return _response(request, next(bodies), {"Cache-Control": "no-store"})

        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ):
            first, = self._analyze(project, client)[project.name]
            self.assertEqual([("fixture-peer", "^2.0.0", False)], core._peer_entries(first, "4.18.0", client))
            second, = self._analyze(project, client)[project.name]
            self.assertEqual("registry-failed", second.draft_unknown)
            self.assertIsNone(core._planning_registry_metadata(client, first))

    def test_restricted_304_rejects_stale_redirected_subject(self):
        client = self._client()
        project = self._project()
        context, _ = client.metadata_request_context()
        store_packument(client.metadata_cache_dir, REGISTRY, PACKAGE, _packument(),
                        context=context, now=time.time() - 700, validators={"ETag": '"redirected-fixture"'})
        entry = _entry_path(client.metadata_cache_dir, REGISTRY, PACKAGE, context)
        receipt = entry.read_bytes()
        self.assertFalse(json.loads(receipt)["directAnonymousOrigin"])

        def send(_session, request, **_kwargs):
            self.assertEqual(request.headers["If-None-Match"], '"redirected-fixture"')
            return _response(request, {}, {"Cache-Control": "no-store"}, status=304)

        with self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ) as assess:
            row, = self._analyze(project, client)[project.name]
            self.assertEqual("registry-failed", row.draft_unknown)
            self.assertIsNone(core._planning_registry_metadata(client, row))
            self.assertNotIn(PACKAGE, client.npm_cache)
            self.assertEqual(receipt, entry.read_bytes())
            assess.assert_not_called()

    def test_offline_lock_record_does_not_elevate_restricted_metadata_to_osv_proof(self):
        project = self._project(lock=True)
        client = self._client()

        def send(_session, request, **_kwargs):
            self.assertEqual(f"{REGISTRY}/{PACKAGE}", request.url)
            return _response(request, _packument(), {"Cache-Control": "no-store"})

        with self._scope(client), patch.object(requests.Session, "send", send), patch.dict(
            os.environ, {"DEPLOOM_DRAFT_OSV_DIR": str(self.root / "synthetic-edition")},
        ), patch.object(core.osv_offline, "assess", side_effect=lambda _p, _n, versions, *_a, **_kw: {
            version: core.osv_offline.PairAssessment(reason="PUBLIC_PACKAGE_UNCONFIRMED")
            for version in versions
        }):
            row, = self._analyze(project, client)[project.name]
            self.assertEqual("package-lock.json", row.current_source)
            self.assertEqual("4.17.20", row.current_version)
            self.assertEqual("UNKNOWN", row.current_security_evidence["status"])
            self.assertEqual("PUBLIC_PACKAGE_UNCONFIRMED", row.current_security_evidence["reason"])
            self.assertFalse(core.target_is_action(row.min_no_high))
            self.assertIsNotNone(core._planning_registry_metadata(client, row))

    def test_approved_private_planning_facts_do_not_confirm_empty_advisory(self):
        registry = "https://fixture.invalid/npm"
        name = "@fixture/private"
        versions = ("1.0.0", "1.1.0")
        project = self._project({name: versions[0]}, lock=True)
        client = self._client(registry, redirect=False)
        requests_seen = []

        def send(_session, request, **_kwargs):
            requests_seen.append((request.method, request.url))
            if request.method == "GET":
                self.assertEqual(f"{registry}/@fixture%2Fprivate", request.url)
                return _response(request, _packument(name, versions, registry), {"Cache-Control": "no-store"})
            self.assertEqual(f"{registry}/-/npm/v1/security/advisories/bulk", request.url)
            return _response(request, {})

        with patch.dict(os.environ, {
            "DEPLOOM_DRAFT_PRIVATE_SCOPES": "@fixture",
            "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1",
            "DEPLOOM_DRAFT_PRIVATE_METADATA_REGISTRY": registry,
            "DEPLOOM_DRAFT_REGISTRY_ADVISORY_SOURCE": registry,
            "DEPLOOM_DRAFT_CORPORATE_ADVISORY_SOURCE": registry,
        }), self._scope(client), patch.object(requests.Session, "send", send), patch.object(
            client, "query_osv_versions", side_effect=_assessed,
        ):
            row, = self._analyze(project, client)[project.name]
            self.assertEqual(name, core._planning_registry_metadata(client, row)["name"])
            pair = name, versions[0]
            evidence = client.query_registry_advisory_evidence([pair], registry)[pair]
            self.assertEqual(("UNKNOWN", "COVERAGE_UNCONFIRMED"), (evidence.status, evidence.reason))
            self.assertNotIn(name, client.npm_cache)
            self.assertEqual([], list(client.metadata_cache_dir.rglob("*.json")))
            self.assertEqual(["GET", "POST"], [method for method, _ in requests_seen])


if __name__ == "__main__":
    unittest.main()
