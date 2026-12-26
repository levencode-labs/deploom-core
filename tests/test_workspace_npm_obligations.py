import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from npm_platform_obligations import NpmPlatformEvidenceError, observe_node_host, verify_platform_absence
from reparse_materialization import _create_junction
from resolved_dependency_state import (
    MaterializedDependencyObligationError,
    _canonical_hash,
    observe_npm_dependency_obligations,
)
from workspace_npm_obligations import compile_npm_workspace_obligations, guard_workspace_install_inputs
from workspace_npm_preflight import WORKSPACE_NPM_POLICY


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class WorkspacePhysicalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        root = {"name": "control", "version": "1.0.0", "workspaces": ["apps/*"],
                "dependencies": {"a": "1.0.0", "react": "19.0.0"}}
        member = {"name": "a", "version": "1.0.0", "dependencies": {"react": "18.3.1"},
                  "peerDependencies": {"optional": "*"}, "peerDependenciesMeta": {"optional": {"optional": True}}}
        self.manifests = {".": encode(root), "apps/a": encode(member)}
        self.packages = {"": root, "apps/a": member, "node_modules/a": {"link": True, "resolved": "apps/a"},
                         "node_modules/react": {"version": "19.0.0"},
                         "apps/a/node_modules/react": {"version": "18.3.1"}}
        self.lock = encode({"lockfileVersion": 3, "packages": self.packages})
        self.identity = {"baselineLockSha256": digest(self.lock), "registrySha256": "c" * 64,
                         "nodeBinarySha256": "d" * 64, "npmEntrypointSha256": "e" * 64,
                         "npmPolicy": ["install", "--package-lock-only", *WORKSPACE_NPM_POLICY],
                         "candidateManifestSha256": {owner: digest(raw) for owner, raw in self.manifests.items()}}
        self.record = {"identity": self.identity, "receipt": {
            "authority": "LOCKFILE_ONLY", "status": "RESOLUTION_PASSED",
            "baselineLockSha256": digest(self.lock), "candidateLockSha256": digest(self.lock),
            "resolverIdentitySha256": digest(encode(self.identity)),
            "lockDelta": {"code": "LOCK_IMPACT_CLOSURE_MATCH"},
        }}
        (self.root / "package-lock.json").write_bytes(self.lock)
        for owner, manifest in self.manifests.items():
            self.write(self.root / owner / "package.json", manifest)
        for location in ("node_modules/react", "apps/a/node_modules/react"):
            self.write(self.root / location / "package.json", encode({"name": "react", **self.packages[location]}))

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def link(self, owner):
        path = self.root / "node_modules/a"
        if os.name == "nt":
            _create_junction(path, self.root / owner)
        else:
            path.symlink_to(self.root / owner, target_is_directory=True)

    def observe(self, plan=None):
        if plan is None:
            plan = compile_npm_workspace_obligations(self.lock, self.lock, self.manifests, self.record)
        return observe_npm_dependency_obligations(
            self.root, plan, source_origin_digest="a" * 64, resolved_state_key="b" * 64)

    def test_expected_link_and_nested_owner_resolve(self):
        self.link("apps/a")
        report = self.observe()
        self.assertEqual(report["workspaceOwnerCount"], 2)
        self.assertEqual(report["workspaceLinkCount"], 1)
        self.assertEqual(report["instanceCount"], 2)
        self.assertFalse(report["fullAcceptance"])

    def test_wrong_in_root_link_is_rejected(self):
        (self.root / "apps/other").mkdir()
        self.link("apps/other")
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "WORKSPACE_LINK_MISMATCH"):
            self.observe()

    def test_owned_manifest_bytes_and_nested_version_are_guarded(self):
        self.link("apps/a")
        member = self.root / "apps/a/package.json"
        member.write_bytes(self.manifests["apps/a"] + b" ")
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "MANIFEST_DRIFT"):
            self.observe()
        member.write_bytes(self.manifests["apps/a"])
        self.write(self.root / "apps/a/node_modules/react/package.json", encode({"name": "react", "version": "19.0.0"}))
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "IDENTITY_MISMATCH"):
            self.observe()

    def test_existing_nested_tree_is_not_removable_by_frozen_install(self):
        plan = compile_npm_workspace_obligations(self.lock, self.lock, self.manifests, self.record)
        root_package = self.root / "node_modules/react/package.json"
        root_package.unlink()
        root_package.parent.rmdir()
        nested = self.root / "apps/a/node_modules/react/package.json"
        original = nested.read_bytes()
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "EXISTING_TREE_REQUIRES_RECOVERABLE_STAGING"):
            guard_workspace_install_inputs(self.root, plan, self.lock)
        self.assertEqual(nested.read_bytes(), original)

    def test_frozen_install_requires_exact_bound_root_npmrc(self):
        for location in ("node_modules/react", "apps/a/node_modules/react"):
            (self.root / location / "package.json").unlink()
            (self.root / location).rmdir()
        config = self.root / ".npmrc"
        config.write_bytes(b"save-exact=true\n")
        unbound = compile_npm_workspace_obligations(self.lock, self.lock, self.manifests, self.record)
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTALL_NPMRC_UNSUPPORTED"):
            guard_workspace_install_inputs(self.root, unbound, self.lock)
        self.identity["rootNpmrcSha256"] = digest(config.read_bytes())
        self.record["receipt"]["resolverIdentitySha256"] = digest(encode(self.identity))
        plan = compile_npm_workspace_obligations(self.lock, self.lock, self.manifests, self.record)
        self.assertEqual(self.identity["rootNpmrcSha256"], plan["rootNpmrcSha256"])
        guard_workspace_install_inputs(self.root, plan, self.lock)

        for replacement in (b"save-exact=true\r\n", b"save-exact=false\n"):
            config.write_bytes(replacement)
            with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTALL_NPMRC_DRIFT"):
                guard_workspace_install_inputs(self.root, plan, self.lock)
        config.unlink()
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTALL_NPMRC_DRIFT"):
            guard_workspace_install_inputs(self.root, plan, self.lock)

    def test_receipt_is_bound_to_exact_candidate_lock(self):
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "RESOLVER_EVIDENCE_UNBOUND"):
            compile_npm_workspace_obligations(self.lock, self.lock + b" ", self.manifests, self.record)

    def platform_fixture(self):
        self.host = {"platform": "win32", "arch": "x64", "nodeSha256": self.identity["nodeBinarySha256"]}
        self.probe = self.enterContext(patch("npm_platform_obligations.observe_node_host", return_value=self.host))
        self.foreign = "apps/a/node_modules/@example/linux"
        self.arm = "node_modules/@example/win-arm"
        self.native = "node_modules/@example/win-x64"
        registry = "https://registry.npmjs.org/"
        self.identity["registrySha256"] = digest(registry.encode())
        self.packages["apps/a"]["optionalDependencies"] = {}
        self.archive_dir = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.archives = {}
        for path, target_os, arch in ((self.foreign, "linux", "x64"), (self.arm, "win32", "arm64"),
                                      (self.native, "win32", "x64")):
            name = "@example/" + path.rsplit("/", 1)[-1]
            self.packages["apps/a"]["optionalDependencies"][name] = "1.0.0"
            self.packages[path] = {"version": "1.0.0", "optional": True, "os": [target_os], "cpu": [arch],
                                   "resolved": f"{registry}{name}/-/{name.rsplit('/', 1)[-1]}-1.0.0.tgz"}
            self.make_archive(path, {"name": name, "version": "1.0.0", "os": [target_os], "cpu": [arch]})
        self.write(self.root / self.native / "package.json", encode({"name": "@example/win-x64", "version": "1.0.0"}))

    def make_archive(self, path, manifest):
        buffer = io.BytesIO()
        data = encode(manifest)
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            entry = tarfile.TarInfo("package/package.json")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        raw = buffer.getvalue()
        sha512 = hashlib.sha512(raw).digest()
        self.packages[path]["integrity"] = "sha512-" + base64.b64encode(sha512).decode("ascii")
        self.archives[path] = self.archive_dir / (sha512.hex() + ".tgz")
        self.archives[path].write_bytes(raw)

    def platform_plan(self, baseline=None, *, use_archives=True):
        self.lock = encode({"lockfileVersion": 3, "packages": self.packages})
        baseline = self.lock if baseline is None else baseline
        self.identity["baselineLockSha256"] = digest(baseline)
        for owner in self.manifests:
            self.manifests[owner] = encode(self.packages["" if owner == "." else owner])
            self.write(self.root / owner / "package.json", self.manifests[owner])
        self.identity["candidateManifestSha256"] = {owner: digest(raw) for owner, raw in self.manifests.items()}
        self.record["receipt"].update(
            baselineLockSha256=digest(baseline), candidateLockSha256=digest(self.lock),
            resolverIdentitySha256=digest(encode(self.identity)),
        )
        self.write(self.root / "package-lock.json", self.lock)
        return compile_npm_workspace_obligations(
            baseline, self.lock, self.manifests, self.record,
            platform_archive_dir=self.archive_dir if use_archives else None,
        )

    def test_platform_absence_preserves_denominator_and_requires_matching_win32_package(self):
        self.platform_fixture()
        self.link("apps/a")
        plan = self.platform_plan()
        report = self.observe(plan)
        self.assertEqual(report["instanceCount"], 5)
        self.assertEqual(report["observedInstanceCount"], 3)
        self.assertEqual(report["platformInapplicableInstanceCount"], 2)
        self.assertFalse(report["fullAcceptance"])
        proof = {item["path"]: item for item in report["platformInapplicableInstances"]}
        self.assertEqual(set(proof), {self.foreign, self.arm})
        self.assertEqual(proof[self.foreign]["incoming"][0]["owner"], "apps/a")
        self.assertEqual(proof[self.foreign]["basis"], "UNCHANGED_RESOLVER_BOUND_NPM_V3_LOCK_AND_SRI_ARCHIVE")
        self.assertEqual(proof[self.foreign]["archiveSha256"], digest(self.archives[self.foreign].read_bytes()))
        self.assertNotIn(str(self.archive_dir), json.dumps(report))
        physical = self.root / self.native
        (physical / "package.json").unlink()
        physical.rmdir()
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTANCE_SET_MISMATCH") as failure:
            self.observe(plan)
        self.assertEqual(json.loads(str(failure.exception).split(": ", 1)[1]), {"missing": [self.native], "extra": []})

    def test_platform_absence_rejects_presence_and_hoisted_fallback(self):
        self.platform_fixture()
        self.link("apps/a")
        plan = self.platform_plan()
        present = self.root / self.foreign
        manifest = encode({"name": "@example/linux", "version": "1.0.0"})
        self.write(present / "package.json", manifest)
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTANCE_SET_MISMATCH") as failure:
            self.observe(plan)
        self.assertEqual(json.loads(str(failure.exception).split(": ", 1)[1]), {"missing": [], "extra": [self.foreign]})
        (present / "package.json").unlink()
        present.rmdir()
        fallback = "node_modules/@example/linux"
        self.packages[fallback] = {"version": "1.0.0"}
        self.write(self.root / fallback / "package.json", manifest)
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "PLATFORM_EDGE_SHADOWED"):
            self.observe(self.platform_plan())

    def test_default_does_not_probe_node_or_waive_optional_slots(self):
        self.platform_fixture()
        self.link("apps/a")
        plan = self.platform_plan(use_archives=False)
        self.assertNotIn("platformAbsenceProof", plan)
        self.assertNotIn("workspacePlatformArchiveDir", plan)
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "INSTANCE_SET_MISMATCH"):
            self.observe(plan)
        self.probe.assert_not_called()

    def test_archive_missing_corrupt_or_disagreeing_fails_closed(self):
        self.platform_fixture()
        plan = self.platform_plan()
        archive = self.archives[self.foreign]
        archive.write_bytes(b"corrupt")
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "DEPENDENCY_OBLIGATION_PLATFORM_UNPROVEN") as corrupt:
            self.observe(plan)
        self.assertIn("ARTIFACT_SRI_MISMATCH", str(corrupt.exception.__cause__))
        archive.unlink()
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "WORKSPACE_OBLIGATION_PLATFORM_UNPROVEN") as missing:
            self.platform_plan()
        self.assertIn("ARCHIVE_SIZE", str(missing.exception.__cause__))
        self.make_archive(self.foreign, {"name": "@example/linux", "version": "1.0.0", "os": ["win32"], "cpu": ["x64"]})
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "WORKSPACE_OBLIGATION_PLATFORM_UNPROVEN") as disagreement:
            self.platform_plan()
        self.assertIn("ARTIFACT_PLATFORM_MISMATCH", str(disagreement.exception.__cause__))

    def test_aggregate_workspace_archive_budget(self):
        self.platform_fixture()
        required_bytes = sum(self.archives[path].stat().st_size for path in (self.foreign, self.arm))
        with patch("npm_platform_obligations.total_archive_budget", return_value=required_bytes - 1):
            with self.assertRaisesRegex(MaterializedDependencyObligationError, "WORKSPACE_OBLIGATION_PLATFORM_UNPROVEN"):
                self.platform_plan()
        with patch("npm_platform_obligations.total_archive_budget", return_value=required_bytes):
            self.assertEqual(set(self.platform_plan()["platformAbsenceProof"]), {self.foreign, self.arm})

    def test_probe_never_launches_node_with_a_different_resolver_hash(self):
        node = self.root / "node.exe"
        node.write_bytes(b"other Node")
        with patch("npm_platform_obligations.shutil.which", return_value=str(node)), patch(
                "verification_process_supervisor.run_supervised") as run:
            with self.assertRaisesRegex(NpmPlatformEvidenceError, "HOST_CHANGED"):
                observe_node_host(expected_node_sha256=self.identity["nodeBinarySha256"])
            rules = {
                "schemaVersion": 1, "kind": "NPM_V3_SRI_PLATFORM_ABSENCE_V1",
                "host": {"platform": "win32", "arch": "x64", "nodeSha256": self.identity["nodeBinarySha256"]},
                "artifacts": [{"instance": "node_modules/foreign", "archivePath": str(self.root / "foreign.tgz")}],
            }
            with self.assertRaisesRegex(NpmPlatformEvidenceError, "HOST_CHANGED"):
                verify_platform_absence({"lockfileVersion": 3}, rules)
            run.assert_not_called()

    def test_unknown_host_and_registry_do_not_prove_omission(self):
        self.platform_fixture()
        for host in ({**self.host, "platform": "linux"}, {**self.host, "arch": "unknown"},
                     {**self.host, "nodeSha256": "0" * 64}):
            self.probe.return_value = host
            with self.subTest(host=host):
                self.assertNotIn("platformAbsenceProof", self.platform_plan())
        self.probe.return_value = self.host
        self.identity["registrySha256"] = "0" * 64
        self.assertNotIn("platformAbsenceProof", self.platform_plan())

    def test_mixed_incoming_and_changed_declaration_or_record_do_not_prove_omission(self):
        self.platform_fixture()
        plan = self.platform_plan()
        self.assertEqual(set(plan["platformAbsenceProof"]), {self.foreign, self.arm})
        baseline = self.lock
        self.packages["apps/a"]["optionalDependencies"]["@example/linux"] = "^1.0.0"
        self.packages[""]["devDependencies"] = {"@example/win-arm": "1.0.0"}
        self.assertNotIn("platformAbsenceProof", self.platform_plan(baseline))
        del self.packages[""]["devDependencies"]
        self.packages["apps/a"]["optionalDependencies"]["@example/linux"] = "1.0.0"
        self.packages[self.foreign]["os"] = ["darwin"]
        self.assertEqual(set(self.platform_plan(baseline)["platformAbsenceProof"]), {self.arm})
        self.packages[self.foreign].update(os=["linux"], optional=1)
        wrong_optional_type = encode({"lockfileVersion": 3, "packages": self.packages})
        self.packages[self.foreign]["optional"] = True
        self.assertEqual(set(self.platform_plan(wrong_optional_type)["platformAbsenceProof"]), {self.arm})

    def test_unsupported_platform_rows_do_not_prove_omission(self):
        self.platform_fixture()
        original = self.packages[self.foreign]
        for change in ({"os": ["linux", "win32"]}, {"cpu": ["unknown"]}, {"libc": None},
                       {"devOptional": True}, {"optional": 1}, {"integrity": "sha512-invalid"},
                       {"resolved": "https://registry.npmjs.org/unrelated.tgz"},
                       {"dependencies": {"other": "1.0.0"}}):
            with self.subTest(change=change):
                self.packages[self.foreign] = {**original, **change}
                self.assertEqual(set(self.platform_plan()["platformAbsenceProof"]), {self.arm})

    def test_platform_proof_is_rechecked_against_host_lock_and_optional_edges(self):
        self.platform_fixture()
        plan = self.platform_plan()
        self.probe.return_value = {**self.host, "arch": "arm64"}
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "PLATFORM_PROOF_DRIFT"):
            self.observe(plan)
        self.probe.return_value = self.host
        lock = self.root / "package-lock.json"
        lock.write_bytes(self.lock + b" ")
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "LOCK_DRIFT"):
            self.observe(plan)
        lock.write_bytes(self.lock)
        plan["platformAbsenceProof"][self.foreign]["incoming"][0]["owner"] = ""
        plan["obligationPlanDigest"] = _canonical_hash({k: v for k, v in plan.items() if k != "obligationPlanDigest"})
        with self.assertRaisesRegex(MaterializedDependencyObligationError, "PLATFORM_PROOF_DRIFT"):
            self.observe(plan)
