"""Offline end-to-end checks for the standalone Yarn Classic audit report."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import manual_dependency_audit as manual
from iterative_audit_policy import audit_policy_status


class PostUpgradeAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "package.json"
        self.manifest.write_text(json.dumps({"dependencies": {"app": "^1.0.0"},
                                             "devDependencies": {"tool": "^2.0.0"}}), encoding="utf-8")
        self.lock = self.root / "yarn.lock"
        self.lock.write_text("""# yarn lockfile v1
app@^1.0.0:
  version "1.0.0"
  dependencies:
    child "^1"

tool@^2.0.0:
  version "2.0.0"
  optionalDependencies:
    child "^2"

child@^1:
  version "1.0.0"

child@^2:
  version "2.0.0"
""", encoding="utf-8")
        self.response = {
            "auditReportVersion": 2,
            "vulnerabilities": {"child": {
                "name": "child", "severity": "high", "isDirect": True,
                "via": [{"source": 13, "severity": "high"}, {"source": 14, "severity": "high"}],
                "nodes": ["node_modules/dependency-roadmap-audit-000002",
                          "node_modules/dependency-roadmap-audit-000003"],
            }},
            "metadata": {"dependencies": {"total": 4}, "vulnerabilities": {
                "total": 1, "info": 0, "low": 0, "moderate": 0, "high": 1, "critical": 0}},
        }

    def build(self, statuses=("ok", "ok"), change=False, code=1, **options):
        def lag(project, deps, *args):
            if change:
                self.lock.write_text(self.lock.read_text(encoding="utf-8") + "\n# edit", encoding="utf-8")
            return [dict(dep, status=status, policyMonths=12) for dep, status in zip(deps, statuses)]

        registry = "https://example.invalid"
        with patch.dict(os.environ, {}, clear=True), patch.object(manual, "run", side_effect=[
            (0, registry, ""), (code, json.dumps(self.response), ""),
        ]), patch.object(manual, "check_lag", side_effect=lag):
            return manual.build_report(self.root, "app", registry, yarn_audit_engine="yarn-inventory", **options)

    def test_counts_names_once_and_traces_both_versions_even_when_within_limit(self):
        report = self.build()
        result = report["postUpgradeAssessment"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["packageTotals"]["high"], 1)
        self.assertEqual(result["overLimit"], {})
        self.assertFalse(result["runtimeVerified"])
        first, second = result["findings"][0]["versions"]
        self.assertEqual(first["version"], "1.0.0")
        self.assertEqual(first["paths"][0]["directPackage"], "app")
        self.assertEqual(second["paths"][0]["chain"], [
            {"name": "tool", "version": "2.0.0"}, {"name": "child", "version": "2.0.0"}])
        for lang in ("ru", "en"):
            md = manual.markdown(report, lang)
            self.assertIn("**PASS**", md)
            self.assertIn("child@2.0.0", md)
            self.assertIn("`tool`", md)

    def test_collection_success_is_separate_from_fail_and_both_gaps_are_visible(self):
        report = self.build(("ok", "lagging"), max_known_high=0)
        self.assertEqual(manual.audit_command_exit_code(report), 0)
        result = report["postUpgradeAssessment"]
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["overLimit"], {"high": 1})
        self.assertEqual(result["freshness"]["shortfall"], 1)
        self.assertEqual(result["nextAction"], "REPLAN_DEPENDENCIES")

    def test_unknown_date_cannot_pass_or_hide_a_known_violation(self):
        result = self.build(("ok", "unknown"))["postUpgradeAssessment"]
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["freshness"]["shortfall"], 0)
        self.assertEqual(self.build(("unknown", "ok"), max_known_high=0)["postUpgradeAssessment"]["status"], "FAIL")

    def test_invalid_or_unrelated_registry_response_is_not_clean(self):
        for path, bad in [
            (("metadata", "dependencies", "total"), 3),
            (("metadata", "vulnerabilities", "critical"), 1),
            (("vulnerabilities", "child", "nodes"), ["node_modules/dependency-roadmap-audit-000001"]),
            (("vulnerabilities", "child", "via"), [{"source": 13}]),
            (("vulnerabilities", "child", "via"), [{"severity": "high", "cwe": 7}]),
        ]:
            with self.subTest(path=path), patch.dict(self.response[path[0]][path[1]], {path[2]: bad}):
                report = self.build()
                self.assertEqual(report["postUpgradeAssessment"]["status"], "UNKNOWN")
                self.assertEqual(audit_policy_status(report), "UNKNOWN")
        self.response["metadata"]["vulnerabilities"]["high"] = "invalid"
        for response in (self.response, {}, []):
            self.response = response
            report = self.build(code=0)
            self.assertEqual(report["postUpgradeAssessment"]["status"], "UNKNOWN")
            self.assertFalse(report["auditComplete"])
            self.assertFalse(report["audit"]["trusted"])
            self.assertEqual(manual.audit_command_exit_code(report), 2)

    def test_ambiguous_spec_cannot_inherit_the_first_embedded_version(self):
        manifest, lock = self.manifest.read_text(), self.lock.read_text()
        for spec in ("<9.0.0", "9.0.0 || 1.0.0", "npm:original@1.2.3"):
            with self.subTest(spec=spec):
                self.manifest.write_text(manifest.replace("^1.0.0", spec))
                self.lock.write_text(lock.replace("app@^1.0.0:", f'"app@{spec}":'))
                report = self.build()
                self.assertEqual(report["lag"][0]["status"], "unknown")
                self.assertEqual(report["postUpgradeAssessment"]["status"], "UNKNOWN")

    def test_complete_zero_findings_require_successful_audit(self):
        self.response["vulnerabilities"] = {}
        self.response["metadata"]["vulnerabilities"].update(total=0, high=0)
        self.assertEqual(self.build(code=0)["postUpgradeAssessment"]["status"], "PASS")
        self.assertEqual(self.build(code=1)["postUpgradeAssessment"]["status"], "UNKNOWN")

    def test_unknown_counts_cannot_be_hidden_by_zero_total(self):
        self.response["vulnerabilities"] = {}
        counts = self.response["metadata"]["vulnerabilities"]
        counts.update(total=0, high=0)
        for value in (1, "unavailable", False):
            with self.subTest(value=value), patch.dict(counts, {"unknown": value}):
                report = self.build(code=0)
                self.assertEqual(report["postUpgradeAssessment"]["status"], "UNKNOWN")
                self.assertEqual(audit_policy_status(report), "UNKNOWN")
                self.assertEqual(manual.audit_command_exit_code(report), 2)

    def test_missing_selector_cannot_borrow_a_single_same_name_version(self):
        self.manifest.write_text(self.manifest.read_text().replace("^1", "^8"), encoding="utf-8")
        report = self.build()
        result = report["postUpgradeAssessment"]
        self.assertEqual(audit_policy_status(report), "UNKNOWN")
        self.assertEqual(result["reason"], "LOCK_REACHABILITY_INCOMPLETE")
        self.assertEqual(result["status"], "UNKNOWN")

    def test_changed_lock_invalidates_evidence_and_drops_old_paths(self):
        report = self.build(change=True)
        self.assertFalse(report["complete"])
        self.assertNotEqual(manual.audit_command_exit_code(report), 0)
        result = report["postUpgradeAssessment"]
        self.assertEqual(result["reason"], "DEPENDENCY_INPUTS_CHANGED")
        self.assertNotIn("findings", result)
        self.assertIn("**UNKNOWN**", manual.markdown(report, "ru"))

    def test_workspace_and_other_goals_do_not_get_a_single_project_pass(self):
        self.assertNotIn("postUpgradeAssessment", self.build(target_level="green"))
        self.manifest.write_text(json.dumps({**json.loads(self.manifest.read_text()), "workspaces": ["apps/*"]}))
        self.assertEqual(self.build()["postUpgradeAssessment"]["status"], "UNKNOWN")

    def test_modern_yarn_declaration_with_old_lock_is_not_classic_evidence(self):
        manifest = {**json.loads(self.manifest.read_text()), "packageManager": "yarn@4.1.0"}
        self.manifest.write_text(json.dumps(manifest))
        report = self.build()
        self.assertEqual(report["postUpgradeAssessment"]["status"], "UNKNOWN")
        self.assertEqual(audit_policy_status(report), "UNKNOWN")

    def test_optional_caps_are_explained_in_both_languages(self):
        row = self.response["vulnerabilities"]["child"]
        row["severity"] = "moderate"
        for via in row["via"]:
            via["severity"] = "moderate"
        self.response["metadata"]["vulnerabilities"].update(high=0, moderate=1)
        report = self.build(max_known_moderate=0)
        self.assertEqual(report["postUpgradeAssessment"]["status"], "FAIL")
        for lang in ("ru", "en"):
            md = manual.markdown(report, lang)
            self.assertIn("Moderate **1/0**", md)
            self.assertIn("Moderate +1", md)

    def test_rounded_percentage_cannot_mask_failure(self):
        report = self.build()
        report["audit"].update(lagOk=803, lagTotal=1004, lagOkPct=80.0)
        self.assertEqual(audit_policy_status(report), "FAIL")
