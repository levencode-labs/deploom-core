"""Standalone native audit must not bypass the host's evidence policy.

Every native dispatch is intercepted. The guarded MCP worker supplies its own
Runner; the last test preserves that existing adapter boundary.
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import dependency_live_roadmap_generator as core
import manual_dependency_audit as manual


class ManualAuditHostPolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name)
        (self.project / "package.json").write_text(json.dumps({
            "name": "fixture", "dependencies": {"public-parent": "1.0.0"},
        }), encoding="utf-8")
        # The private identity exists only in the transitive inventory.
        (self.project / "package-lock.json").write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"public-parent": "1.0.0"}},
                "node_modules/public-parent": {
                    "version": "1.0.0", "dependencies": {"@fixture/private": "1.0.0"},
                },
                "node_modules/@fixture/private": {"version": "1.0.0"},
            },
        }), encoding="utf-8")
        self.clean_audit = json.dumps({
            "auditReportVersion": 2, "vulnerabilities": {},
            "metadata": {"vulnerabilities": {"total": 0}},
        })

    def test_scoped_standalone_audit_is_refused_before_native_dispatch(self):
        for variable in ("DEPLOOM_DRAFT_PRIVATE_SCOPES", "DEPLOOM_MCP_PRIVATE_SCOPES"):
            for scopes in ("fixture", "@Fixture", " other, @FIXTURE "):
                with self.subTest(variable=variable, scopes=scopes), patch.dict(
                    os.environ, {variable: scopes}, clear=True,
                ), patch.object(manual, "run", return_value=(0, self.clean_audit, "")) as dispatch:
                    with self.assertRaisesRegex(ValueError, "PRIVATE_SCOPE_POLICY_REQUIRES_GUARDED_AUDIT"):
                        manual.run_audit(self.project, "npm", "https://registry.npmjs.org")
                    dispatch.assert_not_called()

    def test_malformed_scope_policy_is_not_a_public_audit(self):
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture,,other"}, clear=True), patch.object(
            manual, "run", return_value=(0, self.clean_audit, ""),
        ) as dispatch:
            with self.assertRaisesRegex(ValueError, "INVALID_PRIVATE_SCOPES"):
                manual.run_audit(self.project, "npm", "https://registry.npmjs.org")
            dispatch.assert_not_called()

    def test_restricted_native_metadata_is_refused_before_subprocess(self):
        for variable in (
            "DEPLOOM_MCP_LOCAL_CACHE_ONLY", "DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE",
            "DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE", "DEPLOOM_MCP_RECORDS_MIRROR_ONLY",
        ):
            with self.subTest(variable=variable), patch.dict(os.environ, {variable: "1"}, clear=True), patch.object(
                manual.shutil, "which", return_value="synthetic-npm",
            ), patch.object(manual.subprocess, "run") as native:
                with self.assertRaisesRegex(ValueError, "NETWORK_POLICY_REQUIRES_GUARDED_AUDIT"):
                    manual._npm_view_json(self.project, "public-parent", ["time"], "https://registry.npmjs.org")
                native.assert_not_called()

    def test_runtime_environment_cannot_clear_the_host_policy(self):
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture"}, clear=True), patch.object(
            manual, "run", return_value=(0, self.clean_audit, ""),
        ) as dispatch:
            with self.assertRaisesRegex(ValueError, "PRIVATE_SCOPE_POLICY_REQUIRES_GUARDED_AUDIT"):
                manual.run_audit(self.project, "npm", "https://mirror.example.invalid/npm", runtime_env={
                    "DEPLOOM_MCP_PRIVATE_SCOPES": "",
                })
            dispatch.assert_not_called()

    def test_runtime_environment_can_supply_a_restrictive_policy(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(
            manual, "run", return_value=(0, self.clean_audit, ""),
        ) as dispatch:
            with self.assertRaisesRegex(ValueError, "NETWORK_POLICY_REQUIRES_GUARDED_AUDIT"):
                manual.run_audit(self.project, "npm", "https://mirror.example.invalid/npm", runtime_env={
                    "DEPLOOM_MCP_LOCAL_CACHE_ONLY": "1",
                })
            dispatch.assert_not_called()

    def test_report_refuses_before_audit_lag_or_cache_allocation(self):
        workspace = self.project / "new-audit-cache"
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture"}, clear=True), patch.object(
            manual, "run_audit",
        ) as native_audit, patch.object(manual, "check_lag") as lag:
            with self.assertRaisesRegex(ValueError, "PRIVATE_SCOPE_POLICY_REQUIRES_GUARDED_AUDIT"):
                manual.build_report(self.project, "fixture", "https://registry.npmjs.org", audit_workspace=workspace)
            native_audit.assert_not_called()
            lag.assert_not_called()
        self.assertFalse(workspace.exists())

    def test_cli_returns_a_typed_error_without_a_traceback_or_output_files(self):
        output = self.project / "reports" / "audit.json"
        stderr = io.StringIO()
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture"}, clear=True), patch.object(
            manual.sys, "argv", ["manual_dependency_audit.py", "--project-dir", str(self.project),
                                 "--json-out", str(output)],
        ), patch.object(manual, "configure_utf8_stdio"), patch.object(
            manual.subprocess, "run",
        ) as native, redirect_stderr(stderr):
            self.assertEqual(2, manual.main())
        result = json.loads(stderr.getvalue())
        self.assertFalse(result["auditComplete"])
        self.assertEqual("PRIVATE_SCOPE_POLICY_REQUIRES_GUARDED_AUDIT", result["error"]["code"])
        native.assert_not_called()
        self.assertFalse(output.parent.exists())

    def test_no_host_policy_preserves_explicit_native_registry_routes(self):
        # Migration/knowledge-only flags do not disable native audit admission.
        for policy in ({}, {"DEPLOOM_MCP_MIGRATION_OFFLINE": "1"}, {"DEPLOOM_MCP_KNOWLEDGE_DISABLED": "1"}):
            for registry in ("https://registry.npmjs.org", "https://mirror.example.invalid/npm"):
                with self.subTest(policy=policy, registry=registry), patch.dict(os.environ, policy, clear=True), patch.object(
                    manual, "run", return_value=(0, self.clean_audit, ""),
                ) as dispatch:
                    result = manual.run_audit(self.project, "npm", registry)
                    self.assertTrue(result["complete"])
                    self.assertEqual(["npm", "audit", "--json", "--registry", registry], dispatch.call_args.args[0])

    def test_guarded_worker_keeps_control_of_metadata_dispatch(self):
        # audit_worker installs its already-admitted Runner as manual.run.
        registry = "https://mirror.example.invalid/npm"
        with patch.dict(os.environ, {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture"}, clear=True), patch.object(
            manual, "run", return_value=(0, '{"time": {"1.0.0": "2026-01-01T00:00:00Z"}}', ""),
        ) as guarded_runner:
            result, error = manual._npm_view_json(self.project, "@fixture/private", ["time"], registry)
        self.assertFalse(error)
        self.assertIn("time", result)
        self.assertEqual(
            ["npm", "view", "@fixture/private", "time", "--json", "--registry", registry],
            guarded_runner.call_args.args[0],
        )

    def test_generated_prompt_routes_restricted_or_scoped_audit_to_mcp(self):
        policies = ({"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture"},
                    {"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1"},
                    {"DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE": "1"},
                    {"DEPLOOM_MCP_LOCAL_CACHE_ONLY": "1"},
                    {"DEPLOOM_MCP_RECORDS_MIRROR_ONLY": "1"},
                    {"DEPLOOM_MCP_PRIVATE_SCOPES": "@fixture,,other"})
        for policy in policies:
            for language in ("en", "ru"):
                with self.subTest(policy=policy, language=language), patch.dict(os.environ, policy, clear=True):
                    prompt = core.build_draft_prompt(
                        "run-fixture", "workspace", "fixture", "draft", "policy", {}, {},
                        language=language, execution_context={
                            "registry": "https://registry.npmjs.org", "packageManager": "npm",
                            "projectPath": str(self.project), "toolRoot": "<pinned-core>",
                        },
                    )
                self.assertIn("audit_dependencies", prompt)
                self.assertNotIn("python '<pinned-core>/manual_dependency_audit.py'", prompt)
                self.assertNotIn("--yarn-audit-engine", prompt)


if __name__ == "__main__":
    unittest.main()
