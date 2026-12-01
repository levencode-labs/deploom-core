#!/usr/bin/env python3
"""Reproduce C01/C02/C03 without external requests or repository mutations.

Run once per Core directory in a fresh interpreter. All values are synthetic.
The published fixture intentionally reproduces defects; PASS_EXPECTED_VULNERABLE
means reproduction succeeded, not that the affected runtime is safe.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from unittest.mock import Mock, patch


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(core_root, expected):
    sys.path.insert(0, str(core_root))
    import requests

    core = importlib.import_module("dependency_live_roadmap_generator")
    research = importlib.import_module("migration_research")
    model_module = importlib.import_module("peer_solver_model")
    transition_module = importlib.import_module("peer_solver_transition")
    modules = (core, research, model_module, transition_module)
    loaded = {module.__name__: str(Path(module.__file__).resolve()) for module in modules}
    assert all(Path(path).parent == core_root for path in loaded.values()), loaded
    files = {Path(path).name: sha256(Path(path)) for path in loaded.values()}
    out = {"coreDirectory": str(core_root), "expected": expected, "loaded": loaded,
           "fileSha256": files, "C01": [], "C02": [], "C03": [],
           "network": "All transports intercepted; socket.connect/connect_ex forbidden"}
    manifest_path = core_root.parent / "resources/release-manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_bytes())
        matched = {name: digest == manifest["core"]["files"][name] for name, digest in files.items()}
        assert all(matched.values()), matched
        out["releaseIdentity"] = {
            "mcpVersion": manifest["mcpVersion"], "coreVersion": manifest["core"]["version"],
            "coreRevision": manifest["core"]["revision"], "manifestFileHashesMatch": matched,
        }
        direct_path = core_root.parent.parent / f"deploom_mcp-{manifest['mcpVersion']}.dist-info/direct_url.json"
        out["releaseIdentity"]["directUrl"] = json.loads(direct_path.read_bytes())

    vulnerable = expected == "vulnerable"
    cases = (
        ({"DEPLOOM_DRAFT_PRIVATE_SCOPES": "@company"}, "@company/private", "PRIVATE_SCOPE_EXCLUDED"),
        ({"DEPLOOM_MCP_PRIVATE_SCOPES": "@company"}, "@company/private", "PRIVATE_SCOPE_EXCLUDED"),
        ({"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1"}, "public-name", "EXTERNAL_EVIDENCE_DISABLED_BY_HOST_POLICY"),
        ({"DEPLOOM_MCP_LOCAL_CACHE_ONLY": "1"}, "public-name", "EXTERNAL_EVIDENCE_DISABLED_BY_HOST_POLICY"),
    )
    for environment, package, reason in cases:
        with tempfile.TemporaryDirectory(prefix="deploom-boundary-") as temp, patch.dict(os.environ, environment, clear=True):
            fetch = Mock(return_value=({"results": [{}]}, 1, "", "intercepted"))
            result = research.collect(package, "1.0.0", "2.0.0", include_osv=True,
                                      fetch=fetch, root=Path(temp))
            assert fetch.call_count == int(vulnerable), (environment, result, fetch.call_count)
            if vulnerable:
                assert fetch.call_args.args == ("https://api.osv.dev/v1/querybatch",)
                assert fetch.call_args.kwargs["payload"]["queries"][0]["package"]["name"] == package
            else:
                assert reason in result["unknown"], result
            out["C01"].append({"scope": "collect", "environment": environment,
                               "package": package, "publicCallbackCalls": fetch.call_count,
                               "unknown": result["unknown"],
                               "outboundPackage": package if fetch.called else None})

    client = core.LiveDataClient("https://mirror.example.invalid/npm", 1, 8, 0)
    try:
        with patch.dict(os.environ, {"DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE": "1"}, clear=True), patch.object(
            client, "fetch_json_url", return_value=[],
        ) as json_fetch, patch.object(client, "fetch_text", return_value=None) as text_fetch:
            result = core.build_release_intelligence(
                client, "public-name", {"repository": "https://github.com/example/project"}, "1.0.0", "2.0.0",
            )
            assert (json_fetch.call_count, text_fetch.call_count) == ((1, 10) if vulnerable else (0, 0))
            if not vulnerable:
                assert "EXTERNAL_EVIDENCE_DISABLED_BY_HOST_POLICY" in result.summary
            out["C01"].append({"scope": "release-builder", "status": result.status,
                               "jsonCalls": json_fetch.call_count, "textCalls": text_fetch.call_count,
                               "summary": result.summary})
    finally:
        client.session.close()

    captured = []

    def send(session, request, **kwargs):
        captured.append((request, kwargs))
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response._content = b'{"ok":true}'
        response._content_consumed = True
        return response

    for method, url in (
        ("fetch_text", "https://evil.invalid/github/changelog"),
        ("fetch_json_url", "https://api.github.com.evil.invalid/releases"),
        ("fetch_json_url", "http://api.github.com/repos/example/project/releases"),
    ):
        with patch.dict(os.environ, {"GITHUB_TOKEN": "synthetic-token"}, clear=True), patch.object(
            requests.Session, "send", autospec=True, side_effect=send,
        ):
            client = core.LiveDataClient("https://mirror.example.invalid/npm", 1, 8, 0)
            try:
                before = len(captured)
                result = getattr(client, method)(url)
                assert result is not None and len(captured) == before + 1
                request, _ = captured[-1]
                present = request.headers.get("Authorization") == "Bearer synthetic-token"
                assert present == vulnerable, request.headers
                out["C02"].append({"scope": "github-origin", "method": method, "url": url,
                                   "syntheticBearerPresent": present})
            finally:
                client.session.close()

    with patch.object(requests.Session, "send", autospec=True, side_effect=send):
        client = core.LiveDataClient("https://mirror.example.invalid/npm", 1, 8, 0)
        try:
            client.session.auth = ("synthetic-user", "synthetic-password")
            client.session.headers["X-Registry-Api-Key"] = "synthetic-key"
            client.session.cookies.set("registry-cookie", "synthetic-cookie")
            client.session.params["tenant"] = "synthetic-tenant"
            client.session.cert = ("registry-only.crt", "registry-only.key")
            before = len(captured)
            result = client.fetch_json_url("https://api.github.com/repos/example/project/releases")
            assert result is not None and len(captured) == before + 1
            request, kwargs = captured[-1]
            credentials = {"basicAuth": str(request.headers.get("Authorization", "")).startswith("Basic "),
                           "customHeader": "X-Registry-Api-Key" in request.headers,
                           "cookie": "Cookie" in request.headers, "queryParameter": "tenant=" in request.url,
                           "clientCertificate": kwargs.get("cert") is not None}
            assert all(value == vulnerable for value in credentials.values()), credentials
            out["C02"].append({"scope": "registry-session", **credentials})
        finally:
            client.session.close()

    for reason, provenance in (
        ("USER_BASELINE_REQUIRED_UPDATE: router must change", "user-baseline-intent"),
        ("USER_EXACT_TARGET: router must be 2.0.0", "user-exact-target"),
    ):
        package = model_module.PackageVariable(
            name="router", current_version="1.0.0", domain=("2.0.0", "1.0.0"),
            scores=(("2.0.0", (1,)), ("1.0.0", (0,))),
        )
        model = model_module.PeerOptimizationModel(
            packages=(package,), constraints=(model_module.forbidden(
                [("router", "1.0.0")], reason=reason, provenance=provenance,
            ),), objective_width=1,
        )
        current = {"router": "1.0.0"}
        assert model.assignment_issue(current) == reason
        result = transition_module.refine_transition_safe_groups(model, current, current)
        assert result.safe == vulnerable
        assert result.groups == (("router",),) if vulnerable else result.groups == ()
        assert result.unresolved == (() if vulnerable else ("INVALID_TARGET_ENDPOINT: " + reason,))
        out["C03"].append({"reason": reason, "modelRejectsTarget": model.assignment_issue(current),
                           "safe": result.safe, "groups": result.groups, "unresolved": result.unresolved})
    out["scenarioCount"] = sum(len(out[key]) for key in ("C01", "C02", "C03"))
    out["result"] = "PASS_EXPECTED_VULNERABLE" if vulnerable else "PASS_EXPECTED_FIXED"
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.core.resolve(strict=True)
    with patch.dict(os.environ, {}, clear=True), patch.object(
        socket.socket, "connect", side_effect=AssertionError("external sockets forbidden"),
    ), patch.object(socket.socket, "connect_ex", side_effect=AssertionError("external sockets forbidden")):
        result = run(root, args.expect)
    result["harnessSha256"] = sha256(Path(__file__))
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


if __name__ == "__main__":
    main()
