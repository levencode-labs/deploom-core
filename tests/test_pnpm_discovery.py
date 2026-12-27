from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import iterative_migration as migration
from resolution_inventory import ResolutionInventory


def importer(path: str, specifier: str, version: str, section: str = "dependencies") -> str:
    return (
        f"  {path}:\n"
        f"    {section}:\n"
        "      demo:\n"
        f"        specifier: '{specifier}'\n"
        f"        version: '{version}'\n"
    )


class PnpmDiscoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.member = self.root / "packages" / "web"
        self.member.mkdir(parents=True)
        self.write_manifest(self.root, "1.0.0")
        self.write_manifest(self.member, "2.0.0")
        (self.root / "pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n", encoding="utf-8")
        self.root_importer = importer(".", "1.0.0", "1.0.0")
        self.web_importer = importer("packages/web", "2.0.0", "2.0.0")

    def write_manifest(self, owner: Path, specifier: str, section: str = "dependencies") -> None:
        (owner / "package.json").write_text(
            json.dumps({"name": owner.name, section: {"demo": specifier}}), encoding="utf-8"
        )

    def write_lock(self, *importers: str, versions=("1.0.0", "2.0.0"), format_version="9.0") -> None:
        entries = "".join(f"  demo@{version}: {{}}\n" for version in versions)
        (self.root / "pnpm-lock.yaml").write_text(
            f"lockfileVersion: '{format_version}'\nimporters:\n"
            + "".join(importers)
            + f"packages:\n{entries}snapshots:\n{entries}",
            encoding="utf-8",
        )

    def test_selected_owner_keeps_its_newer_resolution_in_both_importer_orders(self) -> None:
        for reversed_order in (False, True):
            with self.subTest(reversed_order=reversed_order):
                order = (self.web_importer, self.root_importer) if reversed_order else (
                    self.root_importer, self.web_importer,
                )
                self.write_lock(*order)
                with patch.object(migration, "_npm_latest_version", return_value="1.5.0"):
                    targets, (row,) = migration._discover_targets(
                        self.member, {"demo": "2.0.0"}, None, None
                    )
                    self.assertEqual((targets, row.get("installed"), row["status"]),
                                     ({}, "2.0.0", "no-newer-compatible"))
                    targets, (row,) = migration._discover_targets(
                        self.root, {"demo": "1.0.0"}, None, None
                    )
                    self.assertEqual((targets, row.get("installed"), row["status"]),
                                     ({"demo": "1.5.0"}, "1.0.0", "discovered"))

    def assert_abstains(self, specifier: str = "2.0.0", reason: str = "pnpm") -> None:
        self.assertIsNone(migration._installed_version(self.member, "demo", specifier))
        with patch.object(migration, "_npm_latest_version", return_value="1.5.0") as latest:
            target, row = migration._discover_one_target_impl(self.member, "demo", specifier, None, None)
        latest.assert_not_called()
        self.assertIsNone(target)
        self.assertEqual(row["status"], "installed-version-unknown")
        self.assertIn(reason, row["reason"])

    def test_boot_document_cannot_change_or_corroborate_project_versions(self) -> None:
        lockfile = self.root / "pnpm-lock.yaml"
        boot = (
            "lockfileVersion: '9.0'\n"
            "importers:\n  .:\n    packageManagerDependencies: {pnpm: {specifier: 12.15.0, version: 12.15.0}}\n"
            "packages:\n  demo@2.0.0: {}\nsnapshots:\n  demo@2.0.0: {}\n"
        )
        self.write_lock(self.root_importer, self.web_importer)
        project = lockfile.read_text(encoding="utf-8")
        lockfile.write_text("---\n" + boot + "---\n" + project, encoding="utf-8")
        self.assertEqual(migration._installed_version(self.member, "demo", "2.0.0"), "2.0.0")
        self.assertEqual(migration._installed_version(self.root, "demo", "1.0.0"), "1.0.0")

        self.write_lock(self.root_importer, self.web_importer, versions=("1.0.0",))
        unindexed = lockfile.read_text(encoding="utf-8")
        lockfile.write_text("---\n" + boot + "---\n" + unindexed, encoding="utf-8")
        self.assert_abstains(reason="packages")

        for documents, reason in (
            ((project, boot), "layout"),
            ((project, project), "layout"),
            ((boot, project, project), "document count"),
            ((boot.replace("9.0", "10.0"), project), "lockfile version"),
            ((boot.replace("  .:", "  .: &invalid"), project), "anchors"),
            ((boot.replace("  .:", "  .: {}\n  .:"), project), "duplicate key"),
        ):
            with self.subTest(reason=reason, documents=len(documents)):
                lockfile.write_text("".join("---\n" + doc for doc in documents), encoding="utf-8")
                self.assert_abstains(reason=reason)

    def test_missing_importer_cannot_use_root_or_the_only_snapshot(self) -> None:
        for version in ("1.0.0", "2.0.0"):
            with self.subTest(version=version):
                self.write_lock(self.root_importer, versions=(version,))
                self.assert_abstains(reason="importer")

    def test_single_matching_snapshot_corroborates_only_the_owner(self) -> None:
        self.write_lock(self.root_importer, self.web_importer, versions=("2.0.0",))
        self.assertEqual(migration._installed_version(self.member, "demo", "2.0.0"), "2.0.0")
        self.assertIsNone(migration._installed_version(self.root, "demo", "1.0.0"))

    def test_unproven_records_abstain(self) -> None:
        cases = {
            "duplicate importer": (
                self.web_importer + self.web_importer, "9.0", "duplicate key",
            ),
            "duplicate package key": (
                self.web_importer + "      'demo': {specifier: 2.0.0, version: 1.0.0}\n",
                "9.0", "duplicate key",
            ),
            "duplicate field": (
                self.web_importer + "        version: 1.0.0\n", "9.0", "duplicate key",
            ),
            "cross-section ambiguity": (
                self.web_importer + "    devDependencies:\n      demo: {specifier: 2.0.0, version: 1.0.0}\n",
                "9.0", "section",
            ),
            "section moved": (
                importer("packages/web", "2.0.0", "2.0.0", "devDependencies"), "9.0", "section",
            ),
            "specifier stale": (
                importer("packages/web", "1.0.0", "1.0.0"), "9.0", "specifier",
            ),
            "version contradicts specifier": (
                importer("packages/web", "2.0.0", "1.0.0"), "9.0", "satisfy",
            ),
            "missing version": (
                self.web_importer.replace("        version: '2.0.0'\n", ""), "9.0", "version",
            ),
            "missing package name": (
                self.web_importer.replace("      demo:", "      decoy:"), "9.0", "section",
            ),
            "unknown lock format": (self.web_importer, "10.0", "lockfile version"),
            "old lock format": (self.web_importer, "6.0", "lockfile version"),
            "YAML alias": ("  packages/web: *foreign\n", "9.0", "anchors, aliases"),
            "YAML depth": (
                self.web_importer + "untrusted: " + "[" * 20 + "]" * 20 + "\n",
                "9.0", "nesting",
            ),
            "peer context": (
                importer("packages/web", "2.0.0", "2.0.0(react@18.0.0)"), "9.0", "version reference",
            ),
        }
        for scenario, (entry, format_version, reason) in cases.items():
            with self.subTest(scenario=scenario):
                self.write_lock(self.root_importer, entry, format_version=format_version)
                self.assert_abstains(reason=reason)

    def test_non_registry_entries_abstain(self) -> None:
        for specifier, version, reason in (
            ("link:../demo", "link:../demo", "version reference"),
            ("workspace:*", "link:../demo", "version reference"),
            ("npm:other@2.0.0", "other@2.0.0", "version reference"),
            ("npm:other@2.0.0", "2.0.0", "supported registry range"),
            ("file:../demo", "file:../demo", "version reference"),
        ):
            with self.subTest(specifier=specifier):
                self.write_manifest(self.member, specifier)
                self.write_lock(self.root_importer, importer("packages/web", specifier, version))
                self.assert_abstains(specifier, reason=reason)

    def test_optional_direct_dependency_and_semver_range_are_supported(self) -> None:
        self.write_manifest(self.member, "^2.0.0", "optionalDependencies")
        self.write_lock(
            self.root_importer, importer("packages/web", "^2.0.0", "2.0.0", "optionalDependencies")
        )
        self.assertEqual(migration._installed_version(self.member, "demo", "^2.0.0"), "2.0.0")
        self.assert_abstains("1.0.0", reason="manifest")
        inventory = ResolutionInventory(self.member, self.root / "pnpm-lock.yaml")
        self.assertIsNone(inventory.installed_version("demo", "1.0.0"))

    def test_owner_manifest_duplicate_or_empty_specifier_abstains(self) -> None:
        self.write_lock(self.root_importer, self.web_importer)
        for manifest in ('{"dependencies":{"demo":"1.0.0","demo":"2.0.0"}}',
                         '{"dependencies":{"demo":""}}'):
            with self.subTest(manifest=manifest):
                (self.member / "package.json").write_text(manifest, encoding="utf-8")
                self.assert_abstains(reason="manifest")


class DiscoveryManagerControlTest(unittest.TestCase):
    def test_other_manager_controls(self) -> None:
        lockfiles = {
            "npm": ("package-lock.json", json.dumps({
                "lockfileVersion": 3,
                "packages": {"": {"dependencies": {"demo": "^1.0.0"}},
                             "node_modules/demo": {"version": "1.0.0"}},
            })),
            "classic": ("yarn.lock", '# yarn lockfile v1\n\ndemo@^1.0.0:\n  version "1.0.0"\n'),
            "berry": ("yarn.lock", "__metadata:\n  version: 8\n"
                       '"demo@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "demo@npm:1.0.0"\n'),
        }
        for manager, (filename, lockfile) in lockfiles.items():
            with self.subTest(manager=manager), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "package.json").write_text(
                    '{"name":"root","dependencies":{"demo":"^1.0.0"}}', encoding="utf-8"
                )
                (root / filename).write_text(lockfile, encoding="utf-8")
                with patch.object(migration, "_npm_latest_version", return_value="1.5.0"):
                    targets, (row,) = migration._discover_targets(root, {"demo": "^1.0.0"}, None, None)
                self.assertEqual((targets, row.get("installed"), row["status"]),
                                 ({"demo": "1.5.0"}, "1.0.0", "discovered"))
