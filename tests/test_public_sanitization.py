"""Exercise the complete sanitizer against synthetic tracked release inputs."""
from __future__ import annotations

from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("public_sanitization", ROOT / "scripts/check-public-sanitization.py")
sanitizer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sanitizer)
REVIEWED_PATH = "tests/test_plan_registry_facts.py"
FIXTURE_URL = "http://" + "fixture:fixture@proxy.invalid:8080"
FIXTURE_LITERAL = '"' + FIXTURE_URL + '"'


class PublicSanitizationTests(unittest.TestCase):
    def scan(self, relative, text):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            output = io.StringIO()
            with patch.object(sanitizer, "ROOT", root), patch.object(
                sanitizer, "files", side_effect=lambda: iter((path,)),
            ), redirect_stdout(output):
                status = sanitizer.main()
            return status, output.getvalue()

    def test_exact_reviewed_fixture_source_passes(self):
        source = (ROOT / REVIEWED_PATH).read_text(encoding="utf-8")
        self.assertIn(FIXTURE_LITERAL, source)
        status, output = self.scan(REVIEWED_PATH, source)
        self.assertEqual(0, status, output)

    def test_same_fixture_is_rejected_outside_its_reviewed_path(self):
        for path in ("tests/unreviewed.py", "dependency_live_roadmap_generator.py"):
            with self.subTest(path=path):
                status, output = self.scan(path, "proxy = " + FIXTURE_LITERAL)
                self.assertEqual(1, status, output)
                self.assertIn("url-credentials: " + path, output)

    def test_changed_credentials_or_url_are_not_covered_by_fixture_exception(self):
        for value in (
            FIXTURE_URL.replace("fixture:fixture", "other-user:fixture"),
            FIXTURE_URL.replace("fixture:fixture", "fixture:other-password"),
            FIXTURE_URL.replace("proxy.invalid", "another.invalid"),
            FIXTURE_URL.replace("8080", "8081"),
            FIXTURE_URL.replace("http:", "https:"),
            FIXTURE_URL + "/another-path",
            FIXTURE_URL + ".another.invalid",
        ):
            with self.subTest(url=value):
                status, output = self.scan(REVIEWED_PATH, 'proxy = "' + value + '"')
                self.assertEqual(1, status, output)
                self.assertIn("url-credentials: " + REVIEWED_PATH, output)

    def test_reviewed_first_match_does_not_hide_later_credentials(self):
        different = "https://" + "synthetic-user:synthetic-password@another.invalid"
        status, output = self.scan(REVIEWED_PATH, "proxy = " + FIXTURE_LITERAL + '\nother = "' + different + '"')
        self.assertEqual(1, status, output)
        self.assertIn("url-credentials: " + REVIEWED_PATH, output)
        self.assertIn("synthetic-user:synthetic-password", output)

    def test_other_secret_rules_still_apply_to_reviewed_file(self):
        synthetic_token = "ghp_" + "a" * 36
        status, output = self.scan(REVIEWED_PATH, "proxy = " + FIXTURE_LITERAL + '\ntoken = "' + synthetic_token + '"')
        self.assertEqual(1, status, output)
        self.assertIn("github-token: " + REVIEWED_PATH, output)


if __name__ == "__main__":
    unittest.main()
