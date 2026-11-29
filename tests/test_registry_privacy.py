"""Both dependency planners use the same scope grammar at network boundaries."""
import unittest

from osv_offline import normalize_private_scopes, private_package


class PrivateScopeGrammarTests(unittest.TestCase):
    def test_supported_delimiters_preserve_case_and_scope_semantics(self):
        want = frozenset({"team", "@team", "@other", "@extra"})
        for expression in ("Team @OTHER @Extra", "Team, @OTHER, @Extra", " Team  @OTHER,\t@Extra ", "Team\n@OTHER @Extra"):
            with self.subTest(expression=expression):
                self.assertEqual(normalize_private_scopes(expression), want)
                self.assertTrue(private_package("@Other/client", expression))
                self.assertFalse(private_package("other", expression))
                self.assertTrue(private_package("TEAM", expression))

    def test_ambiguous_or_incomplete_tokens_fail_closed(self):
        for expression in ("Team,", "Team,,Other", "Team,  ,Other", "@@Team Other", "Team/signin Other", "Team; Other"):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    normalize_private_scopes(expression)
                self.assertTrue(private_package("ordinary-public-name", expression))
        self.assertEqual(normalize_private_scopes("  \t\n"), frozenset())


if __name__ == "__main__":
    unittest.main()
