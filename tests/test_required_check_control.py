"""Deliberately red control on a disposable pull request."""
import unittest


class RequiredCheckControl(unittest.TestCase):
    def test_required_check_reports_failure(self):
        self.fail("G01 disposable enforcement control")
