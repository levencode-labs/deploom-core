"""Offline controls for opt-in IR diagnosis and full-model replays."""
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

import z3

from peer_solver_diagnostics import PinDelta, VersionPin, diagnose_peer_conflicts
from peer_solver_goal import GoalChoiceUnsupported, build_goal_choice_model, solve_goal_choice
from peer_solver_model import ExactSolveResult, GroupedCardinality, forbidden

V1, V2, V3 = "1.0.0", "2.0.0", "3.0.0"
REPORTS = {}


def fixture(*, peers=None, extra=None, engines=None, budget=None):
    peers = {"app": {"peer": "^2"}} if peers is None else peers
    names = sorted({"app", *peers, *(name for requirements in peers.values() for name in requirements)})
    domains = {name: [V1, V2] for name in names}
    domains.update(extra or {})
    records = {name: {version: {"name": name, "version": version} for version in versions}
               for name, versions in domains.items()}
    for package, requirements in peers.items():
        records[package][V2]["peerDependencies"] = requirements
    if engines:
        records["app"][V2]["engines"] = {"node": engines}
    return build_goal_choice_model(
        dict.fromkeys(domains, V1), domains, records,
        node_version="20.19.0", project_dir=Path(__file__).parent, primary_package="app",
        max_major_changes=len(domains) if budget is None else budget,
    )


class PeerSolverDiagnosticTests(unittest.TestCase):
    def diagnose(self, model, *, goals=(("app", V2),), holds=(("peer", V1),), alternatives=(), **kwargs):
        report = diagnose_peer_conflicts(
            model,
            goals=tuple(VersionPin(name, version, "operator request") for name, version in goals),
            holds=tuple(VersionPin(name, version, "locked declaration") for name, version in holds),
            owners={name: "packages/" + name + "/package.json" for name in model.package_map()},
            alternatives=alternatives,
            missing_facts=kwargs.pop("missing_facts", ()),
            **kwargs,
        )
        REPORTS[self._testMethodName] = report
        return report

    def assert_conflict(self, report, *, cores=1):
        self.assertEqual(report["status"], "unsat")
        self.assertEqual(len(report["cores"]), cores)
        self.assertTrue(all(core["minimality"] == "single_deletions_sat" for core in report["cores"]))

    def test_exact_peer_reason_and_separate_goal_change(self):
        model = fixture(extra={"peer": [V1, V2, V3]})
        original = solve_goal_choice(model)
        report = self.diagnose(model, alternatives=(
            PinDelta("matching peer", hold_versions=(("peer", V2),)),
            PinDelta("nonmatching peer", hold_versions=(("peer", V3),)),
            PinDelta("older target", goal_versions=(("app", V1),)),
        ))
        self.assert_conflict(report)
        reasons = {reason["kind"]: reason for reason in report["cores"][0]["reasons"]}
        self.assertEqual(set(reasons), {"goal", "hold", "hard_rule"})
        self.assertEqual(reasons["hard_rule"]["reason"], "PEER_CONFLICT: app@2.0.0 requires peer@^2")
        self.assertEqual(reasons["hard_rule"]["source"], "peer-range")
        self.assertEqual(reasons["hard_rule"]["versions"],
                         ({"owner": "packages/app/package.json", "package": "app", "version": V2},))
        self.assertEqual(reasons["hard_rule"]["allowedVersions"], (V2,))
        self.assertEqual(reasons["hold"]["source"], "locked declaration")
        self.assertEqual([attempt["status"] for attempt in report["sameGoal"]], ["verified", "unsat"])
        self.assertEqual(report["sameGoal"][0]["assignment"], {"app": V2, "peer": V2})
        self.assertEqual(report["sameGoal"][0]["changes"][0]["from"], V1)
        self.assertEqual(report["sameGoal"][0]["changes"][0]["to"], V2)
        self.assertEqual(report["goalChanges"][0]["status"], "verified")
        self.assertEqual(report["goalChanges"][0]["assignment"], {"app": V1, "peer": V1})
        after = solve_goal_choice(model)
        self.assertEqual((after.status, after.assignment, after.score), (original.status, original.assignment, original.score))

    def test_shared_goal_two_independent_peer_conflicts(self):
        model = fixture(peers={"app": {"peer": "^2", "peer2": "^2"}})
        report = self.diagnose(model, holds=(("peer", V1), ("peer2", V1)), alternatives=(
            PinDelta("first only", hold_versions=(("peer", V2),)),
            PinDelta("second only", hold_versions=(("peer2", V2),)),
            PinDelta("both", hold_versions=(("peer", V2), ("peer2", V2))),
        ))
        self.assert_conflict(report, cores=2)
        self.assertEqual(report["coreSearch"], "limited_to_two")
        self.assertEqual({reason["provider"] for core in report["cores"] for reason in core["reasons"]
                          if reason["kind"] == "hard_rule"}, {"peer", "peer2"})
        self.assertEqual([attempt["status"] for attempt in report["sameGoal"]], ["unsat", "unsat", "verified"])
        self.assertEqual(report["sameGoal"][-1]["assignment"], {"app": V2, "peer": V2, "peer2": V2})

    def test_disjoint_conflicts(self):
        model = fixture(peers={"app": {"peer": "^2"}, "tool": {"lib": "^2"}})
        report = self.diagnose(model, goals=(("app", V2), ("tool", V2)), holds=(("peer", V1), ("lib", V1)))
        self.assert_conflict(report, cores=2)
        first, second = ({reason["id"] for reason in core["reasons"]} for core in report["cores"])
        self.assertFalse(first & second)

    def test_security_forbidden_version_survives_replay(self):
        model = fixture().with_constraints([
            forbidden([("peer", V2)], reason="SECURITY: affected peer version", provenance="fixture-advisory"),
        ])
        report = self.diagnose(model, holds=(), alternatives=(
            PinDelta("older target", goal_versions=(("app", V1),)),
        ))
        self.assert_conflict(report)
        self.assertIn("fixture-advisory", [reason["source"] for reason in report["cores"][0]["reasons"]])
        self.assertEqual(report["goalChanges"][0]["assignment"], {"app": V1, "peer": V1})

    def test_security_cap_blocks_the_peer_fix(self):
        model = replace(fixture(), cardinalities=(
            GroupedCardinality(((("peer", V2),),), "WORKSPACE_SECURITY_C_CAP", maximum=0),
        ))
        report = self.diagnose(model, alternatives=(
            PinDelta("allow affected peer", hold_versions=(("peer", V2),)),
        ))
        self.assert_conflict(report, cores=2)
        self.assertTrue(any(reason["reason"] == "WORKSPACE_SECURITY_C_CAP"
                            for core in report["cores"] for reason in core["reasons"]))
        self.assertEqual(report["sameGoal"][0]["status"], "unsat")
        self.assertNotIn("assignment", report["sameGoal"][0])

    def test_learned_tuple_retained_while_trying_other_peer_version(self):
        model = fixture(peers={"app": {"peer": ">=2"}}, extra={"peer": [V1, V2, V3]}).with_constraints([
            forbidden([("app", V2), ("peer", V2)], reason="Resolver rejects exact tuple", provenance="fixture-replay"),
        ])
        report = self.diagnose(model, alternatives=(
            PinDelta("rejected tuple", hold_versions=(("peer", V2),)),
            PinDelta("remaining peer", hold_versions=(("peer", V3),)),
        ))
        self.assert_conflict(report)
        self.assertEqual([attempt["status"] for attempt in report["sameGoal"]], ["unsat", "verified"])
        self.assertEqual(report["sameGoal"][1]["assignment"], {"app": V2, "peer": V3})

    def test_engine_restriction_explained(self):
        report = self.diagnose(fixture(engines=">=22"), holds=(), alternatives=(
            PinDelta("older target", goal_versions=(("app", V1),)),
        ))
        self.assert_conflict(report)
        reason = next(reason for reason in report["cores"][0]["reasons"] if reason["kind"] == "hard_rule")
        self.assertEqual(reason["source"], "project-environment")
        self.assertIn(">=22", reason["reason"])
        self.assertIn("20.19.0", reason["reason"])
        self.assertEqual(report["goalChanges"][0]["status"], "verified")

    def test_no_candidate_peer_matches_the_known_range(self):
        model = fixture(peers={"app": {"peer": "^3"}})
        report = self.diagnose(model, alternatives=(PinDelta("only other peer", hold_versions=(("peer", V2),)),))
        self.assert_conflict(report)
        self.assertEqual(report["coreSearch"], "complete")
        self.assertEqual(report["sameGoal"][0]["status"], "unsat")
        reason = next(reason for reason in report["cores"][0]["reasons"] if reason["kind"] == "hard_rule")
        self.assertEqual(reason["allowedVersions"], ())
        self.assertIn("^3", reason["reason"])

    def test_major_budget_preserved_on_replay(self):
        report = self.diagnose(fixture(budget=1), holds=(), alternatives=(
            PinDelta("older target", goal_versions=(("app", V1),)),
        ))
        self.assert_conflict(report)
        self.assertIn("USER_MAJOR_CHANGE_BUDGET", [reason["reason"] for reason in report["cores"][0]["reasons"]])
        self.assertEqual(report["goalChanges"][0]["assignment"], {"app": V1, "peer": V1})

    def test_singleton_domain_stays_fixed(self):
        model = fixture(extra={"peer": [V1]})
        report = self.diagnose(model)
        self.assert_conflict(report)
        self.assertEqual({reason["kind"] for reason in report["cores"][0]["reasons"]}, {"goal", "hard_rule"})
        self.assertEqual(report["replays"], 0)
        with self.assertRaisesRegex(ValueError, "domain"):
            self.diagnose(model, alternatives=(PinDelta("outside domain", hold_versions=(("peer", V2),)),))

    def test_comparable_same_goal_candidates_from_retained_domain(self):
        model = fixture(peers={"app": {"peer": ">=2"}}, extra={"peer": [V1, V2, V3]})
        alternatives = tuple(PinDelta(version, hold_versions=(("peer", version),))
                             for version in model.package_map()["peer"].domain if version != V1)
        report = self.diagnose(model, alternatives=alternatives)
        self.assert_conflict(report)
        first, second = report["sameGoal"]
        self.assertEqual(first["status"], "verified")
        self.assertEqual(second["status"], "verified")
        self.assertGreater(first["score"], second["score"])
        self.assertEqual(first["assignment"]["app"], second["assignment"]["app"])
        self.assertEqual(report["goalChanges"], [])

    def test_pins_conflict_directly(self):
        report = self.diagnose(fixture(peers={}), holds=(("app", V1),), alternatives=(
            PinDelta("align pins", hold_versions=(("app", V2),)),
        ), goals=(("app", V2),))
        self.assert_conflict(report)
        self.assertEqual({reason["kind"] for reason in report["cores"][0]["reasons"]}, {"goal", "hold"})
        self.assertEqual(report["sameGoal"][0]["assignment"], {"app": V2})

    def test_already_satisfiable_skips_diagnosis(self):
        report = self.diagnose(fixture(), holds=())
        self.assertEqual(report["status"], "sat")
        self.assertEqual(report["cores"], [])
        self.assertEqual(report["replays"], 0)

    def test_missing_facts_stop_before_solver(self):
        with patch("z3.Solver", side_effect=AssertionError("solver must not run")):
            report = self.diagnose(fixture(), missing_facts=("security evidence for peer",))
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["missingFacts"], ("security evidence for peer",))
        self.assertEqual(report["checks"], 0)

    def test_workspace_evidence_exclusions_are_not_conflict_proofs(self):
        for reason, source in (
            ("PEER_PROVIDER_UNKNOWN: app -> peer", "workspace-candidate-evidence-unknown"),
            ("WORKSPACE_SECURITY_EVIDENCE_UNKNOWN", "workspace-exact-security-evidence"),
        ):
            with self.subTest(source=source):
                model = fixture().with_constraints([forbidden([("app", V2)], reason=reason, provenance=source)])
                report = self.diagnose(model)
                self.assertEqual(report["status"], "unknown")
                self.assertEqual(report["evidenceGaps"], ({"reason": reason, "source": source, "versions": (("app", V2),)},))
                self.assertEqual(report["checks"], 0)

    def test_incomplete_release_metadata_cannot_build_strict_ir(self):
        with self.assertRaisesRegex(GoalChoiceUnsupported, "METADATA_INCOMPLETE"):
            build_goal_choice_model(
                {"app": V1}, {"app": [V1, V2]}, {"app": {V1: {"name": "app", "version": V1}}},
                node_version="20.19.0", project_dir=Path(__file__).parent, primary_package="app", max_major_changes=1,
            )

    def test_zero_time_budget(self):
        report = self.diagnose(fixture(), timeout_ms=0)
        self.assertEqual(report["status"], "unknown")
        self.assertIn("budget exhausted", report["detail"])
        self.assertEqual(report["checks"], 0)
        self.assertEqual(report["cores"], [])

    def test_solver_unknown_is_not_a_proof(self):
        with (patch.object(z3.Solver, "check", return_value=z3.unknown),
              patch.object(z3.Solver, "reason_unknown", return_value="timeout")):
            report = self.diagnose(fixture())
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["detail"], "timeout")
        self.assertEqual(report["cores"], [])

    def test_minimization_unknown_keeps_only_baseline_proof(self):
        check = z3.Solver.check
        checks = 0

        def interrupted(solver, *assumptions):
            nonlocal checks
            checks += 1
            return check(solver, *assumptions) if checks == 1 else z3.unknown

        with (patch.object(z3.Solver, "check", interrupted),
              patch.object(z3.Solver, "reason_unknown", return_value="timeout")):
            report = self.diagnose(fixture())
        self.assertEqual(report["status"], "unsat")
        self.assertEqual(report["coreSearch"], "unknown")
        self.assertEqual(report["detail"], "timeout")
        self.assertEqual(report["cores"], [])

    def test_replay_unknown_is_not_verified(self):
        with patch("peer_solver_diagnostics.solve_z3_exact", return_value=ExactSolveResult("z3", "unknown", detail="timeout")):
            report = self.diagnose(fixture(), alternatives=(PinDelta("peer", hold_versions=(("peer", V2),)),))
        self.assert_conflict(report)
        self.assertEqual(report["sameGoal"][0]["status"], "unknown")
        self.assertNotIn("assignment", report["sameGoal"][0])

    def test_empty_forbidden_combination_is_invalid_for_all_paths(self):
        from peer_solver_model import ForbiddenCombination, PackageVariable, PeerOptimizationModel, solve_reference_exact
        from peer_solver_z3 import solve_z3_exact

        model = PeerOptimizationModel((PackageVariable("a", "1", ("1",), (("1", ()),)),),
                                      constraints=(ForbiddenCombination(()),))
        for solve in (solve_reference_exact, solve_z3_exact):
            self.assertEqual(solve(model).detail, "INVALID_MODEL: EMPTY_FORBIDDEN_COMBINATION")
        report = diagnose_peer_conflicts(model, goals=(), owners={"a": "package.json"}, missing_facts=())
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["detail"], "EMPTY_FORBIDDEN_COMBINATION")
        self.assertFalse(report["cores"])
        self.assertEqual(report["checks"], 0)

    def test_contradictory_cardinality_is_reported_without_pins(self):
        model = replace(fixture(peers={}), cardinalities=(GroupedCardinality((), "Empty required group", minimum=1),))
        report = self.diagnose(model, goals=(), holds=())
        self.assert_conflict(report)
        self.assertEqual(len(report["cores"][0]["reasons"]), 1)
        self.assertEqual(report["cores"][0]["reasons"][0]["minimum"], 1)


if __name__ == "__main__":
    unittest.main()
