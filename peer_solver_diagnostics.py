"""Opt-in conflict diagnosis for a complete finite-domain peer IR."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Mapping

from peer_solver_model import ForbiddenCombination, Literal, PeerOptimizationModel, RequiresAny, forbidden
from peer_solver_z3 import _z3_hard_rules, _z3_package_variables, solve_z3_exact
from verification_observability import suppress_observability


@dataclass(frozen=True)
class VersionPin:
    package: str
    version: str
    source: str


@dataclass(frozen=True)
class PinDelta:
    label: str
    goal_versions: tuple[Literal, ...] = ()
    hold_versions: tuple[Literal, ...] = ()


def _rule_reason(rule, owners):
    if isinstance(rule, RequiresAny):
        literals = (rule.trigger,)
        detail = {
            "provider": rule.provider, "providerOwner": owners[rule.provider],
            "allowedVersions": rule.allowed_versions,
        }
    elif isinstance(rule, ForbiddenCombination):
        literals = rule.literals
        detail = {}
    else:
        literals = tuple(dict.fromkeys(literal for group in rule.groups for literal in group))
        detail = {"minimum": rule.minimum, "maximum": rule.maximum, "groups": rule.groups}
    return {
        "kind": "hard_rule", "reason": rule.reason,
        "source": getattr(rule, "provenance", "IR grouped cardinality"),
        "versions": tuple(
            {"owner": owners[package], "package": package, "version": version}
            for package, version in literals
        ),
        **detail,
    }


def _replacement_pins(pins, updates, packages):
    selected = dict(updates)
    by_name = {pin.package: pin for pin in pins}
    if (len(selected) != len(updates) or any(
        name not in by_name or version not in packages[name].domain or version == by_name[name].version
        for name, version in updates
    )):
        raise ValueError("A delta must replace an existing pin with another version in its domain")
    return tuple((pin.package, selected.get(pin.package, pin.version)) for pin in pins)


def diagnose_peer_conflicts(
    model: PeerOptimizationModel,
    *,
    goals: tuple[VersionPin, ...],
    holds: tuple[VersionPin, ...] = (),
    owners: Mapping[str, str],
    missing_facts: tuple[str, ...],
    alternatives: tuple[PinDelta, ...] = (),
    timeout_ms: int = 1_000,
) -> dict:
    """Explain a pin conflict and independently rerun explicit changes on the complete IR.

    Hard rules can be omitted from a proof subset only. Every feasibility check
    for an alternative retains all original rules and the original objective.
    """
    started = time.perf_counter()
    if type(timeout_ms) is not int or timeout_ms < 0:
        raise ValueError("timeout_ms must be a nonnegative integer")
    deadline = started + timeout_ms / 1000
    report = {
        "scope": "provided IR", "status": "unknown", "detail": "", "cores": [],
        "coreSearch": "not_started", "sameGoal": [], "goalChanges": [], "checks": 0, "replays": 0,
    }

    def finish(detail=""):
        report["detail"] = detail
        report["elapsedMs"] = (time.perf_counter() - started) * 1000
        return report

    def remaining_ms():
        return int((deadline - time.perf_counter()) * 1000)

    if issue := model.validation_issue():
        report["status"] = "error"
        return finish(issue)
    # The workspace IR marks unknown candidates with hard exclusions for proven
    # plans. An exclusion based on missing evidence cannot establish a conflict.
    evidence_gaps = tuple(
        {"reason": rule.reason, "source": rule.provenance, "versions": rule.literals}
        for rule in model.constraints
        if rule.provenance == "workspace-candidate-evidence-unknown"
        or rule.reason == "WORKSPACE_SECURITY_EVIDENCE_UNKNOWN"
    )
    if missing_facts or evidence_gaps:
        report["missingFacts"] = tuple(missing_facts)
        report["evidenceGaps"] = evidence_gaps
        return finish("Incomplete input facts")

    packages = model.package_map()
    if set(owners) != set(packages) or any(not owner for owner in owners.values()):
        raise ValueError("Supply the declaration owner for each modeled package")
    for pins in (goals, holds):
        if len({pin.package for pin in pins}) != len(pins) or any(
            pin.package not in packages or pin.version not in packages[pin.package].domain or not pin.source
            for pin in pins
        ):
            raise ValueError("Pins must have a unique package, in-domain version and source")
    if len({delta.label for delta in alternatives}) != len(alternatives):
        raise ValueError("Alternative labels must be unique")
    candidates = []
    for delta in alternatives:
        if not delta.label or not (delta.goal_versions or delta.hold_versions):
            raise ValueError("Each alternative needs a label and at least one exact pin change")
        goal_pins = _replacement_pins(goals, delta.goal_versions, packages)
        hold_pins = _replacement_pins(holds, delta.hold_versions, packages)
        changes = tuple(
            {"kind": kind, "owner": owners[pin.package], "package": pin.package,
             "source": pin.source, "from": pin.version, "to": version}
            for kind, pins, target in (("goal", goals, goal_pins), ("hold", holds, hold_pins))
            for pin, (_, version) in zip(pins, target) if pin.version != version
        )
        candidates.append((delta, changes, goal_pins + hold_pins))

    if remaining_ms() <= 0:
        return finish("Diagnostic time budget exhausted before solving")
    try:
        import z3
    except (ImportError, OSError) as exc:
        report["status"] = "unavailable"
        return finish(str(exc))

    solver = z3.Solver()
    variables = _z3_package_variables(model, z3)
    labels = []
    reasons = []

    def track(clauses, reason):
        index = len(labels)
        label = z3.Bool(f"diagnostic__{index}")
        solver.add(z3.Implies(label, z3.And(*clauses)))
        labels.append(label)
        reasons.append(reason)

    for rule, clauses in _z3_hard_rules(model, z3, variables):
        if rule is None:
            solver.add(*clauses)
        elif clauses:
            track(clauses, rule)
    for kind, pins in (("goal", goals), ("hold", holds)):
        for pin in pins:
            track((variables[pin.package, pin.version],), {
                "kind": kind, "source": pin.source, "reason": f"Exact {kind} pin",
                "versions": ({"owner": owners[pin.package], "package": pin.package, "version": pin.version},),
                "range": pin.version,
            })

    checks = {}

    def check(active):
        if active in checks:
            return checks[active]
        budget = remaining_ms()
        if budget <= 0:
            return z3.unknown, (), "Diagnostic time budget exhausted"
        solver.set(timeout=budget)
        report["checks"] += 1
        status = solver.check(*(labels[index] for index in active))
        if status == z3.unknown:
            return status, (), solver.reason_unknown() or "Z3 returned unknown"
        core = ()
        if status == z3.unsat:
            core = tuple(sorted(int(str(label).rsplit("__", 1)[1]) for label in solver.unsat_core()))
        checks[active] = (status, core, "")
        return checks[active]

    active = tuple(range(len(labels)))
    status, core, detail = check(active)
    report["status"] = str(status)
    if status != z3.unsat:
        return finish(detail)

    def verify_minimal(core):
        for index in core:
            if index not in core:
                continue
            status, reduced, detail = check(tuple(item for item in core if item != index))
            if status == z3.unknown:
                return None, detail
            if status == z3.unsat:
                core = reduced
        # Recheck every single deletion in the final subset, including deletions
        # that were first tested against a larger subset.
        for index in core:
            status, _, detail = check(tuple(item for item in core if item != index))
            if status == z3.unknown:
                return None, detail
            if status != z3.sat:
                raise RuntimeError("The reduced conflict is not inclusion-minimal")
        return core, ""

    def record(core):
        explanation = []
        for index in core:
            reason = reasons[index]
            if not isinstance(reason, dict):
                reason = _rule_reason(reason, owners)
            explanation.append({"id": index, **reason})
        report["cores"].append({"reasons": explanation, "minimality": "single_deletions_sat"})

    first, detail = verify_minimal(core)
    if first is None:
        report["coreSearch"] = "unknown"
    else:
        record(first)
        report["coreSearch"] = "complete"
        # Another minimal conflict must omit at least one label in the first
        # conflict. Keep shared labels enabled while probing each such branch.
        for index in first:
            status, core, detail = check(tuple(item for item in active if item != index))
            if status == z3.unsat:
                second, detail = verify_minimal(core)
                if second is not None:
                    record(second)
                    report["coreSearch"] = "limited_to_two"
                    break
            if status == z3.unknown or detail:
                report["coreSearch"] = "unknown"
                break

    for delta, changes, pins in candidates:
        target = report["goalChanges"] if delta.goal_versions else report["sameGoal"]
        attempt = {"label": delta.label, "changes": changes}
        target.append(attempt)
        budget = remaining_ms()
        if budget <= 0:
            attempt.update(status="unknown", detail="Diagnostic time budget exhausted before replay")
            continue
        replay = model.with_constraints(
            forbidden(((name, other),), reason=f"DIAGNOSTIC_PIN: {name}@{version}", provenance="diagnostic-exact-pin")
            for name, version in pins for other in packages[name].domain if other != version
        )
        budget = remaining_ms()
        if budget <= 0:
            attempt.update(status="unknown", detail="Diagnostic time budget exhausted before replay")
            continue
        report["replays"] += 1
        with suppress_observability():
            result = solve_z3_exact(replay, timeout_ms=budget)
        attempt.update(status=result.status, detail=result.detail)
        if result.status == "optimal":
            if (result.assignment is None or set(result.assignment) != set(packages)
                    or replay.assignment_issue(result.assignment)
                    or result.score != replay.assignment_score(result.assignment)):
                attempt.update(status="error", detail="Replay returned an invalid assignment or objective")
            else:
                attempt.update(status="verified", assignment=result.assignment, score=result.score)

    return finish(detail)
