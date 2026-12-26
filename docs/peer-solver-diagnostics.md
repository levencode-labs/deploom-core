# Diagnose conflicts in a finite peer model

`peer_solver_diagnostics.diagnose_peer_conflicts` is an opt-in Core Python API. It
runs separately from the normal roadmap or goal-choice solver. The report covers
the supplied finite IR. It provides no installation or native resolver proof.

Build the same IR used for planning with the known candidate domains and all
applicable peer, environment, budget, security, and learned rules. Pass the
exact requested versions and held versions as separate pins. Supply the source
of each pin and map each package key to its declaration owner, such as a
relative manifest path. If some required input is unavailable, name it in
`missing_facts` so diagnosis can return `unknown` before solving. Passing an
empty tuple means the caller has checked completeness. Workspace IR exclusions
for missing candidate or security evidence also yield `unknown`. In particular,
`build_goal_choice_model` checks release metadata and models peers, engines, and
major-change limits. It needs a separately assembled security policy for a
security-qualified diagnosis.

For example, with `react-dom` and `react` in a prepared IR, compare known
in-domain React versions against the exact React DOM goal.

```python
from peer_solver_diagnostics import PinDelta, VersionPin, diagnose_peer_conflicts

held = "18.3.1"
react_domain = model.package_map()["react"].domain
candidates = tuple(
    PinDelta(f"Consider React {version}", hold_versions=(("react", version),))
    for version in react_domain if version != held
)
result = diagnose_peer_conflicts(
    model,
    goals=(VersionPin("react-dom", "19.0.0", "requested version"),),
    holds=(VersionPin("react", held, "approved hold"),),
    owners={"react": "package.json", "react-dom": "package.json"},
    missing_facts=(),
    alternatives=(
        *candidates,
        PinDelta("Consider the earlier goal", goal_versions=(("react-dom", "18.3.1"),)),
    ),
    timeout_ms=2_000,
)
```

All exact versions in the example, including the earlier goal, must already
exist in the corresponding domains. An existing hard hold in the IR or a
singleton domain stays fixed for every replay. The API accepts replacement
versions for the explicit pins and leaves the supplied IR unchanged.

- `status` describes satisfiability with the original pins. `unknown` includes
  incomplete facts and timeout. `coreSearch` describes the coverage of the
  explanation separately from the baseline status.
- Each returned conflict is inclusion-minimal relative to the fixed one-version
  axioms. The solver has checked that removing each reason from that subset
  makes the subset satisfiable. Rule omission is confined to this proof.
  A second conflict may share labels with the first. The search stops after two
  conflicts and reports `limited_to_two`. It makes no minimum-size guarantee.
- The report lists each implicated owner, package, exact version, and rule
  source. For peer rules the extracted reason includes the original range and
  `allowedVersions` gives its finite-domain matches. Grouped rules include
  their bounds and participating versions.
- `sameGoal` keeps every original goal pin. `goalChanges` requires a decision
  about a different goal. Each attempted delta lists its exact changes.
  `verified` means the normal optimizer found and validated an assignment with
  the changed pins, every original IR rule, and proven objective bounds.
  Compare verified scores within the same goal. Every choice still needs user
  confirmation before application.
- An empty or unsuccessful candidate list means no verified option among the
  supplied deltas. The API bounds checks and replays with one timeout and
  reports an unverified outcome as such. `checks` and `replays` count the
  actual solver calls for evaluation.

Run the controls from the Core checkout with the installed Core dependencies.

```powershell
python -B -m unittest discover -s tests -p test_peer_solver_diagnostics.py
```
