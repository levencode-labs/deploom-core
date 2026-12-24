<div align="center">

<img src="assets/product-hero.jpg" width="1200" alt="Levencode Labs Deploom Core — dependency planning, explicit constraints and evidence" />

# Deploom Core

**Dependency planning with explicit constraints and evidence.**

[Levencode Labs](https://github.com/levencode-labs) · [Deploom MCP](https://github.com/levencode-labs/deploom-mcp) · [Releases](https://github.com/levencode-labs/deploom-core/releases)

</div>

Deploom Core is a headless Python engine for planning dependency upgrades in JavaScript/TypeScript projects. It models candidate versions and compatibility requirements, records which declarations the user has authorized to change, and reports what is known, blocked, or still unverified.

**Core creates plans. It does not automatically prove that an npm installation, an application's tests, or runtime behavior will succeed.**

## Quick start

For an application migration, start with the [npm installer and walkthrough](https://github.com/levencode-labs/deploom-npm#quick-start). DepLoom MCP supplies Core automatically.

### Check the engine from source

Supported Core Python range: **3.12–3.14** (`>=3.12,<3.15`). From a clean checkout:

```sh
python -m venv .venv
python -m pip install -e .
python dependency_live_roadmap_generator.py --help
python -m unittest discover -s tests -p 'test_required_planner.py' -v
```

Use the interpreter from your virtual environment if `python` resolves elsewhere. The [CI workflow](.github/workflows/ci.yml) and [testing notes](docs/TESTING.md) describe which tests are covered; a green lightweight suite is not a full migration acceptance.

## What it does

- Proposes version candidates within selected scope and approved version lines.
- Uses a Z3-backed model for declared compatibility/peer constraints and finite joint choices where supported.
- Distinguishes minimum changes needed for a health objective from newer choices within approved lines.
- Preserves `pinned` versus `advisory` target authority, unchanged declarations, blockers, deferred work, and missing evidence.
- Tracks source/workspace coverage and input identities so stale or partial plans remain visible.
- Checks held npm peer providers and records lockfile changes, including when npm reclassifies a held package from production to development use.
- Supports constrained npm workspace scenarios, but does **not** claim arbitrary monorepo, lockfile, or runtime correctness from a static assignment.

A Draft proposal is **`PLANNING_ONLY` / `NOT_VERIFIED`**. An accepted lockfile, a clean install, effective dependency providers, project checks, and runtime acceptance are separate results.

### Check YELLOW after a Yarn Classic update

After refreshing the lockfile, run the independent audit on a single project.
Replace the example URL with your approved registry. The inventory audit
runs outside the project, so it cannot rely on a project-only `.npmrc`.
The command sends package and version metadata to the registry. The host
restrictions below still apply.

```sh
python manual_dependency_audit.py --project-dir ./app --registry https://registry.example.invalid/ --yarn-audit-engine yarn-inventory --target-level yellow --json-out audit.json --md-out audit.md
```

Read `postUpgradeAssessment.status` in the JSON report. The command's exit code
describes evidence collection. Only `PASS` confirms the configured YELLOW
thresholds for that snapshot. Recheck after changing inputs. `FAIL` gives the
excess package counts in `overLimit` and the minimum freshness gap in
`freshness.shortfall`. With `UNKNOWN` or an absent assessment, keep verification open.

Security counts each reachable registry package name once at its highest
severity. For each affected version of a policy-relevant package,
`findings[].versions[].paths` shows up to four direct declarations and
one lockfile path per declaration, including optional edges. A path is a
starting point for replanning. Freshness uses the declared version or range
floor for simple inclusive ranges, including peers. Ambiguous ranges and
aliases have unknown freshness. Installation, runtime checks, workspaces and GREEN
are outside this assessment.

### Manual audit under a host policy

The standalone `manual_dependency_audit.py` helper runs native package-manager
commands. When the host configures private scopes or restricts network evidence,
use MCP `audit_dependencies`, which admits the inventory and controls its native
audit route. The standalone helper refuses these host policies before native
dispatch with a typed error. A blocked or unavailable guarded route remains
`UNKNOWN`. Ordinary explicit registry and mirror audits without a restrictive
host policy retain the standalone helper path.

This admission check covers `DEPLOOM_DRAFT_PRIVATE_SCOPES`,
`DEPLOOM_MCP_PRIVATE_SCOPES`, `DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE`,
`DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE`, `DEPLOOM_MCP_LOCAL_CACHE_ONLY`, and
`DEPLOOM_MCP_RECORDS_MIRROR_ONLY`. Migration and knowledge-only flags retain
their separate scope. These settings do not provide a system-wide network
sandbox for package managers, installation scripts, or project commands.

## Where it fits

```text
Developer / coding agent
        │
        ▼
  Deploom MCP
        │  structured request / Blueprint
        ▼
  Deploom Core
        │  versions, constraints, evidence
        ▼
  Proposed plan  →  independent npm + project verification
```

[Deploom MCP](https://github.com/levencode-labs/deploom-mcp) is the user-facing agent integration and includes a pinned copy of Core in its published wheel. You do not need to install Core separately to run that wheel.

## Documentation

- [MCP integration and pinned Core](docs/INTEGRATION.md)
- [Testing boundary](docs/TESTING.md)
- [Release process](docs/RELEASING.md)
- [Architecture/extraction background](docs/EXTRACTION_STATUS.md)
- [Historical experiments and limitations](docs/AB_NO_SKILL_PROTOCOL.md)

## Repository family

| Repository | Purpose |
| :-- | :-- |
| **[deploom-core](https://github.com/levencode-labs/deploom-core)** | Core decision and planning engine |
| **[deploom-mcp](https://github.com/levencode-labs/deploom-mcp)** | MCP tools, Blueprint adapter, agent Skill, and authorized evidence workflows |

DepLoom Core and its first-party schemas are licensed under the [Apache License 2.0](LICENSE).

Download Core and the matching checksums from [GitHub Releases](https://github.com/levencode-labs/deploom-core/releases/latest). Run project acceptance on the final dependency tree.
