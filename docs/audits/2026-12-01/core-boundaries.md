# Core boundary follow-up — 2026-12-01

Base reviewed: `7f6426c001f7197fd1659d51f6946fcc9a8655b3`.
This note records the narrowly reproduced Core findings and local remediation.
It is not a release acceptance receipt or a replacement for the earlier audit matrix.

## Findings and changes

| Finding | Before | Change |
| --- | --- | --- |
| N01 residual standalone helper policy gap | The generated prompt could recommend `manual_dependency_audit.py` under a private-scope host policy, while the helper constructed a native public-registry audit command without that policy admission. A synthetic lockfile contained a private transitive dependency; dispatch was intercepted and no data was sent. The separately guarded MCP audit route already enforced its policy. | Standalone report/audit entry points and the original native dispatch refuse private, malformed, or restricted host policies before dispatch. Restricted generated prompts direct the agent to MCP `audit_dependencies`. Its admitted injected Runner remains supported. |
| Transition target endpoint hardening | The public transition refiner could return `safe=True` for a target outside a package's finite domain. Normal planner callers supply a domain-valid solver target, so this reproducer does not establish an unsafe end-to-end plan. | Refuse an out-of-domain target with `INVALID_TARGET_ENDPOINT: OUTSIDE_DOMAIN`. A recorded current version outside the final candidate domain remains a valid baseline. |
| D08 Python documentation | README stated Python 3.12–3.13 while project metadata and the configured CI matrix supported 3.12–3.14. | Align README with `>=3.12,<3.15`. |

The standalone policy check covers `DEPLOOM_DRAFT_PRIVATE_SCOPES`,
`DEPLOOM_MCP_PRIVATE_SCOPES`, `DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE`,
`DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE`, `DEPLOOM_MCP_LOCAL_CACHE_ONLY`, and
`DEPLOOM_MCP_RECORDS_MIRROR_ONLY`. A supplied runtime environment can add a
restriction but cannot erase the host's restriction. `MIGRATION_OFFLINE` and
`KNOWLEDGE_DISABLED` retain their separate migration/knowledge meaning; these
flags are not a system-wide network sandbox. An unavailable guarded audit
remains blocked or `UNKNOWN`, never an assumed clean result. Ordinary explicit
registry/mirror routes without a restrictive audit policy remain available.

## Negative tests and verification

The added tests fail against the preceding implementation: private and malformed
scope policies reached native dispatch; restricted metadata dispatch and prompt
generation lacked the new boundary; an out-of-domain target was reported safe.
The mirror-only admission test also failed before its parity correction.
Tests intercept native calls and do not contact registries.

Final focused Core verification: **72 tests passed** on Python 3.13.5, using the
hash-locked dependencies from the matching npm runtime lock. Coverage includes
canonical scopes, malformed policy, runtime-environment restriction union,
pre-dispatch refusal, typed CLI errors with no report output, RU/EN prompts,
unrestricted explicit mirrors, guarded Runner preservation, target-domain
rejection, and a current endpoint outside the final domain.

Independent integration against MCP `0ff43ef1fcf4fdd050c75139c83bb3d633842dc2`
and this helper: **51 tests passed**, including scoped inventory, aliases,
transitive dependencies, approved mirrors, redirects, and candidate audit
admission. The test helper path was explicitly set to this candidate checkout;
no release manifest or integrity check was weakened.

## Environment limitations

The full local Core candidate run executed **849 tests** and reported
**6 failures, 11 errors, and 95 skips**. All errors and the native preparation
failures were blocked by `PROCESS_TREE_OWNERSHIP_UNAVAILABLE`: this container
does not expose the required `/proc/self/task/<pid>/children` capability.
The native semver comparison consequently received unknown results; an
instrumented dispatch confirmed the same supervisor exception without changing
the guard. This is not a green full-suite result. The full run preceded the
final mirror-only parity and documentation edits; the final focused run above
includes them. Native platform CI and release checks must establish their own
results against the eventual commit. No process ownership guard or test matrix
was weakened, and this note makes no new Windows/macOS execution claim.
