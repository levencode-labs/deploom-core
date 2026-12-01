# Core independent second pass — 2026-12-01

Baseline: `be67725766106529a2d9fdd76cd0abad617326f9`.
This checkpoint supplements the earlier [Core boundary audit](core-boundaries.md).
It records source fixes and local verification, not publication or installed
release acceptance.

## Reproduced findings

| ID | Priority | Reproducer and scope | Correction |
| --- | --- | --- | --- |
| C01 | P1 | The public `migration_research.collect` helper accepted `--include-osv` for a host-private package and dispatched its identity to the public lookup callback. Public release intelligence also ignored the host's external-evidence restriction for an ordinary public package. Calls were intercepted with synthetic names; no private data was transmitted. | Optional public research and release lookups now check the union of Core and MCP host restrictions before transport or evidence reuse. A private package, malformed scope policy or restricted host produces an explicit unavailable/unknown reason. |
| C02 | P1 | Generic text/JSON helpers selected `GITHUB_TOKEN` / `GH_TOKEN` by a substring anywhere in the URL. A non-GitHub URL containing `github` or `api.github.com` received the synthetic bearer header. The helpers also inherited registry authentication, cookies, query parameters, custom headers and client certificates when fetching public release information. Current release-building code constructs canonical GitHub URLs, so the substring reproducer establishes a generic helper defect, not an asserted remote exploit through current registry metadata. | GitHub bearer headers require an exact allowed HTTPS hostname on the default port without user information. Public evidence uses an independent session. Configured proxy routing and CA verification remain available; registry identity, client certificates and implicit netrc authentication do not transfer to public sources. Responses and temporary sessions are closed. |
| C03 | P2 | `refine_transition_safe_groups` reported `safe=True` for an unchanged target forbidden by `USER_BASELINE_REQUIRED_UPDATE` or `USER_EXACT_TARGET`. Normal planner callers use solver-validated targets, so this is a public transition API boundary defect. | Validate the complete final assignment before applying exceptions that permit the recorded baseline to predate a required change. Existing out-of-domain diagnostics and the explicit unsupported-cardinality result remain intact. |
| C04 | P3 | The test guide listed only three of the six configured general CI profiles. | List all current profiles and the separate ownership jobs. |

The public evidence policy covers `DEPLOOM_DRAFT_PRIVATE_SCOPES`,
`DEPLOOM_MCP_PRIVATE_SCOPES`, `DEPLOOM_DRAFT_DISABLE_EXTERNAL_EVIDENCE`,
`DEPLOOM_MCP_DISABLE_EXTERNAL_EVIDENCE`, `DEPLOOM_MCP_LOCAL_CACHE_ONLY`, and
`DEPLOOM_MCP_RECORDS_MIRROR_ONLY`. A public-research option selects a lookup; it
cannot override host restrictions. As in the previous audit, migration-only
and knowledge-only flags retain their separate meanings.

## Verification

Environment: Linux, CPython **3.13.5**, Node **24.22.3**. Dependencies were
installed with hash enforcement from the unchanged npm POSIX runtime lock,
SHA-256 `8d8bc412c46bf89d30af602e9664530f754e4558b7dddfee2600c4732d60accd`.

The new policy, credential-origin and unchanged-target tests were exercised
against the baseline before implementing their fixes. They reproduced the
described failures using intercepted transports and synthetic credentials.
The final tests also use a real loopback HTTP receiver to confirm that a URL
whose path contains GitHub's name receives neither a GitHub token nor registry
identity. Allowed GitHub origins, unrestricted explicit public research,
approved private metadata routes, proxy/CA transport settings, valid solved
targets and current versions outside the final domain remain covered.

The final focused command covers **42 passing tests**:

```bash
python -m unittest tests.test_required_transition tests.test_peer_solver_transition tests.test_public_evidence_policy tests.test_manual_audit_host_policy tests.test_registry_privacy tests.test_private_metadata_routing -v
```

The complete suite was run before and after the changes without filtering:

| Checkout | Tests executed | Failures | Errors | Skips |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 849 | 6 | 11 | 95 |
| Corrected source | 858 | 6 | 11 | 95 |

The failing test/subtest identities are identical. Their native preparation,
semver and process-lifecycle operations remain blocked by
`PROCESS_TREE_OWNERSHIP_UNAVAILABLE` because this host does not expose the
required `/proc/self/task/<pid>/children` interface. A separate 97-test
integration selection covering OSV evidence, registry identity/context,
explicit targets and process supervision likewise had only the six known
native ownership errors, with one platform skip.

This is **not a green full-suite result**. No process guard, dependency hash,
test or CI profile was weakened. Native CI must verify the eventual commit on
its configured platforms, followed by any required consumer pin and release
acceptance.

## Further improvements

1. Centralize optional evidence transport and host-policy admission across
   standalone helpers so a new helper cannot accidentally omit the boundary.
2. Keep public evidence and private registry credentials in separate transport
   objects by construction; add cross-component transport-admission checks to
   installed consumer qualification.
3. Break the large planning module into separately testable metadata,
   evidence, model-extraction and publication components while preserving the
   current exported API and exact acceptance fixtures.
4. Continue recording source, consumer pin, signed package publication and
   ordinary installed acceptance as different states; a merged Core fix is
   not proof that the published CLI contains it.
