# Retained postmerge Windows source-continuity refusal

## Native result

MCP [run 46650876381](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876381),
[job 142654406091](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876381/job/142654406091),
tested merged MCP `4c8764783cac45bd0319d6c265ad08cc8b6490ea` with Core
`1113e47d93e3129ff7cd9018b6be22573775bed2`. All twelve preassigned observations
ran once: **11 PASS, 1 FAIL, 0 NOT_RUN**. Attempt 10 failed; attempts 11 and 12
were the remaining planned observations, not retries. The aggregate remains
FAIL. No model calls, test exclusions or changes to the fixture/toolchain occurred.

The installed wheel SHA-256 was
`66e93e0a7cefbdf149cdd6e2303f3fe136a998247b2818b54770d54897782ff8`.
Runner image was `win25-vs2026` / `20261123.321.1`, Python `3.12.10`.
The aggregate reports unchanged source-input hashes and 275.0 seconds elapsed.

[Artifact 15490290830](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876381/artifacts/15490290830)
was independently downloaded: 58,112 bytes, SHA-256
`daa9fd851457768a9119e5f0cec90e239900d9ec41be2b8e32ed7c417c65557e`.
Every one of its 35 report/verification/diagnostics members matches the exact
size and digest in aggregate.json. The failed observation has verification and
diagnostic receipts but no success report; that absence is preserved. The
companion JSON retains the aggregate, all member identities, all twelve
observations' guard facts and the complete failed receipts.

## Exact failed boundary

The failed receipt records strict-frozen-install exit code 0, guaranteed-tree
supervision, zero descendants, and no timeout/cancellation. It then returns
WORKSPACE_VERIFICATION_UNPROVEN / CURRENT_WORKSPACE_INPUT_CHANGED.

| Actual filter input | Relevant action | Public fixture path | Guard result |
| --- | --- | --- | --- |
| Outer live continuity | FILE_ACTION_MODIFIED (3) | packages/app | Strong revalidation, ultimately REFUSED |
| Nested new-watcher retention | FILE_ACTION_MODIFIED (3) | packages/legacy | REFUSED / RELEVANT_EVENT |

The outer filter received 1,586 notifications, one relevant; the nested filter
received five notifications, one relevant. Both captures are complete and
untruncated. The legacy path digest is
`f1384e862c6f02509034d8c37701f72d376eedc9e0998820b58285724f3d4cfb`;
the app digest is
`f5d9f195cce3dff50cd9d60fb2c00be6d87d4e79ccfb74151c34090c600b7ea4`.
For both, post-verdict observation reports DIRECTORY, matching normalized and
canonical hashes, no short-name shape, and no excluded path component.

The authoritative decision sequence is live relevant event → complete source
manifest comparison → candidate retention RELEVANT_EVENT → SOURCE_CONTINUITY
refusal. At this Core revision the retention call is reached only after the
complete manifest key matches the sealed source. The candidate then refuses
any relevant notification without a second full capture. All eleven successful
observations delivered both app and legacy action-3 notifications to the outer
live filter and none to either retention filter. Thus the new evidence isolates
the different decision boundary, while preserving the failed result.

## Scope of the diagnosis

The two directory notifications being split across the revalidation boundary
is consistent with a timing-sensitive retention refusal. No evidence proves
the exact writer syscall, event-time filesystem object identity, or that the
notification was harmless metadata. In particular, the old retention guard
checks relevant events before root/project identity; its RELEVANT_EVENT reason
alone does not prove that simultaneous identity loss was absent.

A proposed repair can avoid that uncertainty by allowing at most one extra
complete matching source capture under the same demonstrably healthy watcher,
original identities and original deadline. It must preserve every event,
reject any new relevant suffix during the final capture, and reject delivery,
overflow, thread, identity and deadline failures. It must not ignore directory
notifications or trust the post-verdict stat as authorization. This report
records evidence for that proposal; it does not claim that a runtime repair has
already passed native qualification.

The earlier [failed run 46615397868](https://github.com/levencode-labs/deploom-mcp/actions/runs/46615397868)
still lacks its original relevant event path. Its exact cause remains
OPEN_DIAGNOSIS_REQUIRED, and [historical MCP issue #53](https://github.com/levencode-labs/deploom-mcp/issues/53)
remains separate and unresolved. The earlier PR84 twelve-PASS series is retained
as a separate observation; it does not replace this eleven-PASS/one-FAIL result.

Ordinary merged MCP CI [46650876113](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876113)
completed 13/13 jobs successfully and the actual native audit
[46650876031](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876031)
completed 4/4 jobs successfully. Those successes do not override the failed
Windows observation series. No release acceptance follows from this report.
