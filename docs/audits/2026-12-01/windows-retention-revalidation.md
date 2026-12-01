# Bounded strong revalidation for a late Windows retention event

## Observed problem

MCP [native observation run 46650876381](https://github.com/levencode-labs/deploom-mcp/actions/runs/46650876381)
at MCP `4c8764783cac45bd0319d6c265ad08cc8b6490ea` / Core
`1113e47d93e3129ff7cd9018b6be22573775bed2` preserved twelve planned results:
eleven passed and attempt 10 failed. The exact failed guard received
FILE_ACTION_MODIFIED for `packages/legacy` during candidate retention, after a
matching complete source-manifest capture. The outer live watcher had already
received FILE_ACTION_MODIFIED for `packages/app`. Successful observations saw
both before strong revalidation. Both paths were observed as directories after
the verdict; that observation is diagnostic and cannot authorize ignoring them.

Artifact `15490290830` is 58,112 bytes, SHA-256
`daa9fd851457768a9119e5f0cec90e239900d9ec41be2b8e32ed7c417c65557e`.
All 35 retained receipt members were independently verified against the
aggregate; the failed attempt and its missing success report are preserved.
The retained [analysis](windows-react-46650876381.md) and
[receipt evidence](windows-react-46650876381.json) keep those original results.
The exact originating writer operation remains unproven. Earlier failed run
46615397868 and historical MCP issue #53 remain separate unresolved evidence.

## Rule and authority

The existing healthy-live-event rule permits a complete matching source
manifest to establish a new boundary. The repair applies that same rule at most
once more when a healthy candidate watcher observes a late relevant event.

1. The first complete source manifest must match. A mismatch immediately
   refuses, even if a later read could observe restored bytes.
2. Retention drains the watcher and verifies delivery, thread and original
   root/project object identities. Those failures take priority over relevant
   events. Only a healthy RELEVANT_EVENT refusal permits another capture.
3. The second complete manifest uses the same candidate watcher, the original
   caller deadline and the cursor of the already drained event prefix. The
   entire event history remains intact; no watcher is cleared or rearmed for
   this extra capture.
4. Final retention requires a matching manifest, a proven drain, live healthy
   delivery, unchanged identities and no new relevant event after that cursor.
   A second relevant event or exhausted time refuses. There are at most two
   full captures in one continuation.
5. On success, the accepted prefix cursor is retained alongside the watcher.
   Later events remain outside it and must pass the ordinary live guard. A
   healthy event does not cause the accepted prefix to be scanned repeatedly.

The cursor does not declare any path or event harmless. It records only the
prefix preceding the new complete capture. Notifications arriving during that
capture are in its suffix and therefore block acceptance. A watcher error or
identity loss cannot gain authorization from an equal endpoint manifest.
Queued errors discovered when retiring the preceding live watcher also refuse;
failed replacement arming cannot fall through to manifest-only authorization
after a previously proven stream.

The existing policy permits a witnessed mutation restored before a healthy
strong capture to match the original manifest. This patch preserves that
policy; it does not claim that every historical transient mutation permanently
poisons a snapshot. Mutation during the final capture and lost-interval
mutation/restoration remain refusals for this continuation. Existing callers
abort and retire or replace a snapshot after False. This patch does not add
persistent snapshot poisoning or authorize callers to retry a refused epoch.

## Deterministic controls

The new split-notification regression uses real complete manifests and injects
the retained native event sequence through controlled watchers. It fails on
Core `1113e47` at the expected acceptance assertion and passes with the repair.
The repair must also pass these focused controls:

| Control | Required result |
| --- | --- |
| App notification, matching capture, late legacy notification, matching quiet capture | PASS, exactly two captures, one candidate watcher |
| Subsequent continuation with only the previously accounted prefix | PASS without a new full capture |
| Covered file changed after the first capture | FAIL |
| First manifest mismatches, then bytes are restored | FAIL without a second capture |
| Relevant event and same-byte root-directory replacement | FAIL with identity priority |
| Relevant event and overflow | FAIL without another capture |
| Queued error during old watcher stop | FAIL without replacement arming |
| Replacement watcher cannot arm after a proven stream | FAIL without manifest-only fallback |
| Relevant events continue through the second capture | FAIL after exactly two captures |
| File mutation/restoration during the final capture | FAIL despite equal endpoint bytes |
| First capture uses six seconds of a ten-second original budget | Second receives four seconds; expiry refuses |

Local verification: new regression file 10 passed; existing live-continuity
diagnostic file seven passed and two native-Windows tests skipped on Linux;
existing exact-budget controls six passed and strict cleanup controls eight
passed (31 passed, two native-only skips in total).
Native qualification of the changed runtime is a separate required result.
Watcher buffers, path exclusions, source hashes, fixtures, package versions
and model/API policy remain unchanged. Every accepted capture still needs the
complete manifest and the healthy quiet watcher boundary described above.
