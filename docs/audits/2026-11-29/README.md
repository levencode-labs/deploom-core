# DepLoom remediation checkpoint

The [51-row audit matrix](remediation.json) records implementation, verification, source merge, publication and installed acceptance separately. It preserves the original 31 findings, 17 recommendations and three findings from the re-audit, followed by newly observed defects.

The Playground OSV delivery is live at source commit `0c5d1a05163a5d6a053e3f8b37a97dc28b4da156`. The corrective package release remains **NO_GO**. GitHub lists Core 0.1.22, MCP 0.2.34 and CLI 0.2.31 as the public releases. Both live signed knowledge schemas remain at revision 67.

## Stage checkpoints

| Stage | Evidence available | Remaining acceptance |
| --- | --- | --- |
| 1. Privacy, process ownership and Windows | Source fixes, native checks, required gate readback and controls | Historical Windows cause and ordinary installed release checks |
| 2. Corrective candidate | Cardinality, docs and OSV protections in source, deployed Playground, staged archive lifecycle, release protection controls | Public package publication, resulting immutable release readback and ordinary installation |
| 3. Knowledge and recipes | 26 strengthened cards, two new evidence-scoped cards, 10 typed recipes and signed staging | Production signing plus installed acceptance for the published edition |
| 4. MCP, clients and measurements | Exact 32-transition envelope, partial native client receipts, complete local A/B and browser Worker evidence | End-to-end Codex, OpenCode and Claude Code acceptance |
| 5. Campaign | Existing-cohort workflow, bounded path search, npm execution and recovery verified in source and staging | Ordinary installed release acceptance |
| 6. Profiles and performance | Native Windows and Linux pnpm and Yarn PnP qualification, host experience, Python 3.14 and measured optimizations | Ordinary installed release acceptance for newly qualified profiles and public selector companions |

## Final staged chain

Core `725cce877300630f1ebf1d4fb4402bbc1687c168` → MCP `0ff43ef1fcf4fdd050c75139c83bb3d633842dc2` → CLI staging `380c7f9a0f7c28c106e3aa2dab5cd9e8ba533394` with the same tree at merge `ac7b38aeec990323bd19b6a7acdff9d3aa2fa84e`.

Clean installation, update from 0.2.31, interrupted update recovery and rollback passed on Linux x64, Linux arm64, macOS arm64 and Windows x64. A separate Windows Server Core clean installation passed with the network disabled. See the [native lifecycle CI](https://github.com/levencode-labs/deploom-npm/actions/runs/46329701587) and [pinned hashes and job receipts](cli-final-staging-receipt.json).

The final signed launcher qualification is **PASS 4/4 native staged profiles**. It uses the four exact native archive digests and the final MCP wheel, with per-profile status or reasons in the [signed launcher CI](https://github.com/levencode-labs/deploom-npm/actions/runs/46331290402).

The signed freshness candidate and expanded corpus remain staged. The candidate passed the signed install and expiry checks against the final staged reader and a previously published legacy reader. [Freshness candidate CI](https://github.com/levencode-labs/deploom-npm/actions/runs/46328927489)

## Remaining production gates

The original failed native Windows receipt for MCP #53 is missing from the retained run artifacts. Later watcher refusals and successful reruns are preserved in the matrix. [Issue #53](https://github.com/levencode-labs/deploom-mcp/issues/53) · [Original native job](https://github.com/levencode-labs/deploom-mcp/actions/runs/46243956429/job/141286776774)

Live client project acceptance remains incomplete. See the [native client receipts](installed-client-qualification.json). Corporate npm and knowledge transfer follows accepted public delivery.
