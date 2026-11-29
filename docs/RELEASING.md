# Releasing this component

This procedure releases **this repository only**. It never releases Desktop or a
project whose dependencies are being migrated. Use Python 3.12 or 3.13, Git and
the existing GitHub SSH identity. No local PAT, `gh auth login`, browser upload or
global proxy change is required. GitHub Actions uses its short-lived built-in
repository token; only the final publishing job has `contents: write`.

## Release from protected main

Prepare the next unused SemVer version on a release branch. Update the package
version in `pyproject.toml`. For MCP, include the version in
`src/deploom_mcp/__init__.py` and regenerate `release-manifest.json` with
`python scripts/update_release_manifest.py` against the staged Core gitlink.
Update any installation examples that name the release archive. Core keeps
its separate engine `VERSION` identifier.

Submit the branch as a pull request. Merge it after the required checks pass.
Record the merge SHA and run the applicable installation checks on that exact
revision. Verify that main CI for the same SHA passed. In a clean checkout,
fetch main and tags, then create a new annotated tag pointing to the accepted
commit. Set both variables to values from that acceptance record.

```powershell
git fetch origin main --tags
if ($LASTEXITCODE) { throw 'Fetch failed' }
if ((git rev-parse origin/main) -ne $releaseSha) { throw 'Requalify the updated main' }
if ((git show "${releaseSha}:pyproject.toml") -notcontains "version = `"$releaseVersion`"") { throw 'Package version differs' }
git tag -a "v$releaseVersion" $releaseSha -m "Release v$releaseVersion"
if ($LASTEXITCODE) { throw 'Tag already exists or creation failed' }
git push origin "refs/tags/v$releaseVersion"
if ($LASTEXITCODE) { throw 'Check the remote tag and workflow before retrying' }
```

The active rulesets require PR checks for main and protect matching version
tags against update and deletion. The legacy `-NewRelease` launcher attempts
an atomic main and tag push. Use the protected-main route above for these
repositories. After the tag push, follow the ordinary Component release
workflow and its exact-SHA, artifact and draft checks below.

## What happens automatically

The tag starts the **Component release** workflow. It waits for the existing full
`main` CI on the exact version commit instead of running that unit matrix twice.
The workflow checks repository/tag/version/source identity, sanitizes tracked
source, builds wheel and sdist, installs the wheel outside the checkout, rebuilds
from sdist and checks the rebuilt wheel. MCP also requires its packaged P1/D1
correctness and proxy gates at the same source revision.

Draft releases are discovered through the authenticated release list and then
addressed by release ID; the public tag lookup cannot discover a draft.

Only after these gates pass does it create a draft release, upload the wheel,
sdist, `RELEASE-EVIDENCE.json` and `SHA256SUMS.txt`, verify every server-side
SHA-256/size, and publish. No PyPI upload or new credentials are configured.
A green release does not expand the supported migration matrix or replace real
project acceptance. These tools never replace an existing tag or different published asset bytes;
they do not configure additional repository-admin tag rulesets.

## Signing and recovery

The publisher uses the repository-scoped GitHub Actions token. The Ed25519 key
for migration knowledge belongs to the separate knowledge publisher. For a
planned rotation, release and verify compatible readers with the reviewed new
trust pin before switching the publisher. Test old and new editions on both
client versions, including offline verification and rejection of unknown keys.
For a suspected compromise, suspend signing, record the affected revisions and
distribute the reviewed replacement trust policy through the normal release
chain. Private keys stay in the protected signing environment. Preserve prior
artifacts for investigation. Publish repaired content under a new revision or
version and verify it from an ordinary installation.

## Completion and retries

Read the tag and its peeled commit from the remote, then find the Component
release workflow for that tag. Verify its source SHA against the recorded
merge SHA. If publication failed, rerun the failed jobs for that workflow.
The publish job downloads the qualified artifact ID and verifies the bundle
digest and the checksum manifest. It accepts identical existing assets, fills
missing draft assets and rejects conflicting names, sizes or digests.

```powershell
git ls-remote --tags origin "refs/tags/v$releaseVersion" "refs/tags/v$releaseVersion^{}"
```

If CI found a source defect, preserve the failed tag, fix and merge the source,
then prepare and qualify a new patch version through its own PR. If source or remote state changes
unexpectedly, inspect the recorded commit/tag and worktree before continuing.
Never move an already published tag to make a failed attempt look successful.
