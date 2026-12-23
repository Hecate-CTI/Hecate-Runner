# Dependency security maintenance

The November 2026 refresh updates the production lock and raises the direct
PyJWT requirement to 2.15.0. uv constraints preserve security floors for affected
HTTP, TLS, HTML selector, image-processing and file-locking dependencies without
installing additional optional features. Python **3.11.5 or newer** is required
by fixed Soup Sieve releases; the supported Python minor versions are unchanged.

Run `uv sync --locked --dev` against a sibling Core checkout with matching
dependency metadata. Rebuild production runtimes from `uv.lock` without the dev
group, using built Core/Runner wheels rather than editable installs. Services
execute their protected installed runtime, so pulling a source update does not
deploy dependency fixes. Use the runtime updater and retain its recovery snapshot.

## December 2026 runtime changes

Use the matching Core checkout when updating this lock. Removing unused
LangChain Core removes LangSmith and orjson from the runtime. Runner declares
websockets directly for CertStream and its connectivity check. Verify that
`websockets.sync.client` imports in the isolated runtime.

The [critical orjson advisory](https://github.com/advisories/GHSA-x24x-6cph-g679)
lists no patched version. Check the built environment as well as the lock before
installing a new runtime. An existing installation retains its old packages.

## Remaining upstream advisories

**Pillow.** The ATT&CK library requires Pillow. Its use of version metadata and
font handling does not require [ImageMath](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9).
Keep untrusted images out of ImageMath operations. Recheck this constraint when
adding image processing or upgrading the ATT&CK library. No patch is listed
for CVE-2026-137940. Keep the advisory visible until it can be resolved.

**DiskCache.** Version 5.6.4 has the same `diskcache/core.py` as 5.6.3.
The [upstream changes](https://github.com/grantjenks/python-diskcache/compare/v5.6.3...v5.6.4)
affect publishing and version metadata. Keep pySigma caches under private
service homes. Never share or restore cache state across trust boundaries.


The pySigma 1.x lock includes DiskCache 5.6.3, which has an unresolved unsafe
pickle-deserialization advisory:
[GHSA-w8v5-vhqr-4h9v](https://github.com/advisories/GHSA-w8v5-vhqr-4h9v).
pySigma 2 replaces that dependency, but the current Kusto, CrowdStrike and
Elasticsearch backends require pySigma below 2. Do not force incompatible versions
or accept untrusted cache databases to clear a scanner result.

The finding is not ignored. Full scheduled/manual audits continue reporting it;
PR checks block new matches. Service homes and private state directories restrict
cache writers, but are not a fix for the underlying package. Revisit the migration
when compatible backends are released.

## Merging GitHub Actions Dependabot PRs

Dependabot PRs that only bump Actions under `.github/workflows/` require the
GitHub CLI `workflow` OAuth scope. A token with only `repo` can update most
branches but cannot merge workflow-file changes:

```bash
# Clear any env override first, then refresh scopes
env -u GITHUB_TOKEN -u GH_TOKEN gh auth refresh -h github.com -s repo,workflow,read:org
```

Approve the device login in the browser, then `gh pr merge --squash` as usual.
Alternatively merge those PRs in the GitHub web UI, which does not need the
CLI `workflow` scope.
