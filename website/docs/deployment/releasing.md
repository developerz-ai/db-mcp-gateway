# Releasing

Releases are triggered by a `v*` git tag. The `.github/workflows/release.yml` workflow then:

1. **Preflight.** Fails the release before any build when the tag (minus its `v`) differs from the `version` in `Cargo.toml`, so an image never reports a version other than its tag. It also decides which moving tags this release may move (below).
2. **Reuses the tested `main` image.** The tag sits on a commit `main` CI is already building, so the release waits for that `ci.yml` run (up to 40 minutes):
   - **Green** — its `sha-<7>` multi-arch manifest, the image the quality jobs gated, is re-tagged: the release index points at the very per-arch images CI tested (same per-arch digests). The index digest itself differs from `sha-<7>`'s, because the release adds its own annotations (below).
   - **Red** (failed or cancelled) — the release is **blocked** and fails with an error. Nothing ships from a commit CI rejected; fix it and tag the next patch.
   - **No `ci.yml` push run for the commit** (after a 2-minute grace), or a green run whose `sha-<7>` image is missing from either registry — the release is **blocked** too. Nothing is built from the tag: an image no test ran against never ships. (Preflight has already refused a tag whose commit is not on `main`.) A `main` commit that changes nothing in the image (docs, tests, tooling) has no image of its own; a `chore(release)` commit always has one, because it changes `Cargo.toml`. To release from another commit, publish its image first: `gh workflow run ci.yml --ref main -f publish=true` while it is `main`'s tip.
   - An Actions API error, or a run still going after 40 minutes, fails the job; re-run it.
3. Tags it `X.Y.Z` and, where preflight allows, `X.Y`, `X` and `latest`.
4. Pushes the same tag set to two registries: `ghcr.io/developerz-ai/db-mcp-gateway` (the public artifact) and a DigitalOcean Container Registry mirror (the in-cluster source, which the project's own deployment pulls by release tag).
5. Once the image is published and signed, packages `deploy/helm/db-mcp-gateway` at the release version (chart version and `appVersion`), pushes it to `oci://ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway`, signs it (cosign keyless) and attests its provenance. If this job fails the image stays published and the GitHub Release is not created; re-run the job. A re-run reuses the chart the same commit already pushed. A version already published with other content fails instead of moving, and so does one the registry cannot say is absent.
6. Creates a GitHub Release with auto-generated notes.
7. Lists the release in the [official MCP registry](https://registry.modelcontextprotocol.io) as `io.github.developerz-ai/db-mcp-gateway`: `server.json` of the tagged commit, with the version from the tag. The registry accepts the image because the `Dockerfile` labels it with that name (`io.modelcontextprotocol.server.name`). This job (`mcp_registry`) comes last and nothing waits for it: when it fails, the release stands and the run stays green, but the job is red and the run's page shows an error. Re-run that job alone; an entry that is already there is accepted.

GHCR is the public distribution channel because this is an open-source project — public images are free, unmetered for pulls, and don't have Docker Hub's rate limits.

### Moving tags only move forward

`X.Y.Z` is always pushed. The moving tags move only when this tag is the highest released semver in their line, ranked over every `vX.Y.Z` tag in the repository:

| Tag | Moves when the release is the highest… |
|---|---|
| `latest` | of all releases |
| `X` | in major `X` |
| `X.Y` | in minor `X.Y` |

The tagged commit must be on `main` (preflight refuses any other). So a `v1.6.1` tagged there after `v2.0.3` gets `1.6.1`, `1.6` and `1`, but `latest` stays on `2.0.3`. The GitHub Release's "Latest" badge (`make_latest`) follows the same rule. Prereleases move none of them.

## Cutting a release

`main` takes changes through pull requests only — no direct pushes.

```bash
# 1. The version, on a branch, and a PR
bin/release next                 # the commits since the last tag, and the version they call for
git switch -c release/X.Y.Z
bin/release prepare X.Y.Z        # Cargo.toml, Cargo.lock, server.json and every pinned image tag, then the tests that compare them
git commit -am "chore(release): X.Y.Z"
gh pr create --fill

# 2. After the PR is merged
bin/release tag                  # which commit gets the tag, whether main's CI is green on it, and whether both registries have its image
bin/release tag --apply          # creates the annotated tag and pushes it: this publishes
bin/release watch                # follows release.yml and release-smoke.yml to one verdict, for the version main has
```

`tag` says `NOT RUN` when it cannot tell yet: CI still runs, or a registry does not answer. `FAILED` with a missing image means that the release would be blocked: nothing was tagged. The DigitalOcean registry is private: without a login for it, `tag` goes by GHCR alone and says so. One CI job pushes to both, and `release.yml` looks in both before it publishes anything.

A pull request with other changes may carry the version too: run `bin/release prepare` on its branch. `bin/release --help` has the details. When `watch` says `PASSED`:

- `ghcr.io/developerz-ai/db-mcp-gateway:X.Y.Z` is pullable.
- `ghcr.io/developerz-ai/db-mcp-gateway:latest` points at it, if it is the highest release.
- `helm show chart oci://ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway --version X.Y.Z` answers. GHCR creates a new package private: after the first chart publish, an owner makes it public once in the package settings.
- A GitHub Release exists with the changelog.

`watch` does not look at the MCP registry. This does: `curl -s 'https://registry.modelcontextprotocol.io/v0/servers?search=io.github.developerz-ai/db-mcp-gateway' | jq -r '.servers[].server.version'`.

## Versioning

Semver. Pre-1.0 we don't promise compat between minors — `0.x.y` to `0.(x+1).0` may break config schema, MCP tool surface, or audit log shape. The release notes will call out any break.

Post-1.0:

- Patch (`1.2.3` → `1.2.4`) — no behavior changes a config has to react to.
- Minor (`1.2.x` → `1.3.0`) — additive only: new tools, new config keys (always with safe defaults), new sinks.
- Major (`1.x.y` → `2.0.0`) — breaking change. Documented migration path in release notes.

## Prereleases

`v1.2.3-rc1`, `v1.2.3-beta1` etc. push with the literal tag (`1.2.3-rc1`) and **do not** move `latest`, `X` or `X.Y`, and the MCP registry does not list them. `Cargo.toml` must carry the same prerelease version, or preflight fails. Use these for previews against a staging gateway. The commands are the same, `bin/release prepare 1.2.3-rc1` first; `bin/release next` still counts from the last stable release.

## Image provenance

The image is built once, from a clean checkout, by `ci.yml` on the `main` push; `release.yml` only re-tags it. Each per-arch image carries a BuildKit SBOM and max-mode SLSA provenance. `release.yml` then signs the release index (cosign keyless, the workflow's own OIDC identity) and attests its build provenance, in both registries, before `latest` moves; the Helm chart is signed and attested the same way. Verify the image against its own tag, with cosign 3 (2.x answers `no signatures found`: it does not read the bundle format the release writes), and deploy the digest that was verified (the chart: [Kubernetes](kubernetes.md#install-with-helm)):

```bash
image=ghcr.io/developerz-ai/db-mcp-gateway
digest=$(docker buildx imagetools inspect "$image:X.Y.Z" --format '{{json .Manifest}}' | jq -r .digest)
cosign verify "$image@$digest" \
  --certificate-identity https://github.com/developerz-ai/db-mcp-gateway/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  && echo "deploy $image@$digest"
```

### Image labels on a reused image

The per-arch image config labels are written at build time, so a reused image keeps the ones `ci.yml` gave it: `org.opencontainers.image.version` there is the CI per-arch tag (`linux-amd64-<sha>`). Changing a config label would change the digest — it would no longer be the tested image — so the release identity is set on the multi-arch index instead: annotations `org.opencontainers.image.version` = `X.Y.Z`, `org.opencontainers.image.revision` = the tagged commit, `org.opencontainers.image.source` = the repository. `db-mcp-gateway --version` reports `X.Y.Z` either way (preflight checked it against `Cargo.toml`).

## Yanking a release

Don't delete tags. To pull a broken release out of circulation:

1. Cut the next patch with the fix.
2. `latest` moves to the new patch automatically on tag push, as long as it is the highest release.
3. Note the yank in the next release's notes.

Deleted tags break anyone who pinned to that version. Cutting a forward fix is always safer.
