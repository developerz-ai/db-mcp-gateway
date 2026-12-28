#!/usr/bin/env bash
# bin/release, on a real repository with an `origin`: `next` counts only what
# ships and leaves a breaking change to a maintainer; `prepare` moves every pin
# of the old version and nothing else, or refuses and changes nothing; `tag`
# refuses or waits on what CI and the registries say, is a dry run without
# --apply, and tags the commit that set the version, once; `watch` ends in what
# release.yml and release-smoke.yml became. A prerelease goes the same way.
# Stubbed: gh, docker, sleep, bin/snapshot-check.
# shellcheck disable=SC2015,SC2016  # `fail` exits, so `a && b || fail` cannot misfire; quoted text is a workflow's
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset CARGO_TARGET_DIR DBMCP_VERBOSE GITHUB_ACTIONS
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
  GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

fail() { printf 'FAIL: %s\n--- output\n%s\n' "$1" "$(<"$work/out")" >&2; exit 1; }

# Everything the image is built from counts as shipping.
ships=$(sed -n '/^SHIPS=(/,/)$/p' bin/release | tr '()' '  ')
while read -r path; do
  [[ " ${ships//$'\n'/ } " == *" ${path%/} "* ]] || { echo "FAIL: $path is in the build context, not in SHIPS" >&2; exit 1; }
done < <(sed -n 's/^!//p' .dockerignore)
# `watch` finds the smoke run by the title the workflow gives it.
grep -qF "format('release-smoke {0}', github.event.workflow_run.head_branch)" .github/workflows/release-smoke.yml \
  || { echo 'FAIL: release-smoke.yml does not title its runs release-smoke <tag>' >&2; exit 1; }

# `tag` looks for the image where release.yml's job `reuse` does, in the same way.
for line in '  REGISTRY: ghcr.io' '  IMAGE_NAME: ${{ github.repository }}' '  DOCR_REGISTRY: registry.digitalocean.com' \
  '  DOCR_IMAGE_NAME: developerz-ai/db-mcp-gateway' '            "$REGISTRY/$IMAGE_NAME:sha-${GITHUB_SHA::7}"' \
  '            "$DOCR_REGISTRY/$DOCR_IMAGE_NAME:sha-${GITHUB_SHA::7}"' \
  '                  if ! docker buildx imagetools inspect "$image" > /dev/null; then'; do
  grep -qxF "$line" .github/workflows/release.yml || { echo "FAIL: release.yml no longer says: $line" >&2; exit 1; }
done
names=(ghcr.io/developerz-ai/db-mcp-gateway registry.digitalocean.com/developerz-ai/db-mcp-gateway)
grep -qxF "IMAGES=(${names[*]})" bin/release || { echo 'FAIL: bin/release does not look in the two registries of release.yml' >&2; exit 1; }

mkdir "$work/tools" "$work/gh"
# Answers `gh api <path> --jq <filter>` from the next of the files
# gh/<workflow>.<n>.json (the last one stays), gh/jobs.json; no file, no answer.
cat > "$work/tools/gh" <<'GH'
#!/usr/bin/env bash
[[ $1 == api && $3 == --jq ]] || exit 9
echo "$2" >> "$GH/calls"
case $2 in
  */jobs*) answer=$GH/jobs.json ;;
  */workflows/*) name=${2#*/workflows/}; name=${name%%/*}; answers=("$GH/$name".*.json); answer=${answers[0]} ;;
esac
[[ -e $answer ]] || { echo 'gh: HTTP 502' >&2; exit 1; }
jq -r "$4" "$answer"
[[ ${#answers[@]} -lt 2 ]] || rm "$answer"
GH
# The registries: they have the images that gh/images lists, but one with a file
# gh/error.<registry> fails with what that says. The words are buildx's own.
cat > "$work/tools/docker" <<'DOCKER'
#!/usr/bin/env bash
[[ $# == 4 && "$1 $2 $3" == 'buildx imagetools inspect' ]] || exit 9
if [[ -e $GH/error.${4%%/*} ]]; then cat "$GH/error.${4%%/*}" >&2; exit 1; fi
grep -qxF "$4" "$GH/images" || { echo "ERROR: $4: not found" >&2; exit 1; }
echo "Name: $4"
DOCKER
printf '#!/usr/bin/env bash\n' > "$work/tools/sleep"
chmod +x "$work/tools/"*
# runs <workflow> <n> <status> <conclusion or null> [title]
runs() {
  jq -n --arg status "$3" --arg conclusion "$4" --arg title "${5:-}" '{workflow_runs: [{id: 7, run_number: 2,
    status: $status, conclusion: (if $conclusion == "null" then null else $conclusion end), html_url: "https://x.invalid/7",
    display_title: $title}, {id: 6, run_number: 1, status: "completed", conclusion: "failure", html_url: "https://x.invalid/6",
    display_title: "another"}]}' > "$work/gh/$1.$2.json"
}

repo=$work/repo
git init -q --bare -b main "$work/origin"
git init -q -b main "$repo"
git -C "$repo" remote add origin "$work/origin"
cd "$repo"
mkdir -p bin/lib .github/scripts src examples/demo website/docs/deployment deploy/helm/db-mcp-gateway deploy/kustomize/base
cp "$root/bin/release" bin/
cp "$root/bin/lib/"{help,report}.sh bin/lib/
cp "$root/.github/scripts/release_reuse_decision.py" .github/scripts/
cat > bin/snapshot-check <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$CHECKED"
exit "${PINS_RC:-0}"
STUB
chmod +x bin/snapshot-check
echo target/ > .gitignore
image=ghcr.io/developerz-ai/db-mcp-gateway
printf '[workspace]\n\n[package]\nname = "db-mcp-gateway"\nversion = "1.2.0"\n\n[dependencies.other]\nversion = "1.2.0"\n' > Cargo.toml
printf '[[package]]\nname = "db-mcp-gateway"\nversion = "1.2.0"\n\n[[package]]\nname = "other"\nversion = "1.2.0"\n' > Cargo.lock
for readme in README.md README.zh-CN.md; do printf '**v1.2.0 — stable.** Since 1.2.0.\ndocker pull %s:1.2.0\n' "$image" > "$readme"; done
printf 'version: 0.1.0\nappVersion: "1.2.0"\n' > deploy/helm/db-mcp-gateway/Chart.yaml
printf 'images:\n  - name: x\n    newTag: "1.2.0"\n' > deploy/kustomize/base/kustomization.yaml
printf 'image: ${GATEWAY_IMAGE:-%s:1.2.0}\n' "$image" > examples/demo/docker-compose.yml
printf '`%s:1.2.0 --check` and %s:1.2.0-rc1\n' "$image" "$image" > website/docs/deployment/quickstart.md
printf '{\n  "version": "1.2.0",\n  "packages": [\n    {\n      "identifier": "%s:1.2.0"\n    }\n  ]\n}\n' "$image" > server.json
echo 1 > src/lib.rs
commit() { git add -A && git commit -q --allow-empty -m "$@"; }
publish() { git push -q origin HEAD:main; }
commit 'chore(release): 1.2.0' && git tag -a v1.2.0 -m v1.2.0 && git push -q origin main v1.2.0

release() {
  rc=0
  PATH="$work/tools:$PATH" GH=$work/gh CHECKED=$work/checked bash bin/release "$@" > "$work/out" 2>&1 || rc=$?
  verdict=$(tail -1 "$work/out")
}
# says <exit code> <the verdict after "bin/release <command>: ">
says() { [[ $rc == "$1" && $verdict == "bin/release "*": "$2 ]] || fail "expected exit $1, '$2', got exit $rc, '$verdict'"; }

for args in '' bogus 'next 1.3.0' prepare 'prepare v1.3.0' 'prepare 1.3' 'tag 1.3.0' 'watch latest'; do
  # shellcheck disable=SC2086
  release $args
  [[ $rc == 2 && $verdict == usage:* ]] || fail "'$args' is not a usage error"
done
release --help
[[ $rc == 0 && $(head -1 "$work/out") == 'bin/release — '* ]] || fail '--help is not the manual'

# --- next
release next; says 0 'PASSED in *: nothing to release: no commit since v1.2.0 ships anything'
echo 2 > README.zz.md; echo x > src/CLAUDE.md; commit 'feat: only prose' && publish
release next; says 0 'PASSED in *: nothing to release: *'
echo 2 > src/lib.rs; commit 'Stabilize a thing (#3)' && publish
release next; says 0 'PASSED in *: 1.2.1, a patch, no feat since v1.2.0'
! grep -q 'only prose' "$work/out" || fail 'a commit that ships nothing is listed'
echo 3 > src/lib.rs; commit 'feat(x): new (#4)' && publish
release next; says 0 'PASSED in *: 1.3.0, a minor, for the feat since v1.2.0'
grep -q ' feat(x): new (#4)$' "$work/out" || fail 'the commits are not listed'
shipped=$(git rev-parse HEAD)
for breaking in 'fix(x)!: gone' $'fix: gone\n\nBREAKING CHANGE: it is gone'; do
  echo "$breaking" > src/lib.rs; commit "$breaking" && publish
  release next; says 0 'PASSED in *: a breaking change since v1.2.0: a maintainer chooses the version'
  release prepare --next; says 1 'FAILED (exit 1) in *: a breaking change since v1.2.0: *'
  git reset -q --keep "$shipped" && git push -q -f origin HEAD:main
done

# --- prepare
for version in 1.2.0 1.1.9 1.2.0-rc1; do
  release prepare "$version"; says 1 "FAILED (exit 1) in *: $version is not higher than the last release, v1.2.0"
done
echo mine >> README.md
release prepare 1.3.0; says 1 'FAILED (exit 1) in *: these files have uncommitted changes, *'
[[ $(git status --porcelain) == ' M README.md' ]] || fail 'a refused prepare changed something'
git restore README.md
# On a branch, --next counts the branch; what others edit elsewhere is no matter.
git switch -qc branch v1.2.0
echo 4 > src/lib.rs; commit 'fix: on the branch'
echo theirs > src/lib.rs
head=$(git rev-parse HEAD)
release prepare --next; says 0 'PASSED in *: 9 files at 1.3.0, not committed. *"chore(release): 1.3.0"*'
files='Cargo.toml Cargo.lock README.md README.zh-CN.md deploy/helm/db-mcp-gateway/Chart.yaml deploy/kustomize/base/kustomization.yaml server.json examples/demo/docker-compose.yml website/docs/deployment/quickstart.md'
grep -qxF -- "--slot release $files -- cargo test --all-features --test doc_drift --test deploy_catalogue -- --skip promtool" "$work/checked" \
  || fail "the pins were not checked: $(<"$work/checked")"
[[ $(git diff --name-only | grep -v '^src/' | sort) == "$(tr ' ' '\n' <<< "$files" | sort)" && $(git rev-parse HEAD) == "$head" ]] || fail 'wrong files, or a commit'
[[ $(<Cargo.toml) == *$'gateway"\nversion = "1.3.0"'*$'other]\nversion = "1.2.0"' ]] || fail "Cargo.toml: $(<Cargo.toml)"
[[ $(<Cargo.lock) == *$'gateway"\nversion = "1.3.0"'*$'other"\nversion = "1.2.0"' ]] || fail "Cargo.lock: $(<Cargo.lock)"
[[ $(<README.zh-CN.md) == '**v1.3.0 — stable.** Since 1.2.0.'*':1.3.0' ]] || fail "README: $(<README.zh-CN.md)"
grep -q '^README.md:1:.*Since 1.2.0' "$work/out" || fail 'a line that still names the old version is not shown'
[[ $(<deploy/helm/db-mcp-gateway/Chart.yaml) == $'version: 0.1.0\nappVersion: "1.3.0"' ]] || fail 'Chart.yaml'
[[ $(<deploy/kustomize/base/kustomization.yaml) == *'newTag: "1.3.0"' && $(<examples/demo/docker-compose.yml) == *':1.3.0}' ]] || fail 'kustomize or the example'
[[ $(jq -r '.version, .packages[0].identifier' server.json) == $'1.3.0\n'"$image:1.3.0" ]] || fail "server.json: $(<server.json)"
[[ $(<website/docs/deployment/quickstart.md) == *':1.3.0 --check` and '*':1.2.0-rc1' ]] || fail 'quickstart'
git restore src/lib.rs
release prepare 1.3.0; says 1 'FAILED (exit 1) in *: 1.3.0 is not higher than 1.3.0, which Cargo.toml has'
git restore .
export PINS_RC=101
release prepare 1.4.0; says 1 'FAILED (exit 1) in *: the tests that hold the pins to the crate failed; the files are at 1.4.0'
unset PINS_RC
bash -c "$(sed -n 's/^to start over: //p' "$work/out")"
[[ -z $(git status --porcelain) ]] || fail 'the way back it gives leaves a file changed'
# All or nothing: once the pin is mended, the next try has to go through.
echo 'appVersion: 1.2.0' > deploy/helm/db-mcp-gateway/Chart.yaml; commit 'unquoted'
release prepare 1.3.0; says 1 'FAILED (exit 1) in *: deploy/helm/db-mcp-gateway/Chart.yaml has no pin of 1.2.0 that this script knows; no file was changed'
[[ -z $(git status --porcelain) ]] || fail "a refused prepare changed $(git status --porcelain)"
echo 'appVersion: "1.2.0"' > deploy/helm/db-mcp-gateway/Chart.yaml; commit 'quoted'
release prepare 1.3.0; says 0 'PASSED in *: 9 files at 1.3.0, *'
git restore .

# --- tag
git switch -q main
release tag; says 1 'FAILED (exit 1) in *: v1.2.0 is published, *'
release prepare 1.3.0; commit 'feat: with its version (1.3.0)' && publish
bump=$(git rev-parse HEAD)
echo later > docs.md; commit 'docs: later' && publish
# A dependency's own `version = ` line is not the gateway's.
sed -i.bak '/^\[dependencies.other\]$/,$ s/^version = .*/version = "1.2.9"/' Cargo.toml && rm Cargo.toml.bak
commit 'chore(deps): other' && publish
release next; says 0 'PASSED in *: 1.3.0 is on main already, without its tag: bin/release tag'
release tag; says 75 'NOT RUN (exit 75) in *: the GitHub API did not answer'
runs ci.yml 1 in_progress null
release tag --apply; says 75 'NOT RUN (exit 75) in *: ci.yml is in_progress: again when it is done (gh run watch 7)'
grep -q "head_sha=$bump&event=push" "$work/gh/calls" || fail 'not the run of the commit that set the version'
runs ci.yml 1 completed failure
release tag --apply; says 1 "FAILED (exit 1) in *: ci.yml concluded 'failure'; *"
echo '{"workflow_runs": []}' > "$work/gh/ci.yml.1.json"
release tag --apply; says 75 'NOT RUN (exit 75) in *: ci.yml run not registered yet*'
runs ci.yml 1 completed success
# Both registries have to have the image: a pushed tag cannot be taken back. One
# that is down has not said no.
down="ERROR: failed to do request: Head \"https://x.invalid/v2/manifests/sha-${bump:0:7}\": 503 Service Unavailable"
: > "$work/gh/images"
for name in "${names[@]}"; do
  release tag --apply; says 1 'FAILED (exit 1) in *: ci.yml is green but sha-<7> is missing from a registry *'
  grep -qxF "no image: $name:sha-${bump:0:7}" "$work/out" || fail 'the registry without the image is not named'
  echo "$down" > "$work/gh/error.${name%%/*}"
  release tag --apply; says 75 "NOT RUN (exit 75) in *: ${name%%/*} did not say whether it has the image"
  rm "$work/gh/error.${name%%/*}"
  echo "$name:sha-${bump:0:7}" >> "$work/gh/images"
done
# The private one may want a login this box lacks: release.yml has it, so the
# public one's word is enough. The public one asks nobody for a login.
public=${names[0]%%/*} private=${names[1]%%/*}
for refusal in 'failed to authorize: failed to fetch anonymous token: unexpected status from GET request to https://x.invalid/auth: 401 Unauthorized' \
  'unexpected status from HEAD request to https://x.invalid/v2: 403 Forbidden' 'unauthorized: authentication required' \
  'denied: requested access to the resource is denied' 'no basic auth credentials'; do
  echo "ERROR: $refusal" > "$work/gh/error.$private"
  release tag; says 0 'PASSED in *: ready, nothing was pushed: *'
  grep -q "^not looked at: $private wants a login .*; release.yml looks there " "$work/out" || fail "'$refusal' is passed over in silence"
  mv "$work/gh/error.$private" "$work/gh/error.$public"
  release tag --apply; says 75 "NOT RUN (exit 75) in *: $public did not say whether it has the image"
  rm "$work/gh/error.$public"
done
# No word of the private one stands in for an image the public one lacks, and a
# fault of this box is no registry's answer.
echo 'ERROR: 401 Unauthorized' > "$work/gh/error.$private"
mv "$work/gh/images" "$work/gh/had"; : > "$work/gh/images"
release tag --apply; says 1 'FAILED (exit 1) in *: ci.yml is green but sha-<7> is missing from a registry *'
mv "$work/gh/had" "$work/gh/images"
echo 'ERROR: open /x/.docker/config.json: permission denied' > "$work/gh/error.$private"
release tag --apply; says 75 "NOT RUN (exit 75) in *: $private did not say whether it has the image"
rm "$work/gh/error.$private"
[[ -z $(git tag -l v1.3.0) && -z $(git ls-remote origin refs/tags/v1.3.0) ]] || fail 'a tag without its image'
release tag; says 0 "PASSED in *: ready, nothing was pushed: bin/release tag --apply publishes 1.3.0 from ${bump:0:7}"
grep -q ' docs: later$' "$work/out" || fail 'what the release leaves out is not shown'
[[ -z $(git tag -l v1.3.0) && -z $(git ls-remote origin refs/tags/v1.3.0) ]] || fail 'a dry run made a tag'
git tag v1.3.0 # left behind by hand, on the wrong commit
release tag --apply; says 1 'FAILED (exit 1) in *: this clone has another v1.3.0, on *'
git tag -d v1.3.0 > /dev/null
release watch; says 75 'NOT RUN (exit 75) in *: v1.3.0 is not pushed yet: bin/release tag'
release tag --apply; says 0 "PASSED in *: v1.3.0 is pushed, on ${bump:0:7}: bin/release watch 1.3.0"
[[ $(git --git-dir="$work/origin" cat-file -t v1.3.0) == tag && $(git --git-dir="$work/origin" rev-parse 'v1.3.0^{commit}') == "$bump" ]] \
  || fail 'not an annotated tag on the commit that set the version'
release tag --apply; says 1 'FAILED (exit 1) in *: v1.3.0 is published, *'

# --- watch
runs release.yml 1 in_progress null
runs release.yml 2 completed success
runs release-smoke.yml 1 completed success 'release-smoke v1.2.0' # the one before
runs release-smoke.yml 2 queued null 'release-smoke v1.3.0'
runs release-smoke.yml 3 completed success 'release-smoke v1.3.0'
release watch; says 0 'PASSED in *: v1.3.0 is published, and the published images run'
grep -q 'release.yml/runs?.*branch=v1.3.0$' "$work/gh/calls" || fail 'not the run of the tag'
runs release-smoke.yml 3 completed failure 'release-smoke v1.3.0'
echo '{"jobs": [{"name": "resolve", "conclusion": "success"}, {"name": "smoke (arm)", "conclusion": "failure"}]}' > "$work/gh/jobs.json"
release watch v1.3.0; says 1 'FAILED (exit 1) in *: v1.3.0 is published but does not run everywhere. release-smoke.yml: failure in smoke (arm) https://x.invalid/7. *'
runs release.yml 2 completed failure
release watch 1.3.0; says 1 'FAILED (exit 1) in *: v1.3.0 is not fully published. release.yml: failure in smoke (arm) *'
runs release.yml 2 completed success
runs release-smoke.yml 3 completed success 'release-smoke v1.2.0'
release watch; says 75 'NOT RUN (exit 75) in *: release-smoke.yml has no run for v1.3.0'
rm "$work/gh/"release*.json
release watch; says 75 'NOT RUN (exit 75) in *: the GitHub API does not answer'

# --- a prerelease: it has a tag of its own, and the last stable release only
# says how far the next version moves.
echo 5 > src/lib.rs; commit 'feat: for 1.4.0'
release prepare 1.4.0-rc1; says 0 'PASSED in *: 9 files at 1.4.0-rc1, *'
commit 'chore(release): 1.4.0-rc1' && publish
bump=$(git rev-parse HEAD)
release next; says 0 'PASSED in *: 1.4.0-rc1 is on main already, without its tag: bin/release tag'
printf '%s\n' "${names[@]/%/:sha-${bump:0:7}}" > "$work/gh/images"
release tag --apply; says 0 "PASSED in *: v1.4.0-rc1 is pushed, on ${bump:0:7}: *"
release next; says 0 'PASSED in *: 1.4.0, a minor, for the feat since v1.3.0'
runs release.yml 1 completed success
runs release-smoke.yml 1 completed success 'release-smoke v1.3.0'
release watch; says 75 'NOT RUN (exit 75) in *: release-smoke.yml has no run for v1.4.0-rc1'
runs release-smoke.yml 1 completed success 'release-smoke v1.4.0-rc1'
release watch; says 0 'PASSED in *: v1.4.0-rc1 is published, and the published images run'
# From a branch that has not seen it.
git switch -qc behind "$shipped"
release prepare 1.4.0-rc1; says 1 'FAILED (exit 1) in *: v1.4.0-rc1 is published, and a published tag never moves'

echo 'ok: bin/release'
