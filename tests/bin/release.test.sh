#!/usr/bin/env bash
# bin/release, on a real repository with an `origin`: `next` counts only what
# ships and leaves a breaking change to a maintainer; `prepare` moves every pin
# of the old version and nothing else, or refuses and changes nothing; `tag`
# refuses or waits on what CI says, is a dry run without --apply, and tags the
# commit that set the version, once; `watch` ends in what release.yml and
# release-smoke.yml became. Stubbed: gh, sleep, bin/snapshot-check.
# shellcheck disable=SC2015  # `fail` exits, so `a && b || fail` cannot misfire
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
# shellcheck disable=SC2016  # the default is Compose's to expand
printf 'image: ${GATEWAY_IMAGE:-%s:1.2.0}\n' "$image" > examples/demo/docker-compose.yml
printf '`%s:1.2.0 --check` and %s:1.2.0-rc1\n' "$image" "$image" > website/docs/deployment/quickstart.md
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
release prepare --next; says 0 'PASSED in *: 8 files at 1.3.0, not committed. *"chore(release): 1.3.0"*'
files='Cargo.toml Cargo.lock README.md README.zh-CN.md deploy/helm/db-mcp-gateway/Chart.yaml deploy/kustomize/base/kustomization.yaml examples/demo/docker-compose.yml website/docs/deployment/quickstart.md'
grep -qxF -- "--slot release $files -- cargo test --all-features --test doc_drift --test deploy_catalogue -- --skip promtool" "$work/checked" \
  || fail "the pins were not checked: $(<"$work/checked")"
[[ $(git diff --name-only | grep -v '^src/' | sort) == "$(tr ' ' '\n' <<< "$files" | sort)" && $(git rev-parse HEAD) == "$head" ]] || fail 'wrong files, or a commit'
[[ $(<Cargo.toml) == *$'gateway"\nversion = "1.3.0"'*$'other]\nversion = "1.2.0"' ]] || fail "Cargo.toml: $(<Cargo.toml)"
[[ $(<Cargo.lock) == *$'gateway"\nversion = "1.3.0"'*$'other"\nversion = "1.2.0"' ]] || fail "Cargo.lock: $(<Cargo.lock)"
[[ $(<README.zh-CN.md) == '**v1.3.0 — stable.** Since 1.2.0.'*':1.3.0' ]] || fail "README: $(<README.zh-CN.md)"
grep -q '^README.md:1:.*Since 1.2.0' "$work/out" || fail 'a line that still names the old version is not shown'
[[ $(<deploy/helm/db-mcp-gateway/Chart.yaml) == $'version: 0.1.0\nappVersion: "1.3.0"' ]] || fail 'Chart.yaml'
[[ $(<deploy/kustomize/base/kustomization.yaml) == *'newTag: "1.3.0"' && $(<examples/demo/docker-compose.yml) == *':1.3.0}' ]] || fail 'kustomize or the example'
[[ $(<website/docs/deployment/quickstart.md) == *':1.3.0 --check` and '*':1.2.0-rc1' ]] || fail 'quickstart'
git restore src/lib.rs
release prepare 1.3.0; says 1 'FAILED (exit 1) in *: 1.3.0 is not higher than 1.3.0, which Cargo.toml has'
git restore .
export PINS_RC=101
release prepare 1.4.0; says 1 'FAILED (exit 1) in *: the tests that hold the pins to the crate failed; the files are at 1.4.0'
unset PINS_RC
git restore .
echo 'appVersion: 1.2.0' > deploy/helm/db-mcp-gateway/Chart.yaml; commit 'unquoted'
release prepare 1.3.0; says 1 'FAILED (exit 1) in *: deploy/helm/db-mcp-gateway/Chart.yaml has no pin of 1.2.0 that this script knows*'
git restore .

# --- tag
git switch -q main
release tag; says 1 'FAILED (exit 1) in *: v1.2.0 is published, *'
release prepare 1.3.0; commit 'feat: with its version (1.3.0)' && publish
bump=$(git rev-parse HEAD)
echo later > docs.md; commit 'docs: later' && publish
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
release tag; says 0 "PASSED in *: ready, nothing was pushed: bin/release tag --apply publishes 1.3.0 from ${bump:0:7}"
grep -q ' docs: later$' "$work/out" || fail 'what the release leaves out is not shown'
[[ -z $(git tag -l v1.3.0) && -z $(git ls-remote origin refs/tags/v1.3.0) ]] || fail 'a dry run made a tag'
git tag v1.3.0 # left behind by hand, on the wrong commit
release tag --apply; says 1 'FAILED (exit 1) in *: this clone has another v1.3.0, on *'
git tag -d v1.3.0 > /dev/null
release tag --apply; says 0 "PASSED in *: v1.3.0 is pushed, on ${bump:0:7}: bin/release watch"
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

echo 'ok: bin/release'
