#!/usr/bin/env bash
# Runs ci.yml step scripts verbatim (extracted from the workflow) against
# fixtures: the `changes` filter turns `msrv` on for a change to build.rs
# alone, and no PR that touches a file a Rust test reads goes without that
# test; `offline-tests` names every test target but the stack suites; and the
# `merge` job's index staging fails when `imagetools create` fails, even though
# a previous run's index tag still inspects cleanly.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# The `run: |` block of the step whose `id:` is $1, dedented.
step_script() {
  python3 -I - "$root/.github/workflows/ci.yml" "$1" <<'PY'
import sys
lines = open(sys.argv[1]).read().split("\n")
start = next(i for i, l in enumerate(lines) if l.strip() in (f"id: {sys.argv[2]}", f"- id: {sys.argv[2]}"))
run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
indent = len(lines[run]) - len(lines[run].lstrip()) + 2
body = []
for line in lines[run + 1:]:
    if line.strip() and len(line) - len(line.lstrip()) < indent:
        break
    body.append(line[indent:])
print("\n".join(body))
PY
}

STACK_SUITES=$(sed -n 's/^  STACK_SUITES: //p' .github/workflows/ci.yml)
export STACK_SUITES

# The filter runs in a repository holding the real test sources: it reads them.
step_script diff > "$work/diff.sh"
repo=$work/repo
git init -q "$repo"
mkdir "$repo/tests"
cp -R tests/common tests/it_* "$repo/tests/"
printf 'fn main() {}\n' > "$repo/build.rs"
git -C "$repo" add -A
git -C "$repo" commit -q -m base

# Run the filter for a PR that changes FILE alone; its answers land in $work/out.
pr_changing() {
  mkdir -p "$repo/$(dirname "$1")"
  printf '// changed\n' >> "$repo/$1"
  git -C "$repo" add -- "$1"
  git -C "$repo" commit -q -m "$1"
  : > "$work/out"
  (cd "$repo" && GITHUB_EVENT_NAME=pull_request GITHUB_OUTPUT="$work/out" RUNNER_TEMP="$work" BEFORE='' \
    bash -e "$work/diff.sh") > /dev/null
}

# Whether JOB runs on those answers: its `if:` skips on one of them. A job that
# ci.yml does not have runs nothing.
runs() {
  local skips_on
  skips_on=$(sed -n "/^  $1:\$/,/^    steps:/s/^    if: .*needs\.changes\.outputs\.\([a-z]*\) != '\([a-z]*\)'.*/\1=\2/p" \
    .github/workflows/ci.yml)
  [[ -n $skips_on ]] && ! grep -qx -- "$skips_on" "$work/out"
}

# changes: a PR touching only build.rs must run the MSRV build.
pr_changing build.rs
runs msrv || fail "build.rs alone did not trigger msrv: $(<"$work/out")"

# changes: files that look like docs and that a Rust test reads. The filter once
# let these merge untested, and the drift tests turned `main` red instead.
untested=() overrun=()
for file in CLAUDE.md .claude/skills/verify-change/SKILL.md website/docs/deployment/logging.md \
  website/static/llms.txt website/static/config.schema.json website/docs/deployment/kubernetes.md; do
  pr_changing "$file"
  runs test || runs offline-tests || untested+=("$file")
  ! runs clippy || overrun+=("$file")
done
(( ${#untested[@]} == 0 )) || fail "no Rust test runs on a PR that changes: ${untested[*]}"
(( ${#overrun[@]} == 0 )) || fail "a docs-only PR runs the code jobs for: ${overrun[*]}"

# changes: a page a stack suite embeds needs the databases, not only the
# offline tests. The pages come from the suites, found another way than by the
# filter's own search.
mapfile -t embedded < <(
  for suite in common $STACK_SUITES; do grep -rhoE 'include_str!\("(\.\./)+[^"]+' "tests/$suite" || true; done \
    | sed -E 's/^include_str!\("(\.\.\/)+//' | grep -E '^(website/|docs/|\.claude/)|\.md$' | sort -u
)
(( ${#embedded[@]} > 0 )) || fail 'no stack suite embeds a doc any more: drop this case and the search in ci.yml'
for file in "${embedded[@]}"; do
  pr_changing "$file"
  runs test || fail "$file: a stack suite reads it and \`test\` does not run: $(<"$work/out")"
done

# offline-tests: every test target cargo knows but the stack suites, so one
# added tomorrow (`brand_new`) runs without anybody listing it.
step_script offline > "$work/offline.sh"
mkdir -p "$work/tools"
cat > "$work/tools/cargo" <<'STUB'
#!/usr/bin/env bash
[[ $1 != metadata ]] || exec cat "$METADATA"
printf '%s\n' "$@" > "$CALLS"
STUB
chmod +x "$work/tools/cargo"
targets=(brand_new)
for target in tests/*.rs tests/*/main.rs; do
  target=${target#tests/}
  target=${target%/main.rs}
  targets+=("${target%.rs}")
done
printf '%s\n' "${targets[@]}" | jq -nR '{packages: [
  {name: "sqlx-sqlite", targets: [{name: "not_ours", kind: ["test"]}]},
  {name: "db-mcp-gateway", targets: ([{name: "db_mcp_gateway", kind: ["lib"]}, {name: "bench-harness", kind: ["bin"]}]
    + [inputs | {name: ., kind: ["test"]}])}]}' > "$work/metadata.json"
PATH="$work/tools:$PATH" METADATA="$work/metadata.json" CALLS="$work/calls" bash -e "$work/offline.sh" \
  || fail 'the offline-tests step failed'
for unit in --lib --bins; do
  grep -qx -- "$unit" "$work/calls" || fail "offline-tests leaves out the unit tests ($unit)"
done
expected=$(for target in "${targets[@]}"; do [[ " $STACK_SUITES " == *" $target "* ]] || echo "--test=$target"; done | sort)
[[ $(grep '^--test' "$work/calls" | sort) == "$expected" ]] || fail "offline-tests runs: $(<"$work/calls")"
echo '{"packages": []}' > "$work/metadata.json"
if PATH="$work/tools:$PATH" METADATA="$work/metadata.json" CALLS="$work/calls" bash -e "$work/offline.sh" > /dev/null 2>&1; then
  fail 'offline-tests passes when cargo lists no target'
fi

# merge/digest: a failed create on a rerun must not sign the old index.
step_script digest > "$work/digest.sh"
mkdir -p "$work/tools"
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  'buildx imagetools create '*) exit 1 ;;
  'buildx imagetools inspect '*) echo '{"digest":"sha256:previous-run"}' ;;
esac
STUB
chmod +x "$work/tools/docker"
: > "$work/out"
if PATH="$work/tools:$PATH" GITHUB_OUTPUT="$work/out" SHORT=abc1234 GHCR_IMAGE=ghcr.invalid/x \
  DOCR_IMAGE=docr.invalid/x bash "$work/digest.sh" > /dev/null 2>&1; then
  fail 'a failed imagetools create was masked by inspecting the old index'
fi
! grep -q 'previous-run' "$work/out" || fail 'the old index digest reached the step outputs'

echo 'ok: ci.yml steps'
