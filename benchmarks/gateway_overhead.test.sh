#!/usr/bin/env bash
# gateway_overhead.sh --reference against stubs: which commit it builds, and
# that it creates and drops databases of its own and no others, however it ends.
# Real: git and the script. Stubbed: docker, cargo, curl, both gateways and the
# harness.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export DBMCP_NO_QUEUE=1

# An origin with a branch and a tag the checkout under test never fetched.
seed="$tmp/seed"
mkdir -p "$seed/benchmarks" "$seed/bin/lib"
cp benchmarks/gateway_overhead.sh "$seed/benchmarks/"
cp bin/lib/queue.sh "$seed/bin/lib/"
printf '#!/bin/sh\n' > "$seed/bin/dev"
chmod +x "$seed/bin/dev"
git -C "$seed" init -q -b main
git -C "$seed" add .
git -C "$seed" commit -qm base
git -C "$seed" switch -qc only-on-origin
echo branch > "$seed/marker"
git -C "$seed" add marker
git -C "$seed" commit -qm branch
git -C "$seed" tag only-a-tag
branch_commit=$(git -C "$seed" rev-parse HEAD)
git clone -q --depth 1 --branch main --no-tags "file://$seed" "$tmp/repo"
base_commit=$(git -C "$tmp/repo" rev-parse HEAD)

mkdir "$tmp/stubs"
export STUB_LOG="$tmp/log" STUB_STACK_UP=1 STUB_HARNESS=''
cat > "$tmp/stubs/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *' ps '*) [[ $STUB_STACK_UP -eq 0 ]] || echo state-db ;;
  *' port state-db 5432') echo 127.0.0.1:5433 ;;
  *DATABASE*) grep -oE '(CREATE|DROP) DATABASE.*' <<<"$*" >> "$STUB_LOG" ;;
esac
STUB
# A build leaves programs that log what they were started with.
cat > "$tmp/stubs/cargo" <<'STUB'
#!/usr/bin/env bash
out="${CARGO_TARGET_DIR:-target}/release"
mkdir -p "$out"
cat > "$out/db-mcp-gateway" <<'GATEWAY'
#!/usr/bin/env bash
echo "GATEWAY $STATE_DB_URL" >> "$STUB_LOG"
exec sleep 60
GATEWAY
printf '#!/usr/bin/env bash\necho "HARNESS $*" >> "$STUB_LOG"\n%s\n' "$STUB_HARNESS" > "$out/bench-harness"
chmod +x "$out/db-mcp-gateway" "$out/bench-harness"
STUB
printf '#!/bin/sh\nexit 0\n' > "$tmp/stubs/curl"
chmod +x "$tmp"/stubs/*
export PATH="$tmp/stubs:$PATH"

# run REF — one paired run in the checkout; its exit code in $status.
run() {
  : > "$STUB_LOG"
  status=0
  "$tmp/repo/benchmarks/gateway_overhead.sh" --reference "$1" > "$tmp/out" 2>&1 || status=$?
}
logged() { grep -oE -e "$1" "$STUB_LOG" || true; }
# Every database created is dropped, once, and nothing else is.
only_its_own() {
  local created dropped
  created=$(logged '^CREATE DATABASE [a-z0-9_]+' | awk '{print $3}' | sort)
  dropped=$(logged '^DROP DATABASE IF EXISTS [a-z0-9_]+' | awk '{print $5}' | sort)
  [[ $(wc -l <<<"$created") -eq 2 ]] || fail "$1: created: $created"
  [[ $created == "$dropped" ]] || fail "$1: created $created, dropped $dropped"
  # Creation first: a drop before it would hit a database it did not make.
  [[ $(head -n 1 "$STUB_LOG") == CREATE* ]] || fail "$1: $(head -n 1 "$STUB_LOG")"
}

# Refs: here, only on origin as a branch or a tag, nowhere.
run "$base_commit"
[[ $status -eq 0 ]] || fail "a local commit: exit $status: $(cat "$tmp/out")"
logged "HARNESS .*--reference $base_commit " | grep -q . || fail "a local commit is not what was built"
only_its_own 'a finished run'
first=$(logged '^CREATE DATABASE [a-z0-9_]+')
# Both gateways got one of the two databases each.
used=$(logged '^GATEWAY .*' | sed 's|.*/||' | sort)
[[ $used == "$(awk '{print $3}' <<<"$first" | sort)" ]] || fail "gateways ran on: $used"
for ref in only-on-origin only-a-tag; do
  run "$ref"
  [[ $status -eq 0 ]] || fail "$ref: exit $status: $(cat "$tmp/out")"
  logged "HARNESS .*--reference $branch_commit " | grep -q . || fail "$ref: built another commit"
  [[ -f "$tmp/repo/target/bench-reference/tree/marker" ]] || fail "$ref: built another tree"
done
run no-such-ref
[[ $status -ne 0 ]] || fail 'an unknown ref must fail'
[[ ! -s $STUB_LOG ]] || fail "an unknown ref still did: $(cat "$STUB_LOG")"

# Two runs never share a name.
run "$base_commit"
[[ $(logged '^CREATE DATABASE [a-z0-9_]+') != "$first" ]] || fail 'two runs used the same databases'

# A failed measurement, and a stack this run started: `bin/dev down` keeps the
# volumes, so the databases go first.
STUB_HARNESS='exit 7' run "$base_commit"
[[ $status -eq 7 ]] || fail "a failed harness: exit $status"
only_its_own 'a failed run'
STUB_STACK_UP=0 run "$base_commit"
only_its_own 'a stack of its own'

# Interrupted while measuring. The signal goes to the script's process group,
# as a terminal's Ctrl-C does; `set -m` gives it one. CI starts this test in
# the background, where a shell hands SIGINT down ignored: `env` undoes that.
: > "$STUB_LOG"
set -m
STUB_HARNESS='exec sleep 60' env --default-signal=INT "$tmp/repo/benchmarks/gateway_overhead.sh" \
  --reference "$base_commit" > "$tmp/out" 2>&1 &
script=$!
set +m
for _ in $(seq 100); do
  ! grep -q '^HARNESS' "$STUB_LOG" || break
  sleep 0.1
done
kill -INT -- "-$script"
status=0
wait "$script" || status=$?
[[ $status -eq 130 ]] || fail "Ctrl-C: exit $status: $(cat "$tmp/out")"
only_its_own 'Ctrl-C'

echo 'ok: gateway overhead runner'
