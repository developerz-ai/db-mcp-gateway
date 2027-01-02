#!/usr/bin/env bash
# Isolated tests for `bin/test --unit`: it must reach cargo without Docker on
# PATH, select the lib, bin and it_offline targets only, and pass extra args.
# Several name filters reach `cargo test` behind `--` (it takes one
# positional filter) and nextest unchanged (it takes many).
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

mkdir -p "$work/repo/bin/lib" "$work/repo/.config" "$work/tools"
cp bin/test "$work/repo/bin/"
cp .config/nextest.toml "$work/repo/.config/"
cp bin/lib/{dotenv,help,published,queue,report,resources}.sh "$work/repo/bin/lib/"
for tool in bash dirname awk grep nproc sed head mkdir find rm tee; do
  ln -s "$(command -v "$tool")" "$work/tools/$tool"
done
printf '#!/usr/bin/env bash\necho 8\n' > "$work/tools/nproc-stub"
chmod +x "$work/tools/nproc-stub"
rm "$work/tools/nproc"
ln -s nproc-stub "$work/tools/nproc"
mkdir -p "$work/cgroup/job"
printf '0::/job\n' > "$work/cgroup-proc"
printf '1 0 0:1 / %s/cgroup rw - cgroup2 cgroup rw\n' "$work" > "$work/mountinfo"
printf '2147483648\n' > "$work/cgroup/job/memory.max"
printf 'MemTotal: 16777216 kB\n' > "$work/meminfo"
cat > "$work/tools/cargo" <<'STUB'
#!/usr/bin/env bash
printf '%s %s\n' "${0##*/}" "$*" >> "$CALLS"
if [[ $* == 'nextest --version' ]]; then
  exec cargo-nextest "$@"
fi
[[ $1 != nextest ]] || printf '%s\n' "${NEXTEST_TEST_THREADS-unset}" >> "$CALLS.threads"
if [[ $1 == test && ${!#} == no_such_test ]]; then
  echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.00s'
fi
STUB
chmod +x "$work/tools/cargo"

unit() {
  : > "$work/calls"
  (cd "$work/repo" && env -i PATH="$work/tools" CALLS="$work/calls" CGROUP_PROC="$work/cgroup-proc" CGROUP_MOUNTINFO="$work/mountinfo" MEMINFO_PROC="$work/meminfo" bash bin/test --unit "$@") > "$work/output" 2>&1
}

probe='cargo nextest --version'

# An executable shim can be on PATH but fail when Cargo invokes it.
cat > "$work/tools/broken-nextest" <<'STUB'
#!/usr/bin/env bash
echo 'broken nextest shim' >&2
exit 1
STUB
chmod +x "$work/tools/broken-nextest"
ln -s broken-nextest "$work/tools/cargo-nextest"
unit a:: b:: || fail 'bin/test --unit failed with a broken nextest shim'
[[ $(<"$work/calls") == "$probe"$'\ncargo test --lib --bins --test it_offline --all-features -- a:: b::' ]] \
  || fail "broken nextest shim did not take the Cargo fallback: $(<"$work/calls")"
! grep -qF 'broken nextest shim' "$work/output" || fail 'the version probe was not quiet'
rm "$work/tools/cargo-nextest"

# No docker stub exists: reaching cargo proves Docker is never probed.
unit -- --nocapture || fail 'bin/test --unit failed without Docker'
[[ $(<"$work/calls") == "$probe"$'\ncargo test --lib --bins --test it_offline --all-features -- --nocapture' ]] \
  || fail "unexpected cargo test call: $(<"$work/calls")"

unit a:: || fail 'one filter failed'
[[ $(<"$work/calls") == "$probe"$'\ncargo test --lib --bins --test it_offline --all-features a::' ]] \
  || fail "one filter moved: $(<"$work/calls")"

unit a:: b:: || fail 'two filters failed'
[[ $(<"$work/calls") == "$probe"$'\ncargo test --lib --bins --test it_offline --all-features -- a:: b::' ]] \
  || fail "two filters not behind --: $(<"$work/calls")"

unit --features x a:: -j 2 b:: -- --nocapture || fail 'filters with options failed'
[[ $(<"$work/calls") == "$probe"$'\ncargo test --lib --bins --test it_offline --all-features --features x -j 2 -- a:: b:: --nocapture' ]] \
  || fail "option values read as filters: $(<"$work/calls")"

cat > "$work/tools/runnable-nextest" <<'STUB'
#!/usr/bin/env bash
[[ $* == 'nextest --version' ]] || exit 1
echo 'cargo-nextest 0.9.0'
STUB
chmod +x "$work/tools/runnable-nextest"
ln -s runnable-nextest "$work/tools/cargo-nextest"
rm -f "$work/calls.threads"
unit || fail 'bin/test --unit failed with nextest'
[[ $(<"$work/calls") == "$probe"$'\ncargo nextest run --lib --bins --test it_offline --all-features' ]] \
  || fail "unexpected nextest call: $(<"$work/calls")"
[[ $(<"$work/calls.threads") == 2 ]] \
  || fail "nextest ran without a planned width: $(<"$work/calls.threads")"

# Only memory narrows .config/nextest.toml's width: this fixture has 8 cores and
# room for all of it, and a race that needs CI's width must be able to show.
configured=$(grep -m1 -oE '^test-threads = [0-9]+' .config/nextest.toml | grep -oE '[0-9]+$')
(( configured > 8 )) || fail "this case needs a configured width above the fixture's 8 cores, got $configured"
printf '%s\n' "$(( (configured + 1) * 1073741824 ))" > "$work/cgroup/job/memory.max"
printf 'MemTotal: 67108864 kB\n' > "$work/meminfo"
rm "$work/calls.threads"
unit || fail 'bin/test --unit failed with memory to spare'
[[ $(<"$work/calls.threads") == unset ]] || fail "the core count narrowed the width to $(<"$work/calls.threads")"
printf '%s\n' "$(( (configured - 1) * 1073741824 ))" > "$work/cgroup/job/memory.max"
rm "$work/calls.threads"
unit || fail 'bin/test --unit failed with less memory'
[[ $(<"$work/calls.threads") == $((configured - 1)) ]] || fail "memory did not narrow the width: $(<"$work/calls.threads")"

unit a:: b:: || fail 'two filters failed with nextest'
[[ $(<"$work/calls") == "$probe"$'\ncargo nextest run --lib --bins --test it_offline --all-features a:: b::' ]] \
  || fail "nextest filters rewritten: $(<"$work/calls")"

rm "$work/calls.threads" "$work/meminfo"
unit || fail 'missing resource probe must not prevent nextest'
[[ $(<"$work/calls.threads") == unset ]] || fail 'missing memory probe must leave nextest width unset'

# A filter that matches nothing tested nothing. nextest exits 4; so must the
# `cargo test` fallback, which passes.
rm "$work/tools/cargo-nextest"
rc=0; unit no_such_test || rc=$?
[[ $rc == 4 && $(tail -1 "$work/output") == 'bin/test --unit: FAILED (exit 4) in '*': no test matched '* ]] || fail "nothing matched, rc=$rc"
ln -s runnable-nextest "$work/tools/cargo-nextest"

# In a snapshot slot the test build comes first and names only what is built, so
# the dev-database lock is held for the run alone; in the shared checkout
# there is no extra build.
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *' config') printf '  state-db:\n        target: 5432\n        published: "%s"\n' "${STATE_DB_PORT:-5433}" ;;
  *' ps --format '*) echo 'state-db 127.0.0.1:5433->5432/tcp' ;;
  *) printf 'docker %s\n' "$*" >> "$CALLS" ;;
esac
STUB
chmod +x "$work/tools/docker"
db() {
  : > "$work/calls"
  (cd "$work/repo" && env -i PATH="$work/tools" CALLS="$work/calls" "${slot[@]}" bash bin/test "$@") > "$work/output" 2>&1
}
# The containers a slot run reaches are the checkout's, so its compose file is
# too, and none that exists is recreated: not for another port in this shell,
# nor for an edit of that file.
slot=(DBMCP_SNAPSHOT_SLOT=me DBMCP_COMPOSE_FILE=/checkout/docker-compose.dev.yml)
db --test it_db a:: b:: --no-fail-fast -- --nocapture || fail "bin/test in a slot failed: $(<"$work/output")"
[[ $(grep -vE '^docker (info|compose -f /checkout/docker-compose.dev.yml version)' "$work/calls") == "$probe
cargo nextest run --no-run --all-features --test it_db
docker compose -f /checkout/docker-compose.dev.yml up -d --wait --no-recreate
cargo nextest run --all-features --test it_db a:: b:: --no-fail-fast -- --nocapture" ]] || fail "slot calls: $(<"$work/calls")"
# Whatever changes the build is in both, or the second compiles under the lock.
selectors='--target t --config c=1 --target-dir d -p db-mcp-gateway'
# shellcheck disable=SC2086
db --test it_db a:: $selectors --retries 2 || fail 'bin/test with build selectors failed'
[[ $(grep '^cargo' "$work/calls") == "$probe
cargo nextest run --no-run --all-features --test it_db $selectors
cargo nextest run --all-features --test it_db a:: $selectors --retries 2" ]] || fail "build selectors: $(<"$work/calls")"
rm "$work/tools/cargo-nextest"
for runner in absent broken; do
  if [[ $runner == broken ]]; then ln -s broken-nextest "$work/tools/cargo-nextest"; fi
  db --test it_db a:: b:: --profile p || fail "bin/test in a slot with $runner nextest failed"
  [[ $(grep '^cargo' "$work/calls") == "$probe
cargo test --no-run --all-features --test it_db --profile p -- a:: b::
cargo test --all-features --test it_db --profile p -- a:: b::" ]] || fail "slot calls with $runner nextest: $(<"$work/calls")"
done
rm "$work/tools/cargo-nextest"
ln -s runnable-nextest "$work/tools/cargo-nextest"
slot=(A=b)
db --test it_db a:: || fail 'bin/test failed'
! grep -q -- --no-run "$work/calls" || fail 'the shared checkout builds twice'
grep -qxF 'docker compose -f docker-compose.dev.yml up -d --wait --no-recreate' "$work/calls" || fail "the checkout's stack: $(<"$work/calls")"
[[ $(tail -1 "$work/output") == 'bin/test: PASSED in '* ]] || fail "no verdict: $(<"$work/output")"
# What runs keeps its port, and the tests would dial the one asked for.
slot=(STATE_DB_PORT=5443)
rc=0; db --test it_db a:: || rc=$?
[[ $rc == 75 ]] && grep -q 'not published where .*: state-db:5443$' "$work/output" && ! grep -q '^cargo' "$work/calls" \
  || fail "a port nothing is published on, rc=$rc: $(<"$work/output")"

echo 'ok: bin/test'
