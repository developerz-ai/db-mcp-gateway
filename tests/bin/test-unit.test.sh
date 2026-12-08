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

mkdir -p "$work/repo/bin/lib" "$work/tools"
cp bin/test "$work/repo/bin/"
cp bin/lib/dotenv.sh bin/lib/queue.sh bin/lib/resources.sh "$work/repo/bin/lib/"
for tool in bash dirname awk nproc sed head; do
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
[[ $1 != nextest ]] || printf '%s\n' "${NEXTEST_TEST_THREADS-unset}" >> "$CALLS.threads"
STUB
chmod +x "$work/tools/cargo"

unit() {
  : > "$work/calls"
  (cd "$work/repo" && env -i PATH="$work/tools" CALLS="$work/calls" CGROUP_PROC="$work/cgroup-proc" CGROUP_MOUNTINFO="$work/mountinfo" MEMINFO_PROC="$work/meminfo" bash bin/test --unit "$@") > "$work/output" 2>&1
}

# No docker stub exists: reaching cargo proves Docker is never probed.
unit -- --nocapture || fail 'bin/test --unit failed without Docker'
[[ $(<"$work/calls") == 'cargo test --lib --bins --test it_offline --all-features -- --nocapture' ]] \
  || fail "unexpected cargo test call: $(<"$work/calls")"

unit a:: || fail 'one filter failed'
[[ $(<"$work/calls") == 'cargo test --lib --bins --test it_offline --all-features a::' ]] \
  || fail "one filter moved: $(<"$work/calls")"

unit a:: b:: || fail 'two filters failed'
[[ $(<"$work/calls") == 'cargo test --lib --bins --test it_offline --all-features -- a:: b::' ]] \
  || fail "two filters not behind --: $(<"$work/calls")"

unit --features x a:: -j 2 b:: -- --nocapture || fail 'filters with options failed'
[[ $(<"$work/calls") == 'cargo test --lib --bins --test it_offline --all-features --features x -j 2 -- a:: b:: --nocapture' ]] \
  || fail "option values read as filters: $(<"$work/calls")"

ln -s cargo "$work/tools/cargo-nextest"
unit || fail 'bin/test --unit failed with nextest'
[[ $(<"$work/calls") == 'cargo nextest run --lib --bins --test it_offline --all-features' ]] \
  || fail "unexpected nextest call: $(<"$work/calls")"
[[ $(<"$work/calls.threads") == 2 ]] \
  || fail "nextest width is not from the shared budget: $(<"$work/calls.threads")"

unit a:: b:: || fail 'two filters failed with nextest'
[[ $(<"$work/calls") == 'cargo nextest run --lib --bins --test it_offline --all-features a:: b::' ]] \
  || fail "nextest filters rewritten: $(<"$work/calls")"

rm -f "$work/calls.threads"
(cd "$work/repo" && env -i PATH="$work/tools" CALLS="$work/calls" NEXTEST_TEST_THREADS=5 \
  CGROUP_PROC="$work/cgroup-proc" CGROUP_MOUNTINFO="$work/mountinfo" MEMINFO_PROC="$work/meminfo" \
  bash bin/test --unit) > "$work/output" 2>&1 || fail 'explicit nextest width failed'
[[ $(<"$work/calls.threads") == 5 ]] || fail 'explicit NEXTEST_TEST_THREADS was overridden'

rm "$work/calls.threads" "$work/meminfo"
unit || fail 'missing resource probe must not prevent nextest'
[[ $(<"$work/calls.threads") == unset ]] || fail 'missing memory probe must leave nextest width unset'

echo 'ok: bin/test --unit'
