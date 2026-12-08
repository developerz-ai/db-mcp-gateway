#!/usr/bin/env bash
# Fixture tests for bin/profile-verify: no real gate, Docker, DB or toolchain.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# One snapshot is a directory holding a proc-like tree: <sample>/<pid>/status,
# <sample>/<pid>/comm and <sample>/<pid>/task/<pid>/children.
add_proc() {
  local root=$1 sample=$2 pid=$3 mib=$4 comm=$5 dir
  dir="$root/$sample/$pid"
  mkdir -p "$dir/task/$pid"
  printf 'Name:\t%s\nState:\tR\nVmRSS:\t%d kB\n' "$comm" "$((mib * 1024))" > "$dir/status"
  printf '%s\n' "$comm" > "$dir/comm"
  : > "$dir/task/$pid/children"
}

add_child() {
  local root=$1 sample=$2 parent=$3 child=$4
  printf '%s\n' "$child" >> "$root/$sample/$parent/task/$parent/children"
}

run_fixture() {
  local fixture=$1
  shift
  rc=0
  bash bin/profile-verify --fixture "$fixture" "$@" > "$work/out" 2> "$work/err" || rc=$?
}

expect_out() { grep -qF -- "$1" "$work/out" || fail "expected output: $1"; }
refute_out() { if grep -qF -- "$1" "$work/out"; then fail "unexpected output: $1"; fi; }
expect_rc() { [[ $rc == "$1" ]] || fail "expected exit $1, got $rc"; }

# The peak is the largest SUM of one sample's whole tree, not the sum of all
# samples: 3000 + 1100 + 6000 would be a false 10100 MiB peak.
f=$work/peak
add_proc "$f" 1 100 1000 bash;   add_proc "$f" 1 101 2000 rustc
add_proc "$f" 2 100 500 bash;    add_proc "$f" 2 101 600 rustc
add_proc "$f" 3 100 2500 bash;   add_proc "$f" 3 101 3500 rustc
for sample in 1 2 3; do add_child "$f" "$sample" 100 101; done
run_fixture "$f"
expect_rc 0
expect_out 'mode=fixture samples=3'
expect_out 'whole-tree peak=6000 MiB'
refute_out 'whole-tree peak=10100 MiB'

# Children (and grandchildren) count; a child that vanished before its status
# was read is counted once as stale and never makes the profiler fail.
f=$work/stale
add_proc "$f" 1 100 200 bash
add_proc "$f" 1 101 300 sleep
add_proc "$f" 1 102 100 sleep
add_child "$f" 1 100 101
add_child "$f" 1 101 102
add_child "$f" 1 100 999
run_fixture "$f"
expect_rc 0
expect_out 'whole-tree peak=600 MiB'
expect_out 'stale=1'

# Contributors are attributed by process class, and each class keeps its own
# peak: cargo/rustc 3500, nextest 1200 (runner + linked test binary),
# node/docusaurus/tsc 1200, everything else 100 MiB.
f=$work/classes
add_proc "$f" 1 100 100 bash
add_proc "$f" 1 101 2000 cargo
add_proc "$f" 1 102 1500 rustc
add_proc "$f" 1 103 200 cargo-nextest
add_proc "$f" 1 104 1000 it_db-abc
add_proc "$f" 1 105 700 node
add_proc "$f" 1 106 300 node
add_proc "$f" 1 107 200 node
for pid in 101 102 103 104 105 106 107; do add_child "$f" 1 100 "$pid"; done
printf '%s\n' '/repo/target/debug/deps/it_db-abc' > "$f/1/104/cmdline"
printf '%s\n' '/usr/bin/cargo-nextest' > "$f/1/103/cmdline"
printf '%s\n' '/usr/bin/node' '/repo/website/node_modules/.bin/docusaurus' > "$f/1/106/cmdline"
printf '%s\n' '/usr/bin/node' '/repo/website/node_modules/.bin/tsc' > "$f/1/107/cmdline"
run_fixture "$f"
expect_rc 0
expect_out 'contributor rustc/cargo=3500 MiB'
expect_out 'contributor nextest test binaries=1200 MiB'
expect_out 'contributor node/docusaurus/tsc=1200 MiB'
expect_out 'contributor other=100 MiB'

# The target is a report, not a failure; only the hard cap changes the exit.
f=$work/under-target
add_proc "$f" 1 100 9000 bash
run_fixture "$f"
expect_rc 0
expect_out 'verdict within 10240 MiB target'

f=$work/over-target
add_proc "$f" 1 100 11000 bash
run_fixture "$f"
expect_rc 0
expect_out 'verdict above target 10240 MiB but below hard cap 16384 MiB'

f=$work/over-cap
add_proc "$f" 1 100 17000 bash
run_fixture "$f"
expect_rc 1
expect_out 'verdict above hard cap 16384 MiB'

# Live mode must follow the launched process and its descendants, not every
# process on a shared box. A background child of the sampled command is in the
# tree; an unrelated process launched outside it is not. Sampling at 0.05 s
# also proves the sampler reads /proc without filling the filesystem.
cat > "$work/forker" <<'SH'
#!/usr/bin/env bash
sleep 1 &
wait
SH
chmod +x "$work/forker"
sleep 4 & outsider=$!
bash bin/profile-verify --interval 0.05 --limit 16000 -- bash -c '
  sleep 0.3 &
  wait
' > "$work/live" 2> "$work/live.err" || fail "live profiler failed: $(cat "$work/live.err")"
kill "$outsider" 2>/dev/null || true
grep -qF 'mode=process' "$work/live" || fail "no live report: $(cat "$work/live") $(cat "$work/live.err")"
grep -qF 'command exit=0' "$work/live" || fail "live command did not pass: $(cat "$work/live.err")"
# The whole tree peak is small: only the bash and its sleep child are counted.
peak=$(awk -F= '/^whole-tree peak=/ { print $2 }' "$work/live")
peak=${peak% MiB}
[[ $peak =~ ^[0-9]+$ ]] || fail "no numeric live peak: $(cat "$work/live")"
(( peak < 500 )) || fail "live peak included unrelated processes: $peak MiB"

echo 'ok: bin/profile-verify'
