#!/usr/bin/env bash
# bin/lib/resources.sh: the planner follows the cgroup limits of the process, not the
# host's cores and RAM. Fixtures stand in for /sys/fs/cgroup and /proc/self/cgroup.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
cpus=$(nproc)
min_cpus() { echo $(( $1 < cpus ? $1 : cpus )); }

# plan <proc-cgroup-content> <gib-per-job>: `plan_jobs` against the fixture in $work/root.
plan() {
  printf '%s' "$1" > "$work/proc"
  CGROUP_ROOT="$work/root" CGROUP_PROC="$work/proc" bash -c '. bin/lib/resources.sh; plan_jobs "$1"' _ "$2"
}
put() { mkdir -p "$(dirname "$work/root/$1")"; printf '%s\n' "$2" > "$work/root/$1"; }

# Without any limit: bounded by the host, never below one, never above the cores.
[[ $(plan '' 1000000) == 1 ]] || fail 'a job larger than memory must still get one slot'
[[ $(plan '' 0.000001) == "$cpus" ]] || fail 'a free job must get every cpu'

# v1: the memory controller's own membership (/job) is read, not just the hierarchy root.
put memory/job/memory.limit_in_bytes 5368709120
put memory/memory.limit_in_bytes 9223372036854771712
[[ $(plan $'4:cpu,cpuacct:/job\n5:memory:/job\n' 2.5) == "$(min_cpus 2)" ]] \
  || fail "v1 5 GiB limit on /job: expected 2 jobs, got $(plan $'5:memory:/job\n' 2.5)"

# v2: a tighter ancestor (4 GiB on /a) beats a looser leaf (8 GiB on /a/b).
rm -rf "$work/root"
put a/b/memory.max 8589934592
put a/memory.max 4294967296
[[ $(plan $'0::/a/b\n' 2.5) == 1 ]] || fail 'the tightest ancestor limit must win'

# A CPU quota caps the plan whatever the memory: v2 cpu.max, then v1 cfs quota.
rm -rf "$work/root"
put a/cpu.max '200000 100000'
[[ $(plan $'0::/a\n' 0.000001) == "$(min_cpus 2)" ]] || fail 'v2 cpu.max of 2 cores must cap the plan'
rm -rf "$work/root"
put cpu/job/cpu.cfs_quota_us 100000
put cpu/job/cpu.cfs_period_us 100000
[[ $(plan $'4:cpu,cpuacct:/job\n' 0.000001) == 1 ]] || fail 'v1 cfs quota of 1 core must cap the plan'

echo 'ok: bin/lib/resources.sh'
