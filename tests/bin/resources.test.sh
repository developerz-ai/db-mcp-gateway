#!/usr/bin/env bash
# Exercise cgroup mount roots and ancestor limits independently of the host.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
mkdir -p "$work/root" "$work/tools"
printf '#!/usr/bin/env bash\necho 8\n' > "$work/tools/nproc"
chmod +x "$work/tools/nproc"
printf 'MemTotal:       16777216 kB\n' > "$work/meminfo"
export PATH="$work/tools:$PATH" CGROUP_PROC="$work/proc" CGROUP_MOUNTINFO="$work/mountinfo" MEMINFO_PROC="$work/meminfo"
plan() { plan_jobs "$1"; }
verify() { verify_plan_value "$1"; }
put() { mkdir -p "$(dirname "$work/root/$1")"; printf '%s\n' "$2" > "$work/root/$1"; }
. bin/lib/resources.sh
printf '0::/tenant/job/child\n' > "$work/proc"
printf '1 0 0:1 /tenant %s/root rw - cgroup2 cgroup rw\n' "$work" > "$work/mountinfo"
put job/child/memory.max 8589934592
put job/memory.max 4294967296
[[ $(plan 1) == 4 ]] || fail 'v2 mount root and ancestor memory limit'
put job/cpu.max '200000 100000'
[[ $(plan 0.000001) == 2 ]] || fail 'v2 ancestor CPU limit'
rm -rf "$work/root"; mkdir -p "$work/root"
printf '4:cpu,cpuacct:/tenant/job\n5:memory:/tenant/job\n' > "$work/proc"
printf '1 0 0:1 /tenant %s/root/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n2 0 0:2 /tenant %s/root/memory rw - cgroup cgroup rw,memory\n' "$work" "$work" > "$work/mountinfo"
put memory/job/memory.limit_in_bytes 5368709120
[[ $(plan 2.5) == 2 ]] || fail 'v1 memory mount root'
put cpu,cpuacct/job/cpu.cfs_quota_us 100000
put cpu,cpuacct/job/cpu.cfs_period_us 100000
[[ $(plan 0.000001) == 1 ]] || fail 'v1 combined CPU mount'
rm -rf "$work/root"; mkdir -p "$work/root"
printf '4:cpu,cpuacct:/tenant/build:worker\n5:memory:/tenant/build:worker\n' > "$work/proc"
put memory/build:worker/memory.limit_in_bytes 3221225472
[[ $(plan 1) == 3 ]] || fail 'v1 membership with colon preserves memory leaf'
put cpu,cpuacct/build:worker/cpu.cfs_quota_us 100000
put cpu,cpuacct/build:worker/cpu.cfs_period_us 100000
[[ $(plan 0.000001) == 1 ]] || fail 'v1 membership with colon preserves CPU leaf'
rm -rf "$work/root"; mkdir -p "$work/root"
printf '5:memory:/tenant/job\n' > "$work/proc"
put memory/job/memory.limit_in_bytes 9223372036854771712
put memory/job/memory.stat $'cache 0\nhierarchical_memory_limit 2147483648\nrss 0'
[[ $(plan 1) == 2 ]] || fail 'v1 hidden ancestor hierarchical memory limit'
put memory/job/memory.stat 'hierarchical_memory_limit invalid'
[[ $(plan 1) == 8 ]] || fail 'invalid hierarchical memory limit ignored'
MEMINFO_PROC="$work/missing"; export MEMINFO_PROC
[[ -z $(plan 1) ]] || fail 'missing memory probe must leave width unset'
MEMINFO_PROC="$work/meminfo"; export MEMINFO_PROC
printf '#!/usr/bin/env bash\necho 8\n' > "$work/tools/nproc"
chmod +x "$work/tools/nproc"
# The gate planner shares the cgroup cap with plan_jobs but uses 2 GiB per
# build job and 1 GiB per test process.
rm -rf "$work/root"; mkdir -p "$work/root"
printf '0::/tenant/job\n' > "$work/proc"
printf '1 0 0:1 /tenant %s/root rw - cgroup2 cgroup rw\n' "$work" > "$work/mountinfo"
put job/memory.max 3221225472
put job/cpu.max '800000 100000'
[[ $(verify memory_budget_mib) == 3072 ]] || fail 'v2 gate memory budget'
[[ $(verify cargo_build_jobs) == 1 ]] || fail 'cgroup memory limits build jobs below CPU'
[[ $(verify nextest_threads) == 3 ]] || fail 'cgroup memory limits nextest threads'
# A big host is capped by the configured gate ceiling, reserving headroom.
put job/memory.max 17179869184
[[ $(verify memory_budget_mib) == 5120 ]] || fail 'gate ceiling default reserves headroom'
[[ $(verify cargo_build_jobs) == 2 ]] || fail 'gate ceiling caps build jobs'
[[ $(verify nextest_threads) == 5 ]] || fail 'gate ceiling caps nextest threads'
GATE_MEMORY_CEILING_MIB=4096
[[ $(verify memory_budget_mib) == 4096 ]] || fail 'configured gate ceiling'
[[ $(verify cargo_build_jobs) == 2 ]] || fail 'configured gate ceiling caps build jobs'
[[ $(verify nextest_threads) == 4 ]] || fail 'configured gate ceiling caps nextest threads'
unset GATE_MEMORY_CEILING_MIB
# An ancestor limit still applies through the v1 memory mount root. Use a
# fresh root so no quota left by an earlier case can leak into this one.
rm -rf "$work/root"; mkdir -p "$work/root"
printf '4:cpu,cpuacct:/job\n5:memory:/job\n' > "$work/proc"
printf '1 0 0:1 / %s/root/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n2 0 0:2 / %s/root/memory rw - cgroup cgroup rw,memory\n' "$work" "$work" > "$work/mountinfo"
put memory/job/memory.limit_in_bytes 4294967296
put cpu,cpuacct/job/cpu.cfs_quota_us 400000
put cpu,cpuacct/job/cpu.cfs_period_us 100000
[[ $(verify memory_budget_mib) == 4096 ]] || fail 'v1 ancestor gate memory limit'
[[ $(verify cargo_build_jobs) == 2 ]] || fail 'v1 ancestor limit plans build jobs'
[[ $(verify nextest_threads) == 4 ]] || fail 'v1 ancestor limit plans nextest threads'
MEMINFO_PROC="$work/missing"; export MEMINFO_PROC
[[ -z $(verify memory_budget_mib) ]] || fail 'missing memory probe leaves gate width unset'
MEMINFO_PROC="$work/meminfo"; export MEMINFO_PROC
printf '#!/usr/bin/env bash\nexit 1\n' > "$work/tools/nproc"
chmod +x "$work/tools/nproc"
[[ -z $(verify nextest_threads) ]] || fail 'failed CPU probe leaves gate width unset'
[[ -z $(plan 1) ]] || fail 'failed CPU probe must leave legacy width unset'
echo 'ok: bin/lib/resources.sh'
