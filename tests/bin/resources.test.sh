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
MEMINFO_PROC="$work/missing"; export MEMINFO_PROC
[[ -z $(plan 1) ]] || fail 'missing memory probe must leave width unset'
MEMINFO_PROC="$work/meminfo"; export MEMINFO_PROC
printf '#!/usr/bin/env bash\nexit 1\n' > "$work/tools/nproc"
[[ -z $(plan 1) ]] || fail 'failed CPU probe must leave width unset'
echo 'ok: bin/lib/resources.sh'
