# shellcheck shell=bash
# Parallelism planned from CPU AND memory, cgroup-aware. Source it.
#
#   plan_jobs <gib-per-job>   prints min(cpus, floor(memory GiB / gib-per-job)), at least 1
#   memory_budget_kib         the smaller of MemTotal and the tightest cgroup memory limit
#   cpu_budget                the smaller of nproc and the tightest cgroup CPU quota
#
# `nproc` and /proc/meminfo describe the host; under `systemd-run -p MemoryMax=`
# or a container the real ceiling is the cgroup's, on this process's cgroup or
# any ancestor: v2 memory.max / cpu.max, v1 memory.limit_in_bytes /
# cpu.cfs_quota_us. /proc/self/cgroup names the membership (`0::<path>` for v2,
# `<n>:<controllers>:<path>` for v1). CGROUP_ROOT and CGROUP_PROC are overridable
# so a test can point them at a fixture.

: "${CGROUP_ROOT:=/sys/fs/cgroup}"
: "${CGROUP_PROC:=/proc/self/cgroup}"

# _cgroup_dirs <base> <membership>: the directory and each ancestor up to base.
_cgroup_dirs() {
  local base=$1 dir=$1$2
  while [[ $dir == "$base"* ]]; do
    echo "$dir"
    [[ $dir == "$base" ]] && break
    dir=${dir%/*}
  done
}

# _membership <v1-controller|v2>: the cgroup path /proc/self/cgroup names.
_membership() {
  [[ -r $CGROUP_PROC ]] || return 0
  if [[ $1 == v2 ]]; then
    sed -n 's/^0:://p' "$CGROUP_PROC" | head -n 1
  else
    awk -F: -v c="$1" '{ n = split($2, a, ","); for (i = 1; i <= n; i++) if (a[i] == c) { print $3; exit } }' "$CGROUP_PROC"
  fi
}

memory_budget_kib() {
  local kib limit dir
  kib=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)
  while read -r dir; do
    for f in "$dir/memory.max" "$dir/memory.limit_in_bytes"; do
      [[ -r $f ]] || continue
      limit=$(< "$f")
      if [[ $limit =~ ^[0-9]+$ ]] && (( limit / 1024 < kib )); then kib=$((limit / 1024)); fi
    done
  done < <(_cgroup_dirs "$CGROUP_ROOT" "$(_membership v2)"; _cgroup_dirs "$CGROUP_ROOT/memory" "$(_membership memory)")
  echo "$kib"
}

cpu_budget() {
  local cpus quota period dir f
  cpus=$(nproc)
  while read -r dir; do
    quota='' period=''
    if [[ -r $dir/cpu.max ]]; then
      read -r quota period < "$dir/cpu.max"
    elif [[ -r $dir/cpu.cfs_quota_us ]]; then
      quota=$(< "$dir/cpu.cfs_quota_us"); period=$(< "$dir/cpu.cfs_period_us")
    fi
    if [[ $quota =~ ^[0-9]+$ && $period =~ ^[1-9][0-9]*$ ]]; then
      f=$(( (quota + period - 1) / period ))
      (( f < 1 )) && f=1
      (( f < cpus )) && cpus=$f
    fi
  done < <(_cgroup_dirs "$CGROUP_ROOT" "$(_membership v2)"; _cgroup_dirs "$CGROUP_ROOT/cpu" "$(_membership cpu)")
  echo "$cpus"
}

plan_jobs() {
  local gib_per_job=$1 cpus kib
  cpus=$(cpu_budget)
  kib=$(memory_budget_kib)
  awk -v c="$cpus" -v k="$kib" -v g="$gib_per_job" 'BEGIN {
    m = int(k / 1048576 / g); j = (m < c) ? m : c; if (j < 1) j = 1; print j }'
}
