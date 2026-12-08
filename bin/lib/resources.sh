# shellcheck shell=bash
# Plan nextest parallelism from host CPU and memory and cgroup ancestor limits.
# Empty output means a host probe is unavailable, so nextest chooses its default.
: "${CGROUP_PROC:=/proc/self/cgroup}"
: "${CGROUP_MOUNTINFO:=/proc/self/mountinfo}"
: "${MEMINFO_PROC:=/proc/meminfo}"

_membership() {
  [[ -r $CGROUP_PROC ]] || return 0
  if [[ $1 == v2 ]]; then
    awk '/^0::/ { print substr($0, 4); exit }' "$CGROUP_PROC"
  else
    awk -F: -v c="$1" '{ n = split($2, a, ","); for (i = 1; i <= n; i++) if (a[i] == c) { print substr($0, length($1) + length($2) + 3); exit } }' "$CGROUP_PROC"
  fi
}

# Translate membership relative to each matching mount root, then walk only
# ancestors visible through that mount. mountinfo escapes spaces and backslashes.
_cgroup_dirs() {
  local controller=$1 membership root mount dir escaped_root escaped_mount
  membership=$(_membership "$controller")
  [[ -n $membership && -r $CGROUP_MOUNTINFO ]] || return 0
  while read -r escaped_root escaped_mount; do
    printf -v root '%b' "$escaped_root"
    printf -v mount '%b' "$escaped_mount"
    if [[ $root == / ]]; then
      dir=${mount%/}$membership
    elif [[ $membership == "$root" ]]; then
      dir=$mount
    elif [[ $membership == "$root/"* ]]; then
      dir=${mount%/}${membership#"$root"}
    else
      continue
    fi
    mount=${mount%/}; [[ -n $mount ]] || mount=/
    dir=${dir%/}; [[ -n $dir ]] || dir=/
    while :; do
      printf '%s\n' "$dir"
      [[ $dir == "$mount" ]] && break
      dir=${dir%/*}; [[ -n $dir ]] || dir=/
    done
  done < <(awk -v c="$controller" '{
    for (i = 7; i <= NF; i++) if ($i == "-") {
      if (c == "v2" && $(i+1) == "cgroup2") print $4, $5;
      if (c != "v2" && $(i+1) == "cgroup") {
        n = split($(i+3), a, ",");
        for (j = 1; j <= n; j++) if (a[j] == c) { print $4, $5; break }
      }
      break
    }
  }' "$CGROUP_MOUNTINFO")
}

memory_budget_kib() {
  local kib limit dir f
  [[ -r $MEMINFO_PROC ]] || return 0
  kib=$(awk '/^MemTotal:/ { print $2; exit }' "$MEMINFO_PROC")
  [[ $kib =~ ^[0-9]+$ ]] || return 0
  while IFS= read -r dir; do
    for f in "$dir/memory.max" "$dir/memory.limit_in_bytes"; do
      [[ -r $f ]] || continue
      limit=$(< "$f")
      if [[ $limit =~ ^[0-9]+$ ]] && (( limit / 1024 < kib )); then kib=$((limit / 1024)); fi
    done
    # v1 exposes inherited limits above the mount root in memory.stat.
    if [[ -r $dir/memory.stat ]]; then
      limit=$(awk '$1 == "hierarchical_memory_limit" { print $2; exit }' "$dir/memory.stat")
      if [[ $limit =~ ^[0-9]+$ ]] && (( limit / 1024 < kib )); then kib=$((limit / 1024)); fi
    fi
  done < <(_cgroup_dirs v2; _cgroup_dirs memory)
  echo "$kib"
}

cpu_budget() {
  local cpus quota period dir f
  command -v nproc >/dev/null 2>&1 || return 0
  cpus=$(nproc) || return 0
  [[ $cpus =~ ^[1-9][0-9]*$ ]] || return 0
  while IFS= read -r dir; do
    quota='' period=''
    if [[ -r $dir/cpu.max ]]; then
      read -r quota period < "$dir/cpu.max" || true
    elif [[ -r $dir/cpu.cfs_quota_us && -r $dir/cpu.cfs_period_us ]]; then
      quota=$(< "$dir/cpu.cfs_quota_us"); period=$(< "$dir/cpu.cfs_period_us")
    fi
    if [[ $quota =~ ^[0-9]+$ && $period =~ ^[1-9][0-9]*$ ]]; then
      f=$(( (quota + period - 1) / period ))
      (( f < 1 )) && f=1
      (( f < cpus )) && cpus=$f
    fi
  done < <(_cgroup_dirs v2; _cgroup_dirs cpu)
  echo "$cpus"
}

plan_jobs() {
  local gib_per_job=$1 cpus kib
  cpus=$(cpu_budget)
  kib=$(memory_budget_kib)
  [[ -n $cpus && -n $kib ]] || return 0
  awk -v c="$cpus" -v k="$kib" -v g="$gib_per_job" 'BEGIN {
    m = int(k / 1048576 / g); j = (m < c) ? m : c; if (j < 1) j = 1; print j }'
}

# Verify-gate workers share one budget. The cgroup/host probe is a hard cap;
# the ceiling keeps the whole toolchain (build + test + target processes) below
# the verify target. GATE_MEMORY_CEILING_MIB overrides the ceiling on a box with
# more headroom; an empty probe leaves every planned width unset.

gate_memory_kib() {
  local kib ceiling
  kib=$(memory_budget_kib) || return 0
  [[ $kib =~ ^[1-9][0-9]*$ ]] || return 0
  if [[ -n ${GATE_MEMORY_CEILING_MIB:-} ]]; then
    [[ $GATE_MEMORY_CEILING_MIB =~ ^[1-9][0-9]*$ ]] || return 0
    ceiling=$((GATE_MEMORY_CEILING_MIB * 1024))
    (( kib < ceiling )) || kib=$ceiling
  else
    # Default ceiling reserves headroom under the 10240 MiB verify target:
    # the build, nextest processes and the target DB all share this box.
    ceiling=$((5120 * 1024))
    (( kib < ceiling )) || kib=$ceiling
  fi
  echo "$kib"
}

# Shares the effective budget between the build jobs and nextest. Both are
# sized from the same cgroup cap and CPU quota. Empty output means a probe was
# unavailable, so callers leave the corresponding width unset.
plan_verify_workers() {
  local kib cpus mib build threads
  kib=$(gate_memory_kib) || return 0
  [[ -n $kib ]] || return 0
  cpus=$(cpu_budget) || return 0
  [[ -n $cpus ]] || return 0
  mib=$((kib / 1024))
  build=$((mib / 2048))
  threads=$((mib / 1024))
  (( build < 1 )) && build=1
  (( threads < 1 )) && threads=1
  (( build < cpus )) || build=$cpus
  (( threads < cpus )) || threads=$cpus
  printf 'memory_budget_mib=%s\n' "$mib"
  printf 'cargo_build_jobs=%s\n' "$build"
  printf 'nextest_threads=%s\n' "$threads"
}

verify_plan_value() {
  local key=$1 line
  while IFS= read -r line; do
    [[ $line == "$key="* ]] || continue
    printf '%s\n' "${line#"$key="}"
    return 0
  done < <(plan_verify_workers)
  return 0
}
