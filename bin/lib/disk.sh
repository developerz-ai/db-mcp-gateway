# shellcheck shell=bash
# Sourced (from the repo root) by bin/snapshot-check and bin/dev: the disk that
# builds take, and what of it can go.

# Free space where <dir> is: target/ may be a disk of its own.
disk_free_gb() { df -Pk "$1" | awk 'NR == 2 { print int($4 / 1048576) }'; }

# Delete the build of every snapshot slot whose last run is more than <minutes>
# old, of every one for 0. The lock file's date is the last use. A slot in use
# stays, and so does the lock file itself: a waiter may have it open.
disk_idle_slots() {
  local slot
  for slot in target/snapshot/*/; do
    slot=${slot%/}
    # A link would lead the deletion out of target/snapshot.
    [[ -d $slot/tree && ! -L $slot ]] || continue
    [[ $1 == 0 || -n $(find "$slot" -maxdepth 1 -name lock -mmin "+$1") ]] || continue
    (
      exec 6>>"$slot/lock"
      flock -n 6 && echo "deleting the idle slot ${slot##*/}" && rm -rf "${slot:?}"/{tree,target,seed,objects,index,overlay,generation}
    ) || true
  done
}

# bin/dev clean [--all]. The compiled dependencies in target/debug stay: the next
# build, and every new slot, start from them. Cargo deletes there itself, since a
# build outside the queue holds only cargo's own lock.
disk_clean() {
  local before free left minutes=60 volumes
  case ${1:-} in
    '') ;;
    --all) minutes=0 ;;
    *) echo 'usage: bin/dev clean [--all]' >&2; return 2 ;;
  esac
  mkdir -p target
  before=$(disk_free_gb target)
  disk_idle_slots "$minutes"
  if [[ -d target/debug ]]; then
    if flock -n "$(git rev-parse --git-common-dir)/dbmcp-heavy.lock" \
      cargo clean --quiet --offline -p db-mcp-gateway --profile dev --target-dir target; then
      echo "deleted the gateway's own builds in target/debug, kept its dependencies"
    else
      echo 'kept target/debug: a build is running there, or cargo said why not'
    fi
  fi
  # Not this script's to judge: scratch builds, and volumes of any project.
  for left in target/*/; do
    left=${left%/}
    [[ ! -d $left || ${left##*/} =~ ^(snapshot|debug|logs|tmp)$ ]] || du -sh "$left" || true
  done 2>/dev/null | awk '$1 ~ /G$/ { print "left alone: " $2 ", " $1 ". Delete it if nobody needs it" }'
  volumes=$(docker volume ls -qf dangling=true 2>/dev/null | grep -cxE '[0-9a-f]{64}') || true
  if (( ${volumes:-0} > 0 )); then echo "left alone: $volumes unnamed Docker volumes of removed containers, of any project: docker volume prune"; fi
  free=$(disk_free_gb target)
  echo "bin/dev clean: $((free - before)) GB given back, $free GB free"
}
