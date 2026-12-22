# shellcheck shell=bash
# Sourced (from the repo root) by the bin/ scripts that compile or test: a
# repo-local queue, so concurrent agents and humans on one box take turns
# instead of thrashing it, and only one suite at a time touches the shared
# dev databases.
#
#   queue_heavy_reexec bin/<script> "$@"
#       Re-run the calling script under the machine-wide `heavy` ledger when it
#       is on PATH. For the outer full-suite runs (bin/check, full bin/test) and
#       bin/snapshot-check, whose slots build side by side. `queue_heavy_mb`, set
#       by a caller that measured its peak, is what it reserves there; without
#       it the ledger assumes 4160 MB.
#   queue_lock heavy|db "<what>"
#       Hold <git dir>/dbmcp-<name>.lock for the rest of the process — the fd is
#       inherited, so an `exec cargo …` keeps holding it. `heavy` = a compile
#       or test run; `db` = anything that touches the dev-stack databases.
#       The lock lives in git's common dir, never in Cargo's `target/`: a
#       `cargo clean` there would unlink it under a holder, and the next run
#       would lock a fresh file and share the dev databases with it.
#
# A nested bin/ script skips a lock its caller already holds (DBMCP_QUEUE_HELD),
# so bin/check → bin/ci → bin/test never deadlocks on itself.
# DBMCP_NO_QUEUE=1 turns all of it off. `queue_waited` is the seconds this
# process spent waiting, unset when it never did (bin/lib/report.sh prints it).

# shellcheck source=bin/lib/report.sh
. "${BASH_SOURCE[0]%/*}/report.sh"

queue_heavy_reexec() {
  [[ ${DBMCP_NO_QUEUE:-} == 1 || -n ${DBMCP_IN_HEAVY:-} ]] && return 0
  command -v heavy >/dev/null 2>&1 || return 0
  DBMCP_IN_HEAVY=1 exec heavy ${queue_heavy_mb:+--mb "$queue_heavy_mb"} \
    --label "db-mcp-gateway ${1##*/}" "$@"
}

# Wait for the lock on file descriptor <fd>. In the background, or bash would act
# on a signal only once it has the lock. Where setpriv works, the kernel ends the
# wait when the script ends, however that comes; elsewhere the wait of a script
# that is killed goes on until it has the lock, and lets go at once.
queue_flock() {
  if setpriv --pdeathsig TERM true 2>/dev/null; then
    report_spawn setpriv --pdeathsig TERM flock "$1"
  else
    report_spawn flock "$1"
  fi
}

# How long the current holder has had <lock>: it wrote the holder file on entry.
queue_held_seconds() {
  local since
  since=$(stat -c %Y "$1.holder" 2>/dev/null) || { echo '?'; return 0; }
  echo $(($(date +%s) - since))
}

# How many processes are blocked on <lock> ('?' where the kernel does not say).
queue_waiters() {
  [[ -r /proc/locks ]] || { echo '?'; return 0; }
  awk -v inode=":$(stat -c %i "$1") " '/->/ && index($0, inode) { n++ } END { print n + 0 }' /proc/locks
}

queue_lock() {
  local name=$1 what=$2 fd lock holder from
  [[ ${DBMCP_NO_QUEUE:-} == 1 ]] && return 0
  [[ " ${DBMCP_QUEUE_HELD:-} " == *" $name "* ]] && return 0
  case "$name" in
    heavy) fd=8 ;;
    db) fd=9 ;;
    *) echo "queue: unknown lock '$name'" >&2; return 2 ;;
  esac
  if ! command -v flock >/dev/null 2>&1; then
    echo "queue: flock(1) not found; running without the $name queue" >&2
    return 0
  fi
  if ! lock=$(git rev-parse --git-common-dir 2>/dev/null); then
    echo "queue: not in a git checkout; cannot place the $name lock" >&2
    return 2
  fi
  lock=$lock/dbmcp-$name.lock
  eval "exec $fd>>\"\$lock\""
  if ! flock -n "$fd"; then
    holder=$(cat "$lock.holder" 2>/dev/null) || holder='an unknown holder'
    printf 'queued: waiting for %.160s, running for %ss, %s more waiting before you (lock %s)\n' \
      "$holder" "$(queue_held_seconds "$lock")" "$(queue_waiters "$lock")" "$lock" >&2
    from=$SECONDS
    queue_flock "$fd"
    queue_waited=$((${queue_waited:-0} + SECONDS - from))
  fi
  # Every waiter prints it, and cargo's --config may carry a registry token.
  printf 'pid %s: %s\n' "$$" "${what/--config*/--config …}" > "$lock.holder"
  export DBMCP_QUEUE_HELD="${DBMCP_QUEUE_HELD:-} $name"
}
