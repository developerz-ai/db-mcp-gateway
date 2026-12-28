# shellcheck shell=bash
# Sourced (from the repo root) by the bin/ scripts whose output an agent reads:
# the full output goes to a log, the terminal gets the first real failure and,
# last, one verdict line, so `tail` always shows what happened. (`heavy`, where
# bin/lib/queue.sh uses it, prints a line of its own after that.)
#
#   report_begin bin/<script>
#       Open the log and print one verdict line when the script exits:
#         bin/test: PASSED in 43s: 12 tests run: 12 passed, 3 skipped (log …)
#         bin/test: FAILED (exit 100) in 43s: 2 failed: a::b c::d (log …)
#         bin/test: NOT RUN (exit 75) in 1s: a required resource is … (log …)
#         bin/test: INTERRUPTED (exit 143) in 9s (log …)
#   report_run <command>...
#       Run it with its output in the log; on failure print the first compile
#       error or failed test and return the command's own exit status. A test
#       run in which no test ran is a failure (4), whatever the runner says.
#   report_not_run=<why>
#       What the verdict of an `exit 75` says instead of the line above.
#   report_spawn <command>...
#       Run it with its output where it goes, but so that stopping the script
#       stops it too, with everything it started.
#
# Everything is streamed as well under `--verbose` (a script's first argument)
# or DBMCP_VERBOSE=1, on a GitHub runner, and for a command that asks for test
# output (--nocapture, --no-capture, --show-output).

report_begin() {
  local dir=${CARGO_TARGET_DIR:-target}/logs name=${1%% *}
  report_name=$1 report_start=$SECONDS report_detail='' report_child=''
  # Seconds a stopped command gets, for report_stop. nextest gives its tests 10
  # and must outlast them; a script run by another of these (bin/ci runs
  # bin/test) must be done before that one loses patience.
  report_grace=${DBMCP_REPORT_NESTED:-20}
  export DBMCP_REPORT_NESTED=15
  mkdir -p "$dir"
  find "$dir" -name '*.log' -mtime +2 -delete
  report_log=$dir/${name##*/}-$$.log
  # Created anew: one that an earlier process of this number left keeps its mode.
  rm -f "$report_log"
  (umask 077 && : > "$report_log")
  trap 'report_verdict $?' EXIT
  # Without these a killed run reaches the EXIT trap with the last status, 0,
  # and reads as passed, while its cargo lives on and keeps the queue's lock.
  trap 'report_stop 129' HUP
  trap 'report_stop 130' INT
  trap 'report_stop 143' TERM
}

# The whole process group: cargo dies of a TERM without telling its test
# binaries, and one that hangs holds the queue's lock it inherited.
report_stop() {
  local left=$((report_grace * 10))
  trap '' HUP INT TERM
  if [[ -n $report_child ]]; then
    kill -TERM -- "-$report_child" 2>/dev/null || true
    while ((left-- > 0)) && kill -0 -- "-$report_child" 2>/dev/null; do sleep 0.1; done
    kill -KILL -- "-$report_child" 2>/dev/null || true
  fi
  exit "$1"
}

# In the background, so that a signal reaches report_stop at once and not when
# the command ends; job control gives it the process group report_stop signals.
# Out of the terminal's foreground group, it must not read the terminal.
report_spawn() {
  local rc=0
  set -m
  "$@" < /dev/null &
  report_child=$!
  set +m
  wait "$report_child" || rc=$?
  report_child=''
  return "$rc"
}
# Redirected in the job, not around report_spawn: a trap that ends the wait
# would print the verdict into the log.
report_quiet() { "$@" >> "$report_log" 2>&1; }
# The command's own failure first, then tee's: half a log proves no pass.
report_tee() {
  "$@" 2>&1 | tee -a "$report_log" || exit "$((PIPESTATUS[0] ? PIPESTATUS[0] : PIPESTATUS[1]))"
}

report_verdict() {
  local rc=$1 state="FAILED (exit $1)" queued='' log=''
  case $rc in
    0) state=PASSED ;;
    75)
      state='NOT RUN (exit 75)'
      report_detail=${report_not_run:-a required resource is unavailable, the change was not graded} ;;
    129 | 130 | 143) state="INTERRUPTED (exit $rc)" report_detail='' ;;
  esac
  if (( ${queue_waited:-0} > 0 )); then queued=", ${queue_waited}s of it queued"; fi
  if [[ -s $report_log ]]; then log=" (log $report_log)"; else rm -f "$report_log"; fi
  printf '%s: %s in %ss%s%s%s\n' "$report_name" "$state" "$((SECONDS - report_start))" \
    "$queued" "${report_detail:+: $report_detail}" "$log"
}

# Streaming, not quiet: asked for by flag or environment, or on a CI runner.
report_streams() { [[ ${DBMCP_VERBOSE:-} == 1 || -n ${GITHUB_ACTIONS:-} ]]; }

report_run() {
  # cargo's --config may carry a registry token: shown up to there.
  local rc=0 arg shown="→ $*" stream=false
  shown=${shown/--config*/--config …}
  if report_streams; then stream=true; fi
  for arg in "$@"; do
    case $arg in --nocapture | --no-capture | --show-output) stream=true ;; esac
  done
  echo "$shown" >> "$report_log"
  if [[ $stream == true ]]; then
    echo "$shown"
    report_spawn report_tee "$@" || rc=$?
  else
    echo "$shown > $report_log"
    report_spawn report_quiet "$@" || rc=$?
  fi
  report_detail=$(report_totals "$report_log")
  if (( rc != 0 )) && [[ $stream == false ]]; then report_first_failure "$report_log"; fi
  # libtest passes a filter that matches nothing; nextest exits 4.
  if (( rc == 0 )) && [[ $report_detail == 'no test matched' ]]; then rc=4; fi
  return "$rc"
}

# Both readers below look at the last `→` command in the log only, and see it
# without colour codes.
report_awk() {
  awk '
    function is_error() {
      return /^error(\[E[0-9]+\])?:/ && !/could not compile|test run failed|test failed, to rerun|aborting due to|target\(?s?\)? failed/
    }
    function is_failed_test() { return /^ +(FAIL|TIMEOUT|ABORT|SIG[A-Z]+) +\[/ }
    { gsub(/\033(\[[0-9;]*m|\(B)/, "") }
  '"$1" "$2"
}

# The runner's own totals: nextest's Summary line, libtest's result lines added
# up, how many errors or unformatted files there were; then the failed tests.
report_totals() {
  report_awk '
    /^→ / { summary = files = ""; errors = names = libtest = passed = failed = ignored = 0; split("", seen); unformatted = 0 }
    /^Diff in / {
      sub(/^Diff in /, ""); sub(/:[0-9]+:$/, "")
      if (index($0, ENVIRON["PWD"] "/") == 1) $0 = substr($0, length(ENVIRON["PWD"]) + 2)
      if ($0 in seen) next
      seen[$0]
      if (++unformatted <= 5) files = files " " $0
      next
    }
    is_error() { errors++ }
    /^ +Summary \[/ { sub(/^ +Summary \[ *[0-9.]+s\] +/, ""); summary = $0; next }
    /^test result:/ { libtest = 1; passed += $4; failed += $6; ignored += $8 }
    is_failed_test() || /^test .* \.\.\. FAILED$/ {
      name = /^test / ? $2 : $NF
      if (name in seen) next
      seen[name]
      if (++names <= 5) list = (names == 1 ? "" : list " ") name
    }
    END {
      if (summary) out = summary
      else if (libtest && passed + failed == 0) out = "no test matched"
      else if (libtest) out = passed " passed, " failed " failed, " ignored " ignored"
      else if (errors) out = errors (errors == 1 ? " error" : " errors")
      else if (unformatted) out = unformatted " unformatted: bin/fmt" files (unformatted > 5 ? " ..." : "")
      if (names) out = out ": " list (names > 5 ? " and " names - 5 " more" : "")
      if (out) print out
    }' "$1"
}

# The first compile error or rustfmt diff; else the first failed test and its
# panic or `Err`; else the last lines. At most 24 lines: the log has the rest.
report_first_failure() {
  report_awk '
    function keep(line) { if (n < 24) block[++n] = line }
    /^→ / { n = lines = 0; kind = who = ""; next }
    { last[++lines % 24] = $0 }
    is_error() && kind != "error" { kind = "error"; n = 0; open = 1 }
    kind == "error" { if ($0 == "") open = 0; if (open) keep($0); next }
    /^Diff in / { if (kind == "diff") open = 0; else { kind = "diff"; open = 1 } }
    kind == "diff" { if (open) keep($0); next }
    is_failed_test() || /^---- .* ----$/ || /^ +(PASS|SLOW|LEAK) +\[/ || /^ +Cancelling / || /^────/ {
      if (kind) open = 0
      else who = $0
      next
    }
    !kind && (/panicked at / || /^ *Error: /) { kind = "test"; open = 1; if (who) keep(who) }
    kind == "test" {
      if (/note: run with `RUST_BACKTRACE/ || /stack backtrace:/) open = 0
      if (open && $0 !~ /^ *$/) keep($0)
    }
    END {
      if (n) for (i = 1; i <= n; i++) print block[i]
      else for (i = (lines > 24 ? lines - 23 : 1); i <= lines; i++) print last[i % 24]
    }' "$1"
}
