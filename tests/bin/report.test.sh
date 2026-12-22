#!/usr/bin/env bash
# bin/lib/report.sh: the terminal gets the first real failure and one verdict
# line, last; the log gets everything; exit codes are the command's own.
# The fixtures are real cargo, nextest and rustfmt output, shortened.
# shellcheck disable=SC2015  # `fail` exits, so `a && b || fail` cannot misfire
set -euo pipefail
cd "$(dirname "$0")/../.."
lib=$PWD/bin/lib/report.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
unset CARGO_TARGET_DIR DBMCP_VERBOSE GITHUB_ACTIONS DBMCP_REPORT_NESTED

fail() { printf 'FAIL: %s\n--- output\n%s\n' "$1" "$(<out)" >&2; exit 1; }

# job <exit code> <fixture file>: a script that reports one command.
cat > job <<'JOB'
#!/usr/bin/env bash
set -euo pipefail
. "$LIB"
report_begin bin/x
report_run cat first
report_run bash -c 'cat "$1"; exit "$2"' _ "$2" "$1" ${3:+"$3"}
JOB
echo 'PASS noise of an earlier command, error: not this one' > first
job() {
  rc=0
  LIB=$lib bash job "$@" > out 2>&1 || rc=$?
  verdict=$(tail -1 out)
  log=$(sed -nE 's/.*\(log ([^)]*)\)$/\1/p' <<< "$verdict")
}

cat > nextest-red <<'OUT'
   Compiling toy v0.1.0
        PASS [   0.004s] (1/4) toy::it_db a::ok
        FAIL [   0.014s] (2/4) toy::it_db b::first
  stdout ───

    running 1 test
    test b::first ... FAILED

  stderr ───

    thread 'b::first' (42) panicked at tests/it_db/b.rs:7:5:
    assertion `left == right` failed: rows

      left: 1
     right: 2
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

        PASS [   0.004s] (3/4) toy::it_db c::ok
        FAIL [   0.014s] (4/4) toy::it_db d::second
  stderr ───
    Error: "second one"
────────────
     Summary [   3.200s] 4 tests run: 2 passed, 2 failed, 1 skipped
        FAIL [   0.014s] (2/4) toy::it_db b::first
        FAIL [   0.014s] (4/4) toy::it_db d::second
error: test run failed
OUT
job 100 nextest-red
[[ $rc == 100 ]] || fail "exit code changed to $rc"
[[ $verdict == 'bin/x: FAILED (exit 100) in '*'s: 4 tests run: 2 passed, 2 failed, 1 skipped: b::first d::second (log '* ]] || fail 'nextest verdict'
grep -qF 'panicked at tests/it_db/b.rs:7:5' out && grep -qF 'right: 2' out || fail 'first failure not shown'
! grep -qE 'PASS|second one|RUST_BACKTRACE|Compiling' out || fail 'noise shown'
(( $(wc -l < out) <= 10 )) || fail 'more than 10 lines for one failed test'
grep -qF 'a::ok' "$log" && grep -qF 'PASS noise' "$log" || fail 'the log is not complete'

cat > libtest-red <<'OUT'
test a::ok ... ok
test b::first ... FAILED

failures:

---- b::first stdout ----
thread 'b::first' (1) panicked at src/b.rs:1:17:
boom

failures:
    b::first

test result: FAILED. 1 passed; 1 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s
error: test failed, to rerun pass `--lib`
OUT
job 101 libtest-red
[[ $verdict == *': 1 passed, 1 failed, 2 ignored: b::first (log '* ]] || fail 'libtest verdict'
grep -qF 'boom' out || fail 'libtest panic not shown'

cat > compile-red <<'OUT'
    Checking toy v0.1.0
warning: something minor
 --> src/z.rs:1:1

error[E0308]: mismatched types
 --> src/lib.rs:2:34
  |
2 | let x: u32 = "s";
  |              ^^^ expected `u32`

error: unused variable: `y`
 --> src/lib.rs:3:9

error: could not compile `toy` (lib) due to 2 previous errors; 1 warning emitted
OUT
job 101 compile-red
[[ $verdict == *': 2 errors (log '* ]] || fail 'compile verdict'
grep -qF 'src/lib.rs:2:34' out || fail 'first error not shown'
! grep -qE 'unused variable|something minor|could not compile' out || fail 'more than the first error shown'

# Named files, not --changed: that one rewrites what other agents are editing.
printf 'Diff in %s/src/a.rs:1:\n-x\n+y\nDiff in %s/src/a.rs:9:\n-p\n+q\nDiff in %s/src/b.rs:1:\n-x\n+y\n' "$PWD" "$PWD" "$PWD" > fmt-red
job 1 fmt-red
[[ $verdict == *': 2 unformatted: bin/fmt src/a.rs src/b.rs (log '* ]] || fail 'rustfmt verdict'
grep -qF -- '+y' out && ! grep -qF -- '+q' out || fail 'first diff only'

# Nothing recognised: the last lines. Green: the verdict only.
seq 100 > other-red
job 7 other-red
[[ $rc == 7 && $verdict == 'bin/x: FAILED (exit 7) in '* ]] && grep -qx 100 out && ! grep -qx 50 out || fail 'fallback tail'
job 0 other-red
[[ $rc == 0 && $verdict == 'bin/x: PASSED in '* ]] && ! grep -qx 100 out || fail 'green run'
printf 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s\n' > none
# libtest exits 0 there; nextest, which bin/test uses when it is installed, 4.
job 0 none
[[ $rc == 4 && $verdict == 'bin/x: FAILED (exit 4) in '*': no test matched (log '* ]] || fail "a filter that matched nothing reads as tested (rc=$rc)"
DBMCP_VERBOSE=1 job 0 none
[[ $rc == 4 ]] || fail "streaming: a filter that matched nothing passes (rc=$rc)"
job 75 other-red
[[ $rc == 75 && $verdict == 'bin/x: NOT RUN (exit 75) in '*'the change was not graded'* ]] || fail 'exit 75 reads as red'

# Streaming: everything on the terminal, the verdict still last.
DBMCP_VERBOSE=1 job 7 other-red
[[ $rc == 7 && $(tail -1 out) == 'bin/x: FAILED (exit 7)'* ]] && grep -qx 50 out || fail 'DBMCP_VERBOSE does not stream'
job 0 other-red --nocapture
grep -qx 50 out || fail '--nocapture does not stream'
# A log that could not be written whole is no proof of a pass, and the command's
# own failure still wins.
mkdir tools
cat > tools/tee <<'TEE'
#!/usr/bin/env bash
text=$(cat)
echo "$text"
[[ $text != *100* ]] || exit 3
TEE
chmod +x tools/tee
PATH=$PWD/tools:$PATH DBMCP_VERBOSE=1 job 0 other-red
[[ $rc == 3 ]] || fail "streaming: a failed tee passes (rc=$rc)"
PATH=$PWD/tools:$PATH DBMCP_VERBOSE=1 job 7 other-red
[[ $rc == 7 ]] || fail "streaming: tee's status hides the command's (rc=$rc)"

# cargo's --config may carry a registry token: neither the terminal nor the log
# repeats its value, and the log is its owner's alone.
cat > secret <<'SECRET'
#!/usr/bin/env bash
set -euo pipefail
. "$LIB"
report_begin bin/x
report_run true --config 'registry.token="s3cret"' --config=env.PASSWORD=s3cret --lib
SECRET
for verbose in '' 1; do
  LIB=$lib DBMCP_VERBOSE=$verbose bash secret > out 2>&1
  log=$(sed -nE 's/.*\(log ([^)]*)\)$/\1/p' out)
  ! grep -qF s3cret out "$log" || fail "a --config value was printed (verbose=$verbose)"
  grep -qxF '→ true --config …' "$log" || fail 'the command is not in the log'
  [[ $(stat -c %a "$log") == 600 ]] || fail "the log is $(stat -c %a "$log"), not 600"
done

# So is one whose name an earlier process of the same number left behind.
cat > reused <<'REUSED'
mkdir -p target/logs
echo old > "target/logs/x-$$.log"
chmod 644 "target/logs/x-$$.log"
. "$LIB"
report_begin bin/x
stat -c %a "$report_log" > mode
grep -c old "$report_log" >> mode
REUSED
LIB=$lib bash reused > out 2>&1 || true
[[ $(<mode) == $'600\n0' ]] || fail "a reused log: $(<mode)"

# The diagnosis of a huge log keeps the lines it prints, not the log.
awk 'BEGIN { for (i = 1; i <= 700000; i++) print i, "a line of about a hundred characters, as a chatty test would print it, over and over again" }' > huge
# shellcheck source=bin/lib/report.sh
(ulimit -v 100000; . "$lib"; report_first_failure huge) > out 2>&1 || fail 'a huge log exhausts the memory'
[[ $(wc -l < out) == 24 && $(tail -1 out) == '700000 '* && $(head -1 out) == '699977 '* ]] || fail 'not the last 24 lines'

# A stopped run is not a pass, and takes down everything it started: `cargo test`
# dies of a TERM without passing it on, and a hung test binary, which inherited
# the queue's lock, would keep every later run waiting.
cat > grandchild <<'GRANDCHILD'
trap '' HUP INT TERM
echo $$ > grandchild.pid
while :; do sleep 0.1; done
GRANDCHILD
cat > sleeper <<'SLEEPER'
#!/usr/bin/env bash
set -euo pipefail
. "$LIB"
exec 8>> lock
flock 8
report_begin 'bin/x --flag'
report_grace=1
report_run bash -c 'bash grandchild & wait'
SLEEPER
await_grandchild() { for _ in $(seq 100); do [[ -s grandchild.pid ]] && return; sleep 0.05; done; fail 'the command never started'; }
stopped() {
  [[ $rc == "$2" ]] && grep -qF "bin/x --flag: INTERRUPTED (exit $2) in " out || fail "$1: rc=$rc"
  # Killed is not gone: whoever inherited it has yet to reap it.
  for _ in $(seq 40); do kill -0 "$(<grandchild.pid)" 2>/dev/null || break; sleep 0.05; done
  ! kill -0 "$(<grandchild.pid)" 2>/dev/null || { kill -KILL "$(<grandchild.pid)"; fail "$1: a hung grandchild outlived the script"; }
  flock -n lock true || fail "$1: the lock is still held"
  rm grandchild.pid
}
for verbose in '' 1; do
  for stop in TERM:143 HUP:129; do
    LIB=$lib DBMCP_VERBOSE=$verbose bash sleeper > out 2>&1 &
    pid=$!
    await_grandchild
    kill "-${stop%:*}" "$pid"
    rc=0; wait "$pid" || rc=$?
    stopped "${stop%:*} verbose=$verbose" "${stop#*:}"
  done
  # Ctrl-C reaches the terminal's foreground process group only. CI starts this
  # test in the background, where SIGINT is handed down ignored: `env` undoes it.
  { await_grandchild; printf '\003'; sleep 3; } \
    | LIB=$lib DBMCP_VERBOSE=$verbose env --default-signal=INT script -qec 'bash sleeper > out 2>&1; echo $? > rc' /dev/null > /dev/null
  rc=$(<rc)
  stopped "Ctrl-C verbose=$verbose" 130
done
# A script run by another one stops its own command before it is killed itself,
# and nextest (10 s for its tests) before that.
cat > nested <<'NESTED'
. "$LIB"
report_begin bin/x
echo "$report_grace" >> graces
if [[ $1 == outer ]]; then report_run bash nested inner; fi
NESTED
LIB=$lib bash nested outer > out 2>&1
mapfile -t graces < graces
(( graces[0] > graces[1] && graces[1] > 10 )) || fail "outer and inner grace: ${graces[*]}"
compgen -G 'target/logs/x-*.log' > /dev/null && ! compgen -G 'target/logs/* *' > /dev/null || fail 'log name'

echo 'ok: bin/lib/report.sh'
