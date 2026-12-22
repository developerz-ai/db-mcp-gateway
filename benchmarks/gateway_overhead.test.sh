#!/usr/bin/env bash
# gateway_overhead.sh against stubs, mostly --reference: which commits it builds
# and that each side is measured where it runs, that it creates and drops
# databases of its own and no others, however it ends, that it leaves a stack it
# did not start alone, and what it makes of a gateway that does not start.
# Real: git and the script. Stubbed: docker, bin/dev, cargo, curl, both gateways
# and the harness.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export DBMCP_NO_QUEUE=1
# A caller's target directory is not where the script runs its binaries from.
export CARGO_TARGET_DIR="$tmp/elsewhere"
# Part of the URL each gateway gets, where these characters mean something else,
# and nothing any output may show.
export STATE_DB_USER='bench:user' STATE_DB_PASSWORD='must#not@be/logged?100%25'

# An origin with branches and a tag the checkout under test never fetched;
# `+plus` and `plus` are different commits. `source` stands for the code: the
# checkout has changes to it and to the gateways' configuration that no commit
# holds.
seed="$tmp/seed"
mkdir -p "$seed/benchmarks" "$seed/bin/lib"
cp benchmarks/gateway_overhead.sh "$seed/benchmarks/"
cp bin/lib/{queue,report}.sh "$seed/bin/lib/"
cat > "$seed/bin/dev" <<'STUB'
#!/bin/sh
echo "DEV $*" >> "$STUB_LOG"
STUB
chmod +x "$seed/bin/dev"
echo main | tee "$seed/source" > "$seed/benchmarks/gateway.bench.yaml"
git -C "$seed" init -q -b main
git -C "$seed" add .
git -C "$seed" commit -qm base
git -C "$seed" switch -qc only-on-origin
echo branch > "$seed/source"
git -C "$seed" add source
git -C "$seed" commit -qm branch
git -C "$seed" tag only-a-tag
branch_commit=$(git -C "$seed" rev-parse HEAD)
git -C "$seed" update-ref refs/heads/plus main
git -C "$seed" update-ref refs/heads/+plus "$branch_commit"
git clone -q --depth 1 --branch main --no-tags "file://$seed" "$tmp/repo"
base_commit=$(git -C "$tmp/repo" rev-parse HEAD)
echo uncommitted | tee "$tmp/repo/source" > "$tmp/repo/benchmarks/gateway.bench.yaml"

mkdir "$tmp/stubs"
export STUB_LOG="$tmp/log"
# What the stubs do unless a run says otherwise. STUB_STACK_UP: 1, 0 or
# `unknown`; STUB_CREATE_FAILS: the side whose database exists already;
# STUB_DEAD, STUB_HUNG, STUB_TAKEN: ports; STUB_SLOW: PORT=SECONDS, which serve
# only so long after the start, on a clock that moves 20 s each time it is read;
# STUB_INTERRUPT: the step at which the script's whole process group gets
# SIGINT, as from a terminal's Ctrl-C.
export STUB_STACK_UP=1 STUB_CREATE_FAILS='' STUB_DEAD='' STUB_HUNG='' STUB_TAKEN='' \
  STUB_SLOW='' STUB_INTERRUPT='' STUB_HARNESS=''
export STUB_CLOCK="$tmp/clock"
cat > "$tmp/stubs/docker" <<'STUB'
#!/usr/bin/env bash
# Like the real one, it dies of a SIGINT its caller ignores.
[[ -n ${STUB_FRESH:-} ]] || STUB_FRESH=1 exec env --default-signal=INT "$0" "$@"
case "$*" in
  *' ps '*)
    [[ $STUB_INTERRUPT != ps ]] || kill -INT -- "-$STUB_GROUP"
    [[ $STUB_STACK_UP != unknown ]] || exit 1
    [[ $STUB_STACK_UP == 0 ]] || echo state-db
    ;;
  *' port state-db 5432') echo 127.0.0.1:5433 ;;
  *'CREATE DATABASE'*)
    if [[ -n $STUB_CREATE_FAILS && $* == *"bench_${STUB_CREATE_FAILS}_"* ]]; then
      echo 'ERROR:  database already exists' >&2
      exit 1
    fi
    grep -oE 'CREATE DATABASE.*' <<<"$*" >> "$STUB_LOG"
    [[ $STUB_INTERRUPT != create ]] || kill -INT -- "-$STUB_GROUP"
    ;;
  *'DROP DATABASE'*) grep -oE 'DROP DATABASE.*' <<<"$*" >> "$STUB_LOG" ;;
esac
STUB
# A build leaves programs that log what they were started with; of the state
# database's URL the name and whether its login is the right one, never the
# password. The gateway adds its pid, so `run` can tell whether one was left
# behind, the source it was built from and its configuration. The harness logs
# whether the candidate is there to be measured, and the URL and the pid it has
# for each side. Like cargo's, a build does nothing when no source is newer than
# its result.
cat > "$tmp/stubs/cargo" <<'STUB'
#!/usr/bin/env bash
out="${CARGO_TARGET_DIR:-target}/release"
[[ source -nt "$out/db-mcp-gateway" ]] || exit 0
mkdir -p "$out"
cat > "$out/db-mcp-gateway" <<'GATEWAY'
#!/usr/bin/env bash
[[ " $STUB_DEAD " != *" ${GATEWAY_BIND##*:} "* ]] || exit 1
[[ ${GATEWAY_BIND##*:} != "$STUB_HUNG" ]] || trap '' TERM
address=${STATE_DB_URL#*://}
address=${address%%[/?#]*}
login=$(printf '%b' "$(sed 's/%/\\x/g' <<<"${address%@*}")")
[[ $login == "$STATE_DB_USER:$STATE_DB_PASSWORD" ]] && login=right || login=wrong
echo "GATEWAY $GATEWAY_BIND ${STATE_DB_URL##*/} login-$login $$ BUILT_FROM config-$(<"$2")" >> "$STUB_LOG"
exec sleep 60
GATEWAY
sed -i "s/BUILT_FROM/$(<source)/" "$out/db-mcp-gateway"
cat > "$out/bench-harness" <<'HARNESS'
#!/usr/bin/env bash
kill -0 ${BENCH_GATEWAY_PIDS//,/ } 2>/dev/null && candidate=up || candidate=down
echo "HARNESS candidate-$candidate $*" >> "$STUB_LOG"
echo "SIDE candidate $BENCH_GATEWAY_URL $BENCH_GATEWAY_PIDS" >> "$STUB_LOG"
reference=$(sed -n 's/.*--reference-gateway-url \([^ ]*\).*/\1/p' <<<"$*")
echo "SIDE reference $reference ${BENCH_REFERENCE_PID:-}" >> "$STUB_LOG"
[[ $STUB_INTERRUPT != harness ]] || kill -INT -- "-$STUB_GROUP"
exit "${STUB_HARNESS:-0}"
HARNESS
chmod +x "$out/db-mcp-gateway" "$out/bench-harness"
STUB
# A gateway stub serves once it has logged: were it ready before, the run could
# end and stop it first. Half a second of patience saves most runs the script's
# pause of a second between two probes. Exit 7: nothing listens.
cat > "$tmp/stubs/curl" <<'STUB'
#!/usr/bin/env bash
port=$(grep -oE '127\.0\.0\.1:[0-9]+' <<<"$*")
[[ ${port##*:} != "$STUB_TAKEN" ]] || exit 0
[[ $* == */healthz ]] || exit 7
for slow in $STUB_SLOW; do
  [[ ${slow%=*} != "${port##*:}" || $(<"$STUB_CLOCK") -ge ${slow#*=} ]] || exit 7
done
for _ in $(seq 10); do
  ! grep -q "^GATEWAY $port " "$STUB_LOG" || exit 0
  sleep 0.05
done
exit 7
STUB
cat > "$tmp/stubs/date" <<'STUB'
#!/usr/bin/env bash
[[ -n $STUB_SLOW ]] || exec /bin/date "$@"
now=$(($(<"$STUB_CLOCK") + 20))
echo "$now" > "$STUB_CLOCK"
echo "$now"
STUB
chmod +x "$tmp"/stubs/*
export PATH="$tmp/stubs:$PATH"

logged() { grep -oE -e "$1" "$STUB_LOG" || true; }
# run REF — one paired run in the checkout; its exit code in $status.
run() { overhead --reference "$1"; }
# overhead ARGUMENT... — the same for any run. `set -m` gives it a process group
# of its own, STUB_GROUP. CI starts this test in the background, where a shell
# hands SIGINT down ignored: `env` undoes that.
overhead() {
  local script pid
  : > "$STUB_LOG"
  echo 0 > "$STUB_CLOCK"
  set -m
  # shellcheck disable=SC2016 # for the inner shell, whose pid names the group
  bash -c 'STUB_GROUP=$$ exec env --default-signal=INT "$@"' _ \
    "$tmp/repo/benchmarks/gateway_overhead.sh" "$@" > "$tmp/out" 2>&1 &
  script=$!
  set +m
  status=0
  wait "$script" || status=$?
  ! grep -qF -e "$STATE_DB_PASSWORD" -e '%6d%75%73%74' "$STUB_LOG" "$tmp/out" \
    || fail 'the state-db password was logged'
  for pid in $(logged '^GATEWAY .*' | awk '{print $5}'); do
    ! kill -0 "$pid" 2>/dev/null || fail "a gateway was left running: $(logged '^GATEWAY .*')"
  done
  [[ $STUB_STACK_UP == 0 || -z $(logged '^DEV.*') ]] \
    || fail "a stack this run did not start: $(logged '^DEV.*')"
}
# only_its_own LABEL [COUNT] — COUNT databases (2) were created, each of them was
# dropped, once, and nothing else was.
only_its_own() {
  local created dropped
  created=$(logged '^CREATE DATABASE [a-z0-9_]+' | awk '{print $3}' | sort)
  dropped=$(logged '^DROP DATABASE IF EXISTS [a-z0-9_]+' | awk '{print $5}' | sort)
  [[ $(grep -c . <<<"$created") -eq ${2:-2} ]] || fail "$1: created: $created"
  [[ $created == "$dropped" ]] || fail "$1: created $created, dropped $dropped"
  # Creation first: a drop before it would hit a database it did not make.
  [[ $(logged '^(CREATE|DROP)' | head -n 1) != DROP ]] || fail "$1: dropped before it created"
}

# compared LABEL COMMIT SOURCE — the run compared the checkout's commit with
# COMMIT: the harness was told these two, and the URL and the pid it had for each
# side belong to one gateway, built from what that side's commit holds.
compared() {
  local side source url pid
  [[ $status -eq 0 ]] || fail "$1: exit $status: $(cat "$tmp/out")"
  [[ -n $(logged "^HARNESS .*--candidate $base_commit --reference $2 ") ]] \
    || fail "$1: other commits: $(logged '^HARNESS.*')"
  for side in candidate:main "reference:$3"; do
    source=${side#*:} side=${side%:*}
    read -r _ _ url pid <<<"$(logged "^SIDE $side .*")"
    [[ -n $(logged "^GATEWAY ${url#http://} [a-z0-9_]+ login-right $pid $source config-main\$") ]] \
      || fail "$1: the $side is not a gateway of '$source': $(cat "$STUB_LOG")"
  done
}

# Refs: here, only on origin as a branch or a tag, nowhere.
run "$base_commit"
compared 'a local commit' "$base_commit" main
only_its_own 'a finished run'
first=$(logged '^CREATE DATABASE [a-z0-9_]+')
# Both gateways got one of the two databases each.
used=$(logged '^GATEWAY .*' | awk '{print $3}' | sort)
[[ $used == "$(awk '{print $3}' <<<"$first" | sort)" ]] || fail "gateways ran on: $used"
for ref in only-on-origin only-a-tag refs/heads/only-on-origin +plus "$branch_commit"; do
  run "$ref"
  compared "$ref" "$branch_commit" branch
done
# Back to a commit older than what was built last.
run "$base_commit"
compared 'an older commit' "$base_commit" main
for ref in no-such-ref only-on-origin:refs/heads/injected --help; do
  run "$ref"
  [[ $status -ne 0 ]] || fail "$ref must fail"
  [[ ! -s $STUB_LOG ]] || fail "$ref still did: $(cat "$STUB_LOG")"
done
! git -C "$tmp/repo" rev-parse --quiet --verify refs/heads/injected || fail 'a ref wrote a branch'

# Two runs never share a name.
run "$base_commit"
[[ $(logged '^CREATE DATABASE [a-z0-9_]+') != "$first" ]] || fail 'two runs used the same databases'

# A database that exists already is somebody else's: the run ends there and
# drops the one it did create, if any.
STUB_CREATE_FAILS=reference run "$base_commit"
[[ $status -eq 1 ]] || fail "the first CREATE failed: exit $status"
[[ -z $(logged '^(CREATE|DROP).*') ]] || fail "the first CREATE failed, then: $(cat "$STUB_LOG")"
STUB_CREATE_FAILS=candidate run "$base_commit"
[[ $status -eq 1 ]] || fail "the second CREATE failed: exit $status"
only_its_own 'the second CREATE failed' 1

# A failed measurement, and a stack this run started: `bin/dev down` keeps the
# volumes, so the databases go first.
STUB_HARNESS=7 run "$base_commit"
[[ $status -eq 7 ]] || fail "a failed harness: exit $status"
only_its_own 'a failed run'
STUB_STACK_UP=0 run "$base_commit"
only_its_own 'a stack of its own'
[[ $(tail -n 1 "$STUB_LOG") == 'DEV down' ]] || fail "its own stack: ended with $(tail -n 1 "$STUB_LOG")"
# Not knowing whether a stack is up is no licence to take it down (see `run`).
STUB_STACK_UP=unknown run "$base_commit"
[[ $status -ne 0 && ! -s $STUB_LOG ]] || fail "an unknown stack: exit $status: $(cat "$STUB_LOG")"

# measured LABEL up|down [COUNT] — the run went on to measure, with the candidate
# so, and with COUNT databases of its own (2).
measured() {
  [[ $status -eq 0 ]] || fail "$1: exit $status: $(cat "$tmp/out")"
  [[ -n $(logged "^HARNESS candidate-$2 ") ]] || fail "$1: candidate not $2: $(cat "$STUB_LOG")"
  only_its_own "$1" "${3:-2}"
}
# A candidate (8899) that does not start beside a reference (8898) that does is
# measured all the same: its failed requests are the regression. Without that
# reference it could be the host, and there is nothing to compare.
STUB_DEAD=8899 run "$base_commit"
measured 'a dead candidate' down
STUB_SLOW=8899=1000 run "$base_commit"
measured 'a candidate that never serves' down
for dead in 8898 '8898 8899'; do
  STUB_DEAD=$dead run "$base_commit"
  [[ $status -eq 1 ]] || fail "dead on $dead: exit $status"
  [[ -z $(logged '^HARNESS') ]] || fail "dead on $dead still measured"
  only_its_own "dead on $dead"
done
# Starting later than the reference is no regression, on a slow host least of all.
STUB_SLOW='8898=60 8899=120' run "$base_commit"
measured 'a candidate that starts later' up
STUB_SLOW='8898=120 8899=120' run "$base_commit"
[[ $status -eq 1 && -z $(logged '^HARNESS') ]] || fail "two slow gateways: exit $status: $(cat "$tmp/out")"
# Without a reference: the checkout as it is, and one minute for all instances,
# which one that was ready in time does not miss by being asked last.
STUB_SLOW='8899=60 8900=60' overhead --instances 2
measured 'two instances' up 0
[[ $(logged '^GATEWAY .* uncommitted config-uncommitted$' | wc -l) -eq 2 ]] || fail "instances: $(logged '^GATEWAY .*')"
STUB_SLOW='8899=60 8900=100' overhead --instances 2
[[ $status -eq 1 && -z $(logged '^HARNESS') ]] || fail "a late instance: exit $status: $(cat "$tmp/out")"
# One that hangs, deaf to SIGTERM too, does not keep the run from ending.
started=$SECONDS
STUB_HUNG=8899 run "$base_commit"
[[ $status -eq 0 ]] || fail "a hung candidate: exit $status: $(cat "$tmp/out")"
((SECONDS - started < 30)) || fail "a hung candidate held the run for $((SECONDS - started)) s"
only_its_own 'a hung candidate'
# Something else on one of the ports would stop a gateway or answer for it.
for port in 8899 9899 8898 9898; do
  STUB_TAKEN=$port run "$base_commit"
  [[ $status -eq 1 ]] || fail "port $port taken: exit $status"
  grep -q "port $port is taken" "$tmp/out" || fail "port $port taken: $(cat "$tmp/out")"
  [[ ! -s $STUB_LOG ]] || fail "port $port taken, and still did: $(cat "$STUB_LOG")"
done

# Ctrl-C: before it is known whose stack it is, right after a database was
# created, and while measuring.
STUB_INTERRUPT='ps' run "$base_commit"
[[ $status -ne 0 && ! -s $STUB_LOG ]] || fail "Ctrl-C at ps: exit $status: $(cat "$STUB_LOG")"
STUB_INTERRUPT=create run "$base_commit"
[[ $status -eq 130 ]] || fail "Ctrl-C at CREATE: exit $status: $(cat "$tmp/out")"
only_its_own 'Ctrl-C at CREATE' 1
STUB_INTERRUPT=harness run "$base_commit"
[[ $status -eq 130 ]] || fail "Ctrl-C while measuring: exit $status: $(cat "$tmp/out")"
only_its_own 'Ctrl-C while measuring'

echo 'ok: gateway overhead runner'
