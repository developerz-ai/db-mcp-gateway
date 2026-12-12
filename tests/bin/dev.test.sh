#!/usr/bin/env bash
# bin/dev tests (stubbed docker: no real databases or containers).
# Includes real-listener cases: an explicitly persisted TARGET_DB_PORT stays in
# compose even when a local process already holds that port.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
listener_pid=
# Outside $work: `fixture` recreates that directory between cases.
listener_stop=$(mktemp)
rm -f "$listener_stop"
stop_listener() {
  : > "$listener_stop"
  if [[ -n $listener_pid ]]; then
    kill "$listener_pid" 2>/dev/null || true
    wait "$listener_pid" 2>/dev/null || true
    listener_pid=
  fi
}
trap 'stop_listener; rm -f "$listener_stop"; rm -rf "$work"' EXIT

# One fixture for every case: dedicated tools dir, docker stub, and env -i PATH
# so no caller environment or real container can affect the result.
fixture() {
  rm -rf "$work/repo" "$work/tools" "$work/listener.ready" "$work/listener.pid"
  mkdir -p "$work/repo/bin/lib" "$work/repo/config" "$work/tools"
  cp "$root/bin/dev" "$work/repo/bin/dev"
  cp "$root/bin/lib/dotenv.sh" "$work/repo/bin/lib/dotenv.sh"
  cp "$root/bin/lib/ports.sh" "$root/bin/lib/port.sh" "$work/repo/bin/lib/"
  cp -r "$root/config/." "$work/repo/config/"
  cat >"$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'DEVARG %s\n' "$*" >> "$CALLS"
printf 'PORT %s\n' "${TARGET_DB_PORT-unset}" >> "$CALLS"
printf 'DOTENV %s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null | cut -d= -f2 || true)" >> "$CALLS"
exit 0
STUB
  for tool in bash dirname grep sed cat mktemp mv rm cut seq head python3 stat chmod; do
    ln -s "$(command -v "$tool")" "$work/tools/$tool"
  done
  chmod +x "$work/tools/docker"
  ln -sf "$(command -v sleep)" "$work/tools/sleep"
  : > "$work/calls"
}

# Bind a real listener on an ephemeral port; its ready file carries the port.
# The EXIT trap always kills it.
start_listener() {
  # One ready file per listener: reusing a name would make an earlier
  # listener's accept loop exit when a later case starts its own listener.
  local ready=$work/listener.$$.$RANDOM.ready
  rm -f "$listener_stop"
  python3 -c '
import os, socket, sys
ready, stop = sys.argv[1], sys.argv[2]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0)); s.listen(8)
open(ready, "w").write(str(s.getsockname()[1]))
s.settimeout(0.1)
while not os.path.exists(stop):
    try:
        c, _ = s.accept(); c.close()
    except socket.timeout:
        pass
' "$ready" "$listener_stop" >"$work/listener.log" 2>&1 </dev/null &
  # start_listener is called in a command substitution, so its assignments
  # live in a subshell. Publish the PID through a file for the caller.
  printf '%s' "$!" > "$work/listener.pid"
  for _ in $(seq 50); do
    if [[ -s $ready ]]; then break; fi
    sleep 0.1
  done
  [[ -s $ready ]] || { printf 'FAIL: listener never started\n'; exit 1; }
  printf '%s' "$(<"$ready")"
}

run_dev() {
  (cd "$work/repo" && env -i PATH="$work/tools" HOME="$work" CALLS="$work/calls" bin/dev "$@")
}

fails=0
check() {
  local label=$1 want=$2 got=$3
  if [[ $got == *"$want"* ]]; then
    printf 'ok: %s\n' "$label"
  else
    printf 'FAIL: %s: wanted %q in:\n%s\n' "$label" "$want" "$got"
    fails=$((fails + 1))
  fi
}
reject() {
  local label=$1 unwanted=$2 file=$3
  if grep -qF -- "$unwanted" "$file"; then
    printf 'FAIL: %s: unexpected %q\n' "$label" "$unwanted"
    fails=$((fails + 1))
  else
    printf 'ok: %s\n' "$label"
  fi
}

# Default, no .env: compose gets no port, never a placeholder.
fixture
run_dev up >/dev/null 2>&1 || true
log=$(<"$work/calls")
check 'default no .env: calls docker up' 'DEVARG compose -f docker-compose.dev.yml up -d --wait' "$log"
check 'default no .env: docker stub called' 'DEVARG compose -f docker-compose.dev.yml up -d --wait' "$log"
check 'default no .env: .env has no persisted port' 'DOTENV ' "$log"

# Free 5434 reaches compose and stays in .env.
fixture
printf 'TARGET_DB_PORT=5434\n' >"$work/repo/.env"
run_dev up >/dev/null 2>&1 || true
log=$(<"$work/calls")
check 'free 5434 to compose' 'PORT 5434' "$log"
check 'free 5434 in .env' 'DOTENV 5434' "$log"
check 'free 5434 unchanged in .env' 'TARGET_DB_PORT=5434' "$(<"$work/repo/.env")"

# Occupied default resolved to 5435 before dev starts (as bin/setup does):
# bin/dev passes that exact port to compose and never re-resolves it.
fixture
# bin/setup already resolved the busy default to 5435 and persisted it; dev
# must publish exactly that value, with a real listener holding an unrelated
# ephemeral port that a substituted port could collide with.
port=$(start_listener)
listener_pid=$(<"$work/listener.pid")
printf 'TARGET_DB_PORT=5435\n' >"$work/repo/.env"
run_dev up >/dev/null 2>&1 || true
log=$(<"$work/calls")
check 'occupied default moved to 5435 is preserved' 'PORT 5435' "$log"
check 'occupied default 5435 stays in .env' 'DOTENV 5435' "$log"
check 'occupied default 5435 unchanged in .env' 'TARGET_DB_PORT=5435' "$(<"$work/repo/.env")"
reject 'occupied default not substituted' "PORT $((port + 1))" "$work/calls"
# Reap this listener before the next case starts another one: a later
# `fixture` call clears listener_pid, which would leave this one running.
stop_listener

# A persisted port held by our own stack is kept, never churned.
fixture
printf 'TARGET_DB_PORT=5436\n' >"$work/repo/.env"
cat >"$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'DEVARG %s\n' "$*" >> "$CALLS"
printf 'PORT %s\n' "${TARGET_DB_PORT-unset}" >> "$CALLS"
printf 'DOTENV %s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null | cut -d= -f2 || true)" >> "$CALLS"
case "$*" in
  *'ps --status running --services') printf 'target-db\n' ;;
  *'port target-db 5432') printf '0.0.0.0:5436\n' ;;
esac
exit 0
STUB
chmod +x "$work/tools/docker"
run_dev up >/dev/null 2>&1 || true
log=$(<"$work/calls")
check 'own-stack port kept in compose' 'PORT 5436' "$log"
check 'own-stack port kept in .env' 'DOTENV 5436' "$log"
reject 'own-stack port not substituted' 'PORT 5435' "$work/calls"

# Non-up subcommands must never touch port state or rewrite .env.
fixture
printf 'TARGET_DB_PORT=5434\n' >"$work/repo/.env"
for sub in down reset ps 'logs -f gateway' psql; do
  cp "$work/repo/.env" "$work/env_before"
  run_dev $sub >/dev/null 2>&1 || true
  reject "non-up '$sub' does not substitute a port" 'PORT 5435' "$work/calls"
  check "non-up '$sub' forwards the persisted port" 'PORT 5434' "$(<"$work/calls")"
  cmp -s "$work/env_before" "$work/repo/.env" || { printf 'FAIL: non-up %s changed .env\n' "$sub"; fails=$((fails + 1)); }
  : > "$work/calls"
done

# Invalid explicit port fails before compose runs and leaves .env untouched.
fixture
printf 'TARGET_DB_PORT=abc\n' >"$work/repo/.env"
out=$(run_dev up 2>&1) || true
if [[ $out == *'TARGET_DB_PORT must be a valid port number'* ]]; then
  printf 'ok: invalid port aborts\n'
else
  printf 'FAIL: invalid port did not abort: %s\n' "$out"
  fails=$((fails + 1))
fi
[[ ! -s $work/calls ]] || { printf 'FAIL: invalid port called compose\n'; fails=$((fails + 1)); }
check 'invalid port left .env alone' 'TARGET_DB_PORT=abc' "$(<"$work/repo/.env")"

# A failing port resolver aborts before compose, with no silent fallback.
fixture
printf 'TARGET_DB_PORT=5434\n' >"$work/repo/.env"
cat >>"$work/repo/bin/lib/ports.sh" <<'PORTS'
reserve_ports() { echo 'resolver failed' >&2; return 1; }
PORTS
out=$(run_dev up 2>&1) || true
if [[ $out == *'resolver failed'* ]]; then
  printf 'ok: failed resolution aborts\n'
else
  printf 'FAIL: failed resolution did not abort: %s\n' "$out"
  fails=$((fails + 1))
fi
[[ ! -s $work/calls ]] || { printf 'FAIL: failed resolution called compose\n'; fails=$((fails + 1)); }

# Real local listener on the persisted port, exercised through env -i PATH with
# a dedicated tools dir: bin/dev up passes that exact port to the compose stub.
fixture
port=$(start_listener)
listener_pid=$(<"$work/listener.pid")
printf 'OTHER_KEY=keep-me\nTARGET_DB_PORT=%s\n' "$port" >"$work/repo/.env"
cp "$work/repo/.env" "$work/env_before"
python3 -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1).close()' "$port" >/dev/null 2>&1 \
  || { printf 'FAIL: persisted port is not held by the listener\n'; fails=$((fails + 1)); }
if ! run_dev up >/dev/null 2>&1; then
  printf 'FAIL: bin/dev up failed with a busy persisted port\n'
  fails=$((fails + 1))
fi
if kill -0 "$listener_pid" 2>/dev/null; then
  printf 'ok: real listener: listener alive after bin/dev up\n'
else
  printf 'FAIL: listener died during bin/dev up\n'
  fails=$((fails + 1))
fi
python3 -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=1).close()' "$port" >/dev/null 2>&1 \
  || { printf 'FAIL: bin/dev up released or stole the busy persisted port\n'; fails=$((fails + 1)); }
kill -0 "$listener_pid" 2>/dev/null \
  || { printf 'FAIL: listener was replaced during bin/dev up\n'; fails=$((fails + 1)); }
log=$(<"$work/calls")
# The stub records one PORT line per docker call; every call must carry the
# exact persisted port. A substitute anywhere in the log fails this case.
check 'real listener: compose receives persisted port' "PORT $port" "$log"
reject 'real listener: no substituted port in compose calls' 'PORT 5437' "$work/calls"
reject 'real listener: port not substituted' "PORT $((port + 1))" "$work/calls"
other_ports=$(grep '^PORT ' "$work/calls" | grep -vxF "PORT $port" || true)
if [[ -n $other_ports ]]; then
  printf 'FAIL: real listener: compose saw another port: %s\n' "$other_ports"
  fails=$((fails + 1))
else
  printf 'ok: real listener: every compose call carries the persisted port\n'
fi
check 'real listener: compose up invoked' 'DEVARG compose -f docker-compose.dev.yml up -d --wait' "$log"
cmp -s "$work/env_before" "$work/repo/.env" || { printf 'FAIL: real listener: .env changed\n'; fails=$((fails + 1)); }
stop_listener

if (( fails )); then
  printf '%d failed\n' "$fails"
  exit 1
fi
printf 'ok: bin/dev\n'
