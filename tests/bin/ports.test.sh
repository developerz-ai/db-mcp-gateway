#!/usr/bin/env bash
# Isolated tests for bin/lib/ports.sh: no Docker or dev stack is touched.
# Loopback listeners stand in for occupied ports; every port handed out is
# probed before use, so a stray local service cannot make the test pass.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'kill "${listener_pids[@]:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
listener_pids=()

# listen <port>: hold a real listener on 127.0.0.1 until the test ends.
listen() {
  local port=$1 i
  if port_is_free "$port"; then
    python3 - "$port" >>"$work/listeners" 2>>"$work/listener-errors" <<'PY' &
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1])))
s.listen(5)
import time
time.sleep(30)
PY
    listener_pids+=($!)
    for ((i = 0; i < 100; i++)); do
      port_is_free "$port" || return 0
      sleep 0.02
    done
    fail "could not bind a listener on $port: $(<"$work/listener-errors")"
  fi
}

# shellcheck source=bin/lib/ports.sh
# shellcheck disable=SC1091
. bin/lib/ports.sh

# find_free_port: starts at the given port and returns an unused one.
free_port=$(find_free_port 46000) || fail 'find_free_port failed on a free port'
[[ $free_port =~ ^[0-9]+$ ]] || fail "find_free_port returned '$free_port'"
(( free_port >= 46000 && free_port <= 47000 )) || fail "find_free_port out of range: $free_port"
port_is_free "$free_port" || fail "find_free_port returned busy port $free_port"

listen 46010
[[ $(find_free_port 46010) == 46011 ]] || fail 'find_free_port did not skip an occupied port'

# reserve_ports: all seven compose ports are exported, even with defaults busy.
names=(STATE_DB_PORT TARGET_DB_PORT PERMISSIONS_MYSQL_PORT TARGET_MONGO_PORT
       TARGET_REDIS_PORT TARGET_DRAGONFLY_PORT TARGET_YB_PORT)
defaults=(5433 5434 3307 27018 6380 6381 5435)
for port in "${defaults[@]}"; do listen "$port"; done

unset "${names[@]}"
probe='set -euo pipefail; . "$LIB"; reserve_ports; for v in $NAMES; do printf "%s=%s\n" "$v" "$(printenv "$v")"; done'
# reserve_ports reads unset names as well as set ones; -u must not abort.
out=$(env -i PATH="$PATH" LIB="$PWD/bin/lib/ports.sh" \
  NAMES="${names[*]}" bash -c "$probe" 2>"$work/errors") || fail "reserve_ports failed with unset ports: $(<"$work/errors")"

mapfile -t reserved <<<"$out"
[[ ${#reserved[@]} == ${#names[@]} ]] || fail "expected 7 ports, got ${#reserved[@]}: $out"
declare -A chosen=()
for i in "${!names[@]}"; do
  name=${names[i]}
  [[ ${reserved[i]} == "$name="* ]] || fail "missing or out-of-order $name: ${reserved[i]}"
  port=${reserved[i]#*=}
  [[ $port =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 )) \
    || fail "invalid $port for $name"
  port_is_free "$port" || fail "$name reserved busy port $port"
  [[ $port != "${defaults[i]}" ]] || fail "$name kept the occupied default $port"
  [[ -z ${chosen[$port]+yes} ]] || fail "port $port assigned to two services: $out"
  chosen[$port]=yes
done

# An explicit free port is the caller's choice, even when the default is busy.
explicit=$(find_free_port 46020) || fail 'no free port for the explicit-port check'
out=$(env -i PATH="$PATH" LIB="$PWD/bin/lib/ports.sh" EXPLICIT_PORT="$explicit" \
  NAMES="${names[*]}" bash -c '
    set -euo pipefail
    export TARGET_DB_PORT=$EXPLICIT_PORT
    . "$LIB"
    reserve_ports
    printf "%s\n" "$TARGET_DB_PORT"
  ' 2>"$work/errors") || fail "explicit port failed: $(<"$work/errors")"
[[ $out == "$explicit" ]] || fail "explicit free port $explicit was replaced: $out"

# An exported busy port is the caller's pin: a container already publishes it,
# so reserve_ports must keep it instead of moving to the next free one.
pinned=$(find_free_port 46030) || fail 'no free port for the pinned-port check'
listen "$pinned"
out=$(env -i PATH="$PATH" LIB="$PWD/bin/lib/ports.sh" PINNED_PORT="$pinned" \
  NAMES="${names[*]}" bash -c '
    set -euo pipefail
    export TARGET_DB_PORT=$PINNED_PORT
    . "$LIB"
    reserve_ports
    printf "%s\n" "$TARGET_DB_PORT"
  ' 2>"$work/errors") || fail "pinned port failed: $(<"$work/errors")"
[[ $out == "$pinned" ]] || fail "exported busy port $pinned was replaced: $out"

# A busy unexported value (read from .env by the caller) is only a starting
# point: it must move, unlike an exported pin.
movable=$(find_free_port 46040) || fail 'no free port for the unexported-busy check'
listen "$movable"
out=$(env -i PATH="$PATH" LIB="$PWD/bin/lib/ports.sh" MOVABLE_PORT="$movable" \
  NAMES="${names[*]}" bash -c '
    set -euo pipefail
    TARGET_DB_PORT=$MOVABLE_PORT # deliberately not exported
    . "$LIB"
    reserve_ports
    printf "%s\n" "$TARGET_DB_PORT"
  ' 2>"$work/errors") || fail "unexported busy port failed: $(<"$work/errors")"
[[ $out != "$movable" ]] || fail "unexported busy port $movable was kept"
port_is_free "$out" || fail "unexported busy port moved to occupied $out"

# A pin that collides with a port claimed by an earlier service must move: two
# compose services cannot publish the same host port.
claim=$(find_free_port 46050) || fail 'no free port for the claimed-port check'
out=$(env -i PATH="$PATH" LIB="$PWD/bin/lib/ports.sh" CLAIM_PORT="$claim" \
  NAMES="${names[*]}" bash -c '
    set -euo pipefail
    export STATE_DB_PORT=$CLAIM_PORT TARGET_DB_PORT=$CLAIM_PORT
    . "$LIB"
    reserve_ports
    printf "%s %s\n" "$STATE_DB_PORT" "$TARGET_DB_PORT"
  ' 2>"$work/errors") || fail "claimed collision failed: $(<"$work/errors")"
read -r claim_state claim_target <<<"$out"
[[ $claim_state == "$claim" ]] || fail "first pin lost its claimed port: $out"
[[ $claim_target != "$claim" ]] || fail "second pin kept a claimed port: $out"
port_is_free "$claim_target" || fail "claimed collision moved to busy $claim_target"

# persist_env_ports: upsert the seven ports into .env, preserve unrelated keys
# (including comments and quoted values), and never touch the repository's.
repo_env=$PWD/.env
repo_checksum=$(cksum < "$repo_env" 2>/dev/null || true)
lib_path=$PWD/bin/lib/ports.sh
persist_dir=$(mktemp -d)
persist_env_values=(46001 46002 46003 46004 46005 46006 46007)
(
  cd "$persist_dir"
  cat > .env <<'ENV'
# local comment
UNRELATED_KEY=keep-me
QUOTED_VALUE="keep me too"
TARGET_DB_PORT=1234
ENV
  for i in "${!names[@]}"; do
    export "${names[i]}=${persist_env_values[i]}"
  done
  . "$lib_path"
  persist_env_ports
) || fail 'persist_env_ports failed'
for i in "${!names[@]}"; do
  grep -qxF "${names[i]}=${persist_env_values[i]}" "$persist_dir/.env" \
    || fail "persist_env_ports missed ${names[i]}"
done
[[ $(grep -c '^TARGET_DB_PORT=' "$persist_dir/.env") == 1 ]] \
  || fail 'persist_env_ports did not replace the old port'
grep -qxF '# local comment' "$persist_dir/.env" || fail 'persist_env_ports dropped a comment'
grep -qxF 'UNRELATED_KEY=keep-me' "$persist_dir/.env" || fail 'persist_env_ports dropped an unrelated key'
grep -qxF 'QUOTED_VALUE="keep me too"' "$persist_dir/.env" \
  || fail 'persist_env_ports changed a quoted value'
# Only the seven ports and their values may appear: no caller's environment
# values or unrelated variables may leak into the persisted file.
# Three preserved lines plus the seven port lines.
[[ $(wc -l < "$persist_dir/.env") == $(( ${#names[@]} + 3 )) ]] \
  || fail 'persist_env_ports wrote unexpected lines'
mapfile -t persisted_keys < <(tail -n "${#names[@]}" "$persist_dir/.env" | cut -d= -f1)
[[ ${persisted_keys[*]} == "${names[*]}" ]] \
  || fail 'persist_env_ports wrote the ports out of order'
for leaked in LIB NAMES MOVABLE_PORT CLAIM_PORT PINNED_PORT EXPLICIT_PORT; do
  ! grep -q "^$leaked=" "$persist_dir/.env" || fail "persist_env_ports leaked $leaked"
done
[[ $(stat -c %a "$persist_dir/.env") == 600 ]] || fail '.env is not 0600'
[[ $(cksum < "$repo_env" 2>/dev/null || true) == "$repo_checksum" ]] \
  || fail 'persist_env_ports touched the repository .env'
rm -rf "$persist_dir"

echo 'ok: bin/lib/ports.sh'
