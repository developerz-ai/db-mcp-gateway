#!/usr/bin/env bash
# Port availability helpers for bin/setup, bin/dev, bin/run.
# check_port_available: 0 when the port has no listener, 1 when occupied or
# invalid. find_free_port: echoes the first available port at or above its
# argument. reserve_ports: resolves TARGET_DB_PORT, persists it to .env and
# exports it. All three fail closed: invalid input or an I/O error returns
# non-zero, with no fallback to an unproven port.

# Canonical decimal port in 1..65535. Leading zeros are rejected: bash reads
# them as octal and compose would publish a different port than we rendered.
__dbmcp_validate_port() {
  local raw=${1-}
  [[ $raw =~ ^(0|[1-9][0-9]{0,4})$ ]] || return 1
  (( raw > 0 && raw <= 65535 )) || return 1
  printf '%s\n' "$raw"
}

# A successful TCP connect means somebody listens on 127.0.0.1 or 0.0.0.0
# (how Docker publishes ports). The contract is the inverse of the connect.
check_port_available() {
  local port
  port=$(__dbmcp_validate_port "${1-}") || return 1
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    return 1
  fi
  return 0
}

find_free_port() {
  local port next
  port=$(__dbmcp_validate_port "${1-}") || return 1
  while ! check_port_available "$port"; do
    next=$(__dbmcp_validate_port "$((port + 1))") || return 1
    port=$next
  done
  printf '%s\n' "$port"
}

# Echo a valid port from .env, or nothing when absent/stale. Kept separate so
# reserve_ports can tell "we chose this earlier" from an arbitrary shell value.
__dbmcp_persisted_port() {
  [[ -f .env ]] || return 0
  local line
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line == TARGET_DB_PORT=* ]]; then
      __dbmcp_validate_port "${line#TARGET_DB_PORT=}" || return 0
      return 0
    fi
  done < .env
  return 0
}

# Atomic rewrite: same directory, same mode, every other key untouched.
__dbmcp_write_env_port() {
  local port=$1 env_tmp env_mode=
  env_tmp=$(mktemp ".env.tmp.XXXXXX") || return 1
  if [[ -f .env ]]; then
    env_mode=$(stat -c %a .env 2>/dev/null || stat -f %A .env 2>/dev/null) || env_mode=
    if ! {
      while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == TARGET_DB_PORT=* ]]; then
          printf 'TARGET_DB_PORT=%s\n' "$port"
        else
          printf '%s\n' "$line"
        fi
      done < .env
      grep -q '^TARGET_DB_PORT=' .env || printf 'TARGET_DB_PORT=%s\n' "$port"
    } > "$env_tmp"; then
      rm -f "$env_tmp"
      return 1
    fi
    if [[ -n $env_mode ]] && ! chmod "$env_mode" "$env_tmp"; then
      rm -f "$env_tmp"
      return 1
    fi
  elif ! printf 'TARGET_DB_PORT=%s\n' "$port" > "$env_tmp"; then
    rm -f "$env_tmp"
    return 1
  fi
  if ! mv -f "$env_tmp" .env; then
    rm -f "$env_tmp"
    return 1
  fi
}

# Resolve the target-db port once, for every consumer: compose interpolates
# .env, bin/test loads it via dotenv.sh, and bin/run renders the same value
# into config/dev.yaml. A port already in .env that still has a listener is
# our running stack's published port, so keep it even when the default is
# now free; re-picking it would change the published port under a live stack
# and desync the rendered config. Only the requested default with a foreign
# listener triggers a move. A stale persisted port (no listener) is rewritten
# to the requested value.
reserve_ports() {
  local requested persisted candidate
  requested=$(__dbmcp_validate_port "${TARGET_DB_PORT:-5434}") || return 1
  persisted=$(__dbmcp_persisted_port) || return 1

  if [[ -n $persisted && $persisted != "$requested" ]] && ! check_port_available "$persisted"; then
    echo "  keeping persisted target-db port $persisted (held by the running dev stack)" >&2
    export TARGET_DB_PORT="$persisted"
    return 0
  fi

  candidate=$requested
  if ! check_port_available "$candidate"; then
    echo "  port $candidate occupied, finding alternative..." >&2
    candidate=$(find_free_port "$((candidate + 1))") || return 1
    echo "  using port $candidate" >&2
  fi

  if [[ $candidate != "$persisted" ]]; then
    __dbmcp_write_env_port "$candidate" || return 1
  fi
  export TARGET_DB_PORT="$candidate"
}
