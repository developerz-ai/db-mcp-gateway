# shellcheck shell=bash
# bin/lib/ports.sh — port policy for bin/ scripts.
# reserve_ports only PRESERVES an explicitly configured TARGET_DB_PORT (from
# .env or the shell), even when a real listener already holds it. An unset
# port is left unset: callers fall back to their documented default and
# docker-compose.dev.yml publishes that default. This helper never selects,
# reserves or substitutes a port number: changing a persisted port behind the
# user would desync the rendered gateway config from the running stack.

# Validate as bin/lib/port.sh does: no leading zeros, no 0, no port > 65535.
# A configured value is deliberately the caller's own, so a bad one must fail
# before compose starts rather than silently becoming a different port.
__dbmcp_validate_configured_port() {
  local raw=${1-}
  [[ $raw =~ ^[1-9][0-9]{0,4}$ ]] || return 1
  (( raw <= 65535 )) || return 1
  printf '%s\n' "$raw"
}

# reserve_ports
# Validate a configured TARGET_DB_PORT and leave it untouched. A missing or
# empty value stays unset so the caller's default applies. Never re-resolves
# a busy port: an explicitly persisted port is deliberate, including when
# held by a real local listener.
reserve_ports() {
  [[ -n ${TARGET_DB_PORT:-} ]] || return 0
  __dbmcp_validate_configured_port "$TARGET_DB_PORT" >/dev/null || {
    echo "reserve_ports: TARGET_DB_PORT must be a valid port number" >&2
    return 1
  }
}
