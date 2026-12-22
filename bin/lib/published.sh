# shellcheck shell=bash
# bin/lib/published.sh: a container that exists keeps the ports it was started
# with, whatever *_PORT the shell or .env says now, and the tests dial those.

# require_published [service...]
# Exit 75 unless each service `compose` (the caller's array) starts, or each one
# named, is published where this environment asks for it.
require_published() {
  local asked running service port inside wrong=''
  # shellcheck disable=SC2154 # `compose` is the caller's
  asked=$("${compose[@]}" config "$@" | awk '
    /^  [^ ]+:$/ { service = substr($1, 1, length($1) - 1) }
    $1 == "target:" { inside = $2 }
    $1 == "published:" { gsub(/"/, "", $2); print service, $2, inside }')
  running=$("${compose[@]}" ps --format '{{.Service}} {{.Ports}}')
  while read -r service port inside; do
    [[ -z $service ]] || grep -qE "^$service .*:$port->$inside/" <<<"$running" || wrong+=" $service:$port"
  done <<<"$asked"
  [[ -z $wrong ]] && return
  echo "Required prerequisite unavailable: not published where this environment asks for it:$wrong" >&2
  echo 'Set its *_PORT (shell, .env) to the port `bin/dev ps` shows, or move it with `bin/dev up`, which replaces the container' >&2
  exit 75
}
