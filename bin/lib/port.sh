#!/usr/bin/env bash
# Port availability and atomic .env persistence for the dev stack. Sourced by
# bin/setup only: every other script keeps the ports .env names.

# The services bin/setup starts: compose service, container port, the .env
# variable docker-compose.dev.yml reads its host port from, that file's default,
# and the URL the tests or bin/run read before that variable.
DBMCP_STACK_PORTS='state-db 5432 STATE_DB_PORT 5433 STATE_DB_URL
target-db 5432 TARGET_DB_PORT 5434 TARGET_DB_URL
permissions-mysql 3306 PERMISSIONS_MYSQL_PORT 3307 PERMISSIONS_DB_DSN
target-mongo 27017 TARGET_MONGO_PORT 27018
target-redis 6379 TARGET_REDIS_PORT 6380
target-dragonfly 6379 TARGET_DRAGONFLY_PORT 6381'
# Defaults of the opt-in profiles (target-yugabyte, target-k3s): never handed out.
DBMCP_PROFILE_PORTS='5435 6444'

__dbmcp_validate_port() {
  local raw=${1-}
  [[ $raw =~ ^(0|[1-9][0-9]{0,4})$ ]] || return 1
  (( raw > 0 && raw <= 65535 )) || return 1
  printf '%s\n' "$raw"
}

# Bind the wildcard address Docker publishes, not just loopback. Status 1 is
# occupied; status 2 is an unexpected probe failure and must abort scanning.
check_port_available() {
  local port status=0
  port=$(__dbmcp_validate_port "${1-}") || return 2
  python3 - "$port" <<'PY' || status=$?
import errno, socket, sys
for family, address in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((address, int(sys.argv[1])))
    except OSError as e:
        if family == socket.AF_INET6 and e.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
            continue
        if e.errno == errno.EADDRINUSE:
            sys.exit(10)
        print('port probe failed: ' + str(e), file=sys.stderr)
        sys.exit(2)
PY
  case $status in
    0) return 0 ;;
    10) return 1 ;;
    *) return 2 ;;
  esac
}

# The first free port from $1 up that no other service is meant to get ($2: a
# space-separated list).
find_free_port() {
  local port status
  port=$(__dbmcp_validate_port "${1-}") || return 1
  while :; do
    status=1
    if [[ " ${2-} " != *" $port "* ]]; then
      status=0
      check_port_available "$port" || status=$?
    fi
    case $status in
      0) printf '%s\n' "$port"; return 0 ;;
      1) port=$(__dbmcp_validate_port "$((port + 1))") || return 1 ;;
      *) return "$status" ;;
    esac
  done
}

# The port .env sets for variable $1; nothing when unset or not a port.
__dbmcp_persisted_port() {
  [[ ! -L .env ]] || { echo 'refusing symlinked .env' >&2; return 1; }
  [[ -e .env ]] || return 0
  local line contents value='' found=0
  contents=$(cat .env) || return 1
  while IFS= read -r line; do
    if [[ $line == "$1="* ]]; then
      (( found == 0 )) || return 0
      found=1
      value=$(__dbmcp_validate_port "${line#"$1="}") || return 0
    fi
  done <<< "$contents"
  [[ -z $value ]] || printf '%s\n' "$value"
}

# Set variable $1 to $2 in .env. A URL in variable $4 that names this host at the
# service's previous port $3 moves with it. The port ends the URL's authority: in
# `localhost:5434@db.example` it would be a password.
__dbmcp_write_env_port() {
  local name=$1 port=$2 previous=$3 url=$4 env_tmp env_mode='' line found=0
  [[ ! -L .env ]] || { echo 'refusing symlinked .env' >&2; return 1; }
  env_tmp=$(mktemp ".env.tmp.XXXXXX") || return 1
  if [[ -e .env ]]; then
    env_mode=$(stat -c %a .env 2>/dev/null || stat -f %A .env 2>/dev/null) || { rm -f "$env_tmp"; return 1; }
    # Read the entire file first: a failed open or read must never replace it.
    local contents
    contents=$(cat .env) || { rm -f "$env_tmp"; return 1; }
    while IFS= read -r line; do
      if [[ $line == "$name="* ]]; then
        (( ! found )) || continue
        line=$name=$port
        found=1
      elif [[ -n $url && $line =~ ^($url=[\"\']?[a-z]+://([^/?#]*@)?(localhost|127\.0\.0\.1|\[::1]):)$previous([/?#\"\'[:space:]].*)?$ ]]; then
        line=${BASH_REMATCH[1]}$port${BASH_REMATCH[4]}
      fi
      if [[ -n $line || -n $contents ]]; then
        printf '%s\n' "$line" >> "$env_tmp" || { rm -f "$env_tmp"; return 1; }
      fi
    done <<< "$contents"
  fi
  if (( ! found )); then
    printf '%s=%s\n' "$name" "$port" >> "$env_tmp" || { rm -f "$env_tmp"; return 1; }
  fi
  if [[ -n $env_mode ]]; then
    chmod "$env_mode" "$env_tmp" || { rm -f "$env_tmp"; return 1; }
  fi
  mv -f "$env_tmp" .env || { rm -f "$env_tmp"; return 1; }
}

# Settle one host port per service of the default stack, export it and persist
# it to .env, where compose, the bin/ scripts and the tests read it. A running
# service keeps its published port; a configured one (shell, then .env) is kept
# while it is free; a busy one moves to the next free port. No listener is
# stopped and no container recreated.
reserve_ports() {
  local compose=(docker compose -f "${DBMCP_COMPOSE_FILE:-docker-compose.dev.yml}")
  local running service inner name default url persisted wanted port status
  # Space-separated, with a space at both ends. `assigned`: settled below, though
  # nothing listens there until compose starts.
  local reserved=" $DBMCP_PROFILE_PORTS " assigned=' '
  running=$("${compose[@]}" ps --status running --services) || return 1
  while read -r service inner name default url; do
    [[ -z ${!name:-} ]] || __dbmcp_validate_port "${!name}" >/dev/null || {
      echo "  $name is not a port number" >&2
      return 1
    }
    persisted=$(__dbmcp_persisted_port "$name") || return 1
    reserved+="$default $persisted "
  done <<< "$DBMCP_STACK_PORTS"
  # fd 3: docker must not eat the list from stdin.
  while read -r service inner name default url <&3; do
    persisted=$(__dbmcp_persisted_port "$name") || return 1
    wanted=${!name:-${persisted:-$default}}
    if grep -qx "$service" <<< "$running"; then
      port=$("${compose[@]}" port "$service" "$inner") || return 1
      port=${port%%$'\n'*}
      port=$(__dbmcp_validate_port "${port##*:}") || return 1
      [[ $port == "$default" ]] || echo "  keeping $service port $port (held by the running dev stack)" >&2
    else
      port=$wanted
      status=1
      if [[ $assigned != *" $port "* ]]; then
        status=0
        check_port_available "$port" || status=$?
      fi
      case $status in
        0) ;;
        1) echo "  $service: port $port occupied, finding alternative..." >&2
           port=$(find_free_port "$default" "${reserved/" $default "/ }$assigned") || return 1
           echo "  $service: using port $port ($name in .env)" >&2 ;;
        *) return "$status" ;;
      esac
    fi
    assigned+="$port "
    if [[ $port != "$persisted" ]]; then
      __dbmcp_write_env_port "$name" "$port" "${persisted:-$default}" "$url" || return 1
    fi
    export "$name=$port"
  done 3<<< "$DBMCP_STACK_PORTS"
}
