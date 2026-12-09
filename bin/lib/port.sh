#!/usr/bin/env bash
# Port availability and atomic .env persistence for the dev stack.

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

find_free_port() {
  local port status
  port=$(__dbmcp_validate_port "${1-}") || return 1
  while :; do
    status=0
    check_port_available "$port" || status=$?
    case $status in
      0) printf '%s\n' "$port"; return 0 ;;
      1) port=$(__dbmcp_validate_port "$((port + 1))") || return 1 ;;
      *) return "$status" ;;
    esac
  done
}

__dbmcp_persisted_port() {
  [[ ! -L .env ]] || { echo 'refusing symlinked .env' >&2; return 1; }
  [[ -e .env ]] || return 0
  local line contents value='' found=0
  contents=$(cat .env) || return 1
  while IFS= read -r line; do
    if [[ $line == TARGET_DB_PORT=* ]]; then
      (( found == 0 )) || return 0
      found=1
      value=$(__dbmcp_validate_port "${line#TARGET_DB_PORT=}") || return 0
    fi
  done <<< "$contents"
  [[ -z $value ]] || printf '%s\n' "$value"
}

__dbmcp_write_env_port() {
  local port=$1 env_tmp env_mode='' line found=0
  [[ ! -L .env ]] || { echo 'refusing symlinked .env' >&2; return 1; }
  env_tmp=$(mktemp ".env.tmp.XXXXXX") || return 1
  if [[ -e .env ]]; then
    env_mode=$(stat -c %a .env 2>/dev/null || stat -f %A .env 2>/dev/null) || { rm -f "$env_tmp"; return 1; }
    # Read the entire file first: a failed open or read must never replace it.
    local contents
    contents=$(cat .env) || { rm -f "$env_tmp"; return 1; }
    while IFS= read -r line; do
      if [[ $line == TARGET_DB_PORT=* ]]; then
        if (( ! found )); then
          printf 'TARGET_DB_PORT=%s\n' "$port" >> "$env_tmp" || { rm -f "$env_tmp"; return 1; }
        fi
        found=1
      elif [[ -n $line || -n $contents ]]; then
        printf '%s\n' "$line" >> "$env_tmp" || { rm -f "$env_tmp"; return 1; }
      fi
    done <<< "$contents"
  fi
  if (( ! found )); then
    printf 'TARGET_DB_PORT=%s\n' "$port" >> "$env_tmp" || { rm -f "$env_tmp"; return 1; }
  fi
  if [[ -n $env_mode ]]; then
    chmod "$env_mode" "$env_tmp" || { rm -f "$env_tmp"; return 1; }
  fi
  mv -f "$env_tmp" .env || { rm -f "$env_tmp"; return 1; }
}

reserve_ports() {
  local requested persisted candidate running published status
  requested=$(__dbmcp_validate_port "${TARGET_DB_PORT:-5434}") || return 1
  persisted=$(__dbmcp_persisted_port) || return 1
  running=$(docker compose -f docker-compose.dev.yml ps --status running --services) || return 1
  if grep -qx 'target-db' <<< "$running"; then
    published=$(docker compose -f docker-compose.dev.yml port target-db 5432) || return 1
    published=${published%%$'\n'*}
    published=${published##*:}
    candidate=$(__dbmcp_validate_port "$published") || return 1
    echo "  keeping target-db port $candidate (held by the running dev stack)" >&2
  else
    candidate=$requested
    status=0
    check_port_available "$candidate" || status=$?
    case $status in
      0) ;;
      1) echo "  port $candidate occupied, finding alternative..." >&2
         candidate=$(find_free_port "$((candidate + 1))") || return 1
         echo "  using port $candidate" >&2 ;;
      *) return "$status" ;;
    esac
  fi
  if [[ $candidate != "$persisted" ]]; then
    __dbmcp_write_env_port "$candidate" || return 1
  fi
  export TARGET_DB_PORT="$candidate"
}
