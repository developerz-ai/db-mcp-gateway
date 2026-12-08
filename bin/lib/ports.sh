# shellcheck shell=bash
# Sourced from the repo root by bin/ scripts that start the dev stack. A
# default port can already be taken by another checkout, a local service or
# a test harness. Moving to the next free localhost port keeps compose from
# losing the race to bind it; docker-compose.dev.yml publishes every port
# from the *_PORT variables exported here.
#
#   find_free_port <start>   print the first free port at or above start
#   reserve_ports            export all seven stack ports, moving busy ones
#
# An exported *_PORT is the caller's pinned choice: even a busy one is kept
# (normally a running container already publishes it). Unset, empty or
# non-exported values (read from .env) and the built-in defaults are starting
# points: a busy one moves to the next free port. A value that collides with
# another claimed port moves regardless of where it came from.
#
#   persist_env_ports       upsert the chosen ports into the gitignored .env
#                           (unrelated keys are preserved)

# Bash opens /dev/tcp itself, so probing needs no external tool. A successful
# open means a process is already listening on that localhost port.
port_is_free() {
  local port=$1
  [[ $port =~ ^[0-9]+$ ]] || return 2
  (( port >= 1 && port <= 65535 )) || return 2
  ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null
}

find_free_port() {
  local start=$1 port
  [[ $start =~ ^[0-9]+$ ]] || return 2
  (( start >= 1 && start <= 65535 )) || return 2
  for (( port = start; port <= 65535; port++ )); do
    if port_is_free "$port"; then
      printf '%s\n' "$port"
      return 0
    fi
  done
  printf 'ports: no free port from %s onward\n' "$start" >&2
  return 1
}

reserve_ports() {
  local -a names=(
    STATE_DB_PORT TARGET_DB_PORT PERMISSIONS_MYSQL_PORT TARGET_MONGO_PORT
    TARGET_REDIS_PORT TARGET_DRAGONFLY_PORT TARGET_YB_PORT
  )
  local -a defaults=(5433 5434 3307 27018 6380 6381 5435)
  local -a labels=(
    state-db target-db permissions-mysql target-mongo
    target-redis target-dragonfly target-yugabyte
  )
  local index name requested candidate pinned declaration claimed=' '
  for index in "${!names[@]}"; do
    name=${names[index]}
    requested=${!name-${defaults[index]}}
    # An empty configured value means "pick one", same as an unset value.
    [[ -n $requested ]] || requested=${defaults[index]}
    # Only an exported value is a caller's pin. An unexported one came from
    # .env (or a bare shell assignment) and may move when it is busy.
    # declare -p aborts under set -u for unset names; guard with [[ -v ]].
    if [[ -v $name ]] && declaration=$(declare -p "$name" 2>/dev/null) &&
       [[ $declaration == 'declare -x '* ]]; then
      pinned=$requested
    else
      pinned=''
    fi
    [[ $requested =~ ^[0-9]+$ ]] || {
      printf 'ports: %s must be a port number, got %s\n' \
        "$name" "$requested" >&2
      return 2
    }
    (( requested >= 1 && requested <= 65535 )) || {
      printf 'ports: %s out of range: %s\n' "$name" "$requested" >&2
      return 2
    }
    # A fallback can land on another service's default, so reject every port
    # already claimed in this call. claimed is space-padded for safe substring
    # matching and holds only numeric ports.
    candidate=$requested
    # A pinned busy port stays: a container already publishes it, so moving
    # would recreate the stack under a different host port. A collision within
    # this call is never tolerable, pin or no pin.
    if [[ $candidate == "$pinned" ]]; then
      while [[ $claimed == *" $candidate "* ]]; do
        candidate=$(( candidate + 1 ))
        if (( candidate > 65535 )); then
          printf 'ports: no port left for %s\n' "${labels[index]}" >&2
          return 1
        fi
        candidate=$(find_free_port "$candidate") || return 1
      done
    else
      while ! port_is_free "$candidate" ||
            [[ $claimed == *" $candidate "* ]]; do
        # A claimed port can be free to the OS, so skip it explicitly before
        # asking for the next one the OS sees as unused.
        candidate=$(( candidate + 1 ))
        if (( candidate > 65535 )); then
          printf 'ports: no port left for %s\n' "${labels[index]}" >&2
          return 1
        fi
        candidate=$(find_free_port "$candidate") || return 1
      done
    fi
    if [[ $candidate != "$requested" ]]; then
      printf 'ports: %s port %s busy, using %s\n' \
        "${labels[index]}" "$requested" "$candidate" >&2
    fi
    claimed+="$candidate "
    export "$name=$candidate"
  done
}

# Write the selected ports to .env so later scripts and the Rust fixtures see
# them. Only these seven keys are touched; quoted values, comments and every
# other line survive. Temporary file plus rename keeps a partial write from
# replacing .env; the file holds no credentials, but its mode stays private.
persist_env_ports() {
  local -a names=(
    STATE_DB_PORT TARGET_DB_PORT PERMISSIONS_MYSQL_PORT TARGET_MONGO_PORT
    TARGET_REDIS_PORT TARGET_DRAGONFLY_PORT TARGET_YB_PORT
  )
  local name value line key tmp
  local -a kept=()
  [[ -r .env ]] || : > .env
  while IFS= read -r line || [[ -n $line ]]; do
    key=${line%%=*}
    key=${key#export }
    for name in "${names[@]}"; do
      [[ $key == "$name" ]] && continue 2
    done
    kept+=("$line")
  done < .env
  tmp=$(mktemp .env.XXXXXX)
  {
    printf '%s\n' "${kept[@]}"
    for name in "${names[@]}"; do
      value=${!name-}
      printf '%s=%s\n' "$name" "$value"
    done
  } > "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" .env
}
