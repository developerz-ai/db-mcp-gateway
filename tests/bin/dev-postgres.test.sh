#!/usr/bin/env bash
# docker-compose.dev.yml's Postgres servers on new volumes (needs Docker),
# whatever the database and its owner are called: the owner is the only login,
# only a public default password gets the cheap hash, and no volume's password
# changes. And bin/lib/published.sh against real containers.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

export COMPOSE_PROJECT_NAME=dbmcp-postgres-test-$$ STATE_DB_PORT=0 TARGET_DB_PORT=0 \
  TARGET_DB_NAME=AppDb TARGET_DB_USER='App Owner' TARGET_DB_PASSWORD="it's"
unset STATE_DB_USER STATE_DB_NAME
export STATE_DB_PASSWORD=gateway-dev-only
compose=(docker compose -f docker-compose.dev.yml)
trap '"${compose[@]}" down -v >/dev/null 2>&1 || true' EXIT
up() {
  "${compose[@]}" up -d --wait "$@" state-db target-db >/dev/null 2>&1 \
    || { "${compose[@]}" logs >&2; fail 'the servers did not come up'; }
}
up

sql() { # sql <service> <query>, as the owner
  "${compose[@]}" exec -T "$1" sh -c 'exec psql -qXAt -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$2"
}
for service in state-db target-db; do
  [[ $(sql "$service" 'SELECT count(*) FROM pg_roles WHERE rolcanlogin') == 1 ]] || fail "$service: a login besides the owner's"
done
iterations='SELECT split_part(split_part(rolpassword, chr(36), 2), chr(58), 1) FROM pg_authid WHERE rolname = CURRENT_USER'
[[ $(sql state-db "$iterations") == 1 ]] || fail "the public default password's hash is not cheap"
[[ $(sql target-db "$iterations") == 4096 ]] || fail "a password of the developer's own got the cheap hash"

kept=$TARGET_DB_PASSWORD
TARGET_DB_PASSWORD=another up
# Over TCP, where the server asks for the password: the image trusts loopback.
PGPASSWORD=$kept "${compose[@]}" exec -T -e PGPASSWORD target-db \
  sh -c 'exec psql -qXAt -h "$(hostname -i)" -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT 1"' >/dev/null \
  || fail 'starting with another password changed the login of the volume'

# shellcheck source=bin/lib/published.sh
. bin/lib/published.sh
port() { local at; at=$("${compose[@]}" port "$1" 5432); echo "${at##*:}"; }
STATE_DB_PORT=$(port state-db) TARGET_DB_PORT=$(port target-db)
out=$( (require_published state-db target-db) 2>&1) || fail "the right ports are refused: $out"
published=$TARGET_DB_PORT TARGET_DB_PORT=1
up --no-recreate
rc=0; out=$( (require_published state-db target-db) 2>&1) || rc=$?
[[ $rc == 75 && $out == *' asks for it: target-db:1'$'\n'* && $(port target-db) == "$published" ]] \
  || fail "target-db is on $published, not 1, rc=$rc: $out"

echo 'ok: the Postgres servers of the dev stack'
