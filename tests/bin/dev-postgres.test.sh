#!/usr/bin/env bash
# docker-compose.dev.yml's Postgres servers on new volumes (needs Docker). The
# tests' read-only role reads what the owner makes, before any test ran that
# could have granted it, whatever the database and its owner are called. Only a
# public default password gets the cheap hash, and no volume's password changes.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
rust_const() { sed -nE "s/^pub const $1: &str = \"(.*)\";\$/\1/p" tests/common/pg_target.rs; }

export COMPOSE_PROJECT_NAME=dbmcp-target-test-$$ STATE_DB_PORT=0 TARGET_DB_PORT=0 \
  TARGET_DB_NAME=AppDb TARGET_DB_USER='App Owner' TARGET_DB_PASSWORD="it's"
unset STATE_DB_USER STATE_DB_NAME
export STATE_DB_PASSWORD=gateway-dev-only
compose=(docker compose -f docker-compose.dev.yml)
trap '"${compose[@]}" down -v >/dev/null 2>&1 || true' EXIT
up() {
  "${compose[@]}" up -d --wait state-db target-db >/dev/null 2>&1 \
    || { "${compose[@]}" logs >&2; fail 'the servers did not come up'; }
}
up

# Over TCP, where the server asks for the password: the image trusts loopback.
as() { # as <role> <password> <sql>
  PGPASSWORD=$2 "${compose[@]}" exec -T -e PGPASSWORD target-db \
    sh -c 'exec psql -qXAt -v ON_ERROR_STOP=1 -h "$(hostname -i)" -U "$1" -d "$POSTGRES_DB" -c "$2" 2>&1' sh "$1" "$3"
}
as "$TARGET_DB_USER" "$TARGET_DB_PASSWORD" 'CREATE TABLE made AS SELECT 7 AS n' || fail 'the owner cannot log in'
reader=$(rust_const READ_ROLE) password=$(rust_const READ_ROLE_PASSWORD)
[[ -n $reader && -n $password ]] || fail 'tests/common/pg_target.rs names no read role'
[[ $(as "$reader" "$password" 'SELECT n FROM made') == 7 ]] || fail "$reader cannot read a new table"
! as "$reader" "$password" 'DELETE FROM made' >/dev/null || fail "$reader can write"

iterations() { # iterations <service>
  "${compose[@]}" exec -T "$1" sh -c 'exec psql -qXAt -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -c "SELECT split_part(split_part(rolpassword, chr(36), 2), chr(58), 1) FROM pg_authid WHERE rolname = CURRENT_USER"'
}
[[ $(iterations state-db) == 1 ]] || fail "the public default password's hash is not cheap"
[[ $(iterations target-db) == 4096 ]] || fail "a password of the developer's own got the cheap hash"

kept=$TARGET_DB_PASSWORD
TARGET_DB_PASSWORD=another up
as "$TARGET_DB_USER" "$kept" 'SELECT 1' >/dev/null || fail 'starting with another password changed the login of the volume'

echo 'ok: the Postgres servers of the dev stack'
