#!/usr/bin/env bash
# bin/lib/sweep-scratch.sh against a real Postgres (needs Docker): what a test
# run names is dropped, whatever kind it is; anything else, one digit short of
# such a name included, stays.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# The dev stack's own image.
image=$(sed -nE 's/^    image: (postgres:.*)$/\1/p' docker-compose.dev.yml | head -1)
name=dbmcp-sweep-test-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" -e POSTGRES_USER=gateway -e POSTGRES_PASSWORD=unused "$image" >/dev/null
for _ in $(seq 60); do
  docker exec "$name" pg_isready -q -h 127.0.0.1 -U gateway && break
  sleep 0.5
done
sql() { docker exec -i "$name" psql -qXAt -v ON_ERROR_STOP=1 -U gateway -d "$1"; }
sweep() { docker exec -i -e POSTGRES_DB=gateway "$name" sh < bin/lib/sweep-scratch.sh; }

id=0123456789ab4cde8f0123456789abcd # a v4 UUID's 32 digits
for scratch in "$id" "${id%?}"; do  # the second is a digit short
  sql gateway <<SQL
CREATE ROLE rs_owner_$scratch;
CREATE DATABASE rs_$scratch OWNER rs_owner_$scratch;
CREATE SCHEMA colpriv_${scratch}_sealed;
CREATE TABLE colpriv_${scratch}_sealed.vault_$scratch (id int);
GRANT SELECT ON colpriv_${scratch}_sealed.vault_$scratch TO rs_owner_$scratch;
CREATE TABLE fence_$scratch (id serial);
GRANT SELECT ON fence_$scratch TO rs_owner_$scratch;
CREATE VIEW seen_$scratch AS SELECT * FROM fence_$scratch;
CREATE MATERIALIZED VIEW mv_$scratch AS SELECT 1;
CREATE SEQUENCE seq_$scratch;
CREATE TYPE mood_$scratch AS ENUM ('ok');
CREATE TYPE pair_$scratch AS (a int, b mood_$scratch);
CREATE FUNCTION raise_$scratch(v text) RETURNS int LANGUAGE sql AS 'SELECT 1';
SQL
done
sql gateway <<SQL
CREATE DATABASE gateway_slot3;
CREATE DATABASE elsewhere;
CREATE SCHEMA mine;
CREATE TABLE mine.colpriv_$id (id int);
SQL
for database in gateway_slot3 elsewhere; do
  sql "$database" <<<"CREATE TABLE fence_$id (id int);"
done

# Every name in the server's own database, its databases and roles.
names() {
  sql gateway <<'SQL'
SELECT nspname FROM pg_namespace UNION ALL SELECT relname FROM pg_class WHERE relkind <> 'i'
UNION ALL SELECT typname FROM pg_type WHERE typtype = 'e' UNION ALL SELECT proname FROM pg_proc
UNION ALL SELECT datname FROM pg_database UNION ALL SELECT rolname FROM pg_roles ORDER BY 1;
SQL
}
expected=$(names | grep -v "$id" ; echo "colpriv_$id")
swept=$(sweep) || fail 'the sweep failed'
[[ $(names | sort) == "$(sort <<<"$expected")" ]] || fail "not exactly the scratch names are gone:
$(diff <(sort <<<"$expected") <(names | sort))"
[[ $(sql gateway_slot3 <<<"SELECT to_regclass('fence_$id') IS NULL") == t ]] || fail "a slot's database was not swept"
[[ $(sql elsewhere <<<"SELECT to_regclass('fence_$id') IS NULL") == f ]] || fail 'swept a database that is not the server'"'"'s own'
grep -q "^DROP SCHEMA .*colpriv_${id}_sealed" <<<"$swept" || fail "a dropped schema is not named: $swept"
[[ -z $(sweep) ]] || fail 'a second sweep still found something'
echo 'ok: bin/lib/sweep-scratch.sh'
