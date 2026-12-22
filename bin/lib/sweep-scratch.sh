#!/bin/sh
# Drop what interrupted test runs left on a dev-stack Postgres. Runs in its
# container (POSTGRES_USER, POSTGRES_DB), fed to `sh` by bin/test, which holds
# the lock on the dev databases: no test is running, so all of it is dead. A
# target full of it fails tests that read the catalog. Prints each DROP.
#
# A test names what it creates `<prefix><v4 UUID, 32 hex digits>`, some with a
# suffix (`colpriv_<uuid>_sealed`). Only such names, only in this server's own
# database and the state DB's per-slot ones; never a name typed by hand.
# shellcheck disable=SC3040 # the image's busybox has it
set -euo pipefail

scratch='^[a-z][a-z0-9_]*[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}(_[a-z0-9_]+)?$'
export PGOPTIONS='-c client_min_messages=warning'

# Each row of a query that ends in `\gexec` is a statement to run; `-e` prints
# it. IF EXISTS: an earlier CASCADE may have taken it.
sweep() {
  psql -qXAte -v ON_ERROR_STOP=1 -v scratch="$scratch" -U "$POSTGRES_USER" -d "$1" | sed -n '/^DROP /p'
}

databases=$(psql -qXAt -v ON_ERROR_STOP=1 -v own="$POSTGRES_DB" -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
SELECT datname FROM pg_database WHERE regexp_replace(datname, '_slot[0-9]+$', '') = :'own';
SQL
)
for database in $databases; do
  sweep "$database" <<'SQL'
SELECT format('DROP SCHEMA IF EXISTS %I CASCADE', nspname)
  FROM pg_namespace WHERE nspname ~ :'scratch' \gexec
SELECT format('DROP %s IF EXISTS public.%I CASCADE',
              CASE relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, relname)
  FROM pg_class
  WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'v', 'm') AND relname ~ :'scratch' \gexec
SELECT format('DROP SEQUENCE IF EXISTS public.%I CASCADE', relname)
  FROM pg_class
  WHERE relnamespace = 'public'::regnamespace AND relkind = 'S' AND relname ~ :'scratch' \gexec
SELECT format('DROP FUNCTION IF EXISTS %s CASCADE', oid::regprocedure)
  FROM pg_proc
  WHERE pronamespace = 'public'::regnamespace AND prokind = 'f' AND proname ~ :'scratch' \gexec
SELECT format('DROP TYPE IF EXISTS public.%I CASCADE', typname)
  FROM pg_type t LEFT JOIN pg_class c ON c.oid = t.typrelid
  WHERE typnamespace = 'public'::regnamespace AND (typtype = 'e' OR c.relkind = 'c') AND typname ~ :'scratch' \gexec
SELECT format('DROP OWNED BY %I', rolname) FROM pg_roles WHERE rolname ~ :'scratch' \gexec
SQL
done
# A role goes last: it can own a database.
sweep "$POSTGRES_DB" <<'SQL'
SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', datname)
  FROM pg_database WHERE datname ~ :'scratch' \gexec
SELECT format('DROP ROLE %I', rolname) FROM pg_roles WHERE rolname ~ :'scratch' \gexec
SQL
