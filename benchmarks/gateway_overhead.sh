#!/usr/bin/env bash
# benchmarks/gateway_overhead.sh — measure what the gateway adds over talking
# to the same database directly, from this host, at this moment.
#
#   ./benchmarks/gateway_overhead.sh [--backend postgres|postgres-write|mongo] [--queries N]
#       [--concurrent N] [--warmup N] [--instances N] [--mysql-rejection]
#       [--resource-sample-ms N] [--db-name NAME] [--out PATH]
#       [--reference REF [--rounds N]]
#
# Brings up the dev stack if it is not already running, boots a release build
# of the real gateway against benchmarks/gateway.bench.yaml, runs the harness,
# then tears down everything it started. Anything already running when this
# script starts is left alone.
#
# `--backend mongo` measures the same comparison against the `target-mongo`
# container instead of `target-db`; the query goes through the gateway's mongo
# adapter, which is read-only by construction (src/exec/mongo/rejector.rs).
#
# `--backend postgres-write` measures the write path: an UPDATE ... RETURNING
# by primary key on a scratch table (`bench_writes`), sent through `run_query`
# on the `target-write` server under a `query_write` grant, so it runs on the
# gateway's write tier (`write_role`) with the synchronous audit write intact.
# The direct baseline runs the same statement as the same role. The harness
# creates the scratch table before measuring and drops it afterwards.
#
# `--instances N` boots N gateway processes and spreads the load across them.
# On one host that measures contention between the instances, NOT horizontal
# scaling — the load generator, the gateways and the database all share the
# same cores. The harness labels it as such.
#
# `--reference REF` answers a different question: is HEAD slower than commit
# REF? Both gateways are built from `git archive` (their own toolchain, their own
# target directory), so uncommitted changes are not measured, and run side by
# side, interleaved, each on a throwaway database in the dev stack's state-db
# (their migrations may differ). The result carries a verdict; `load_gate.sh`
# reads it.
#
# `--mysql-rejection` adds a check that the gateway refuses a `kind: mysql`
# query target at boot (there is no mysql query adapter). It is reported in
# its own section, never mixed into the performance numbers.
#
# `--database` keeps its legacy meaning: a backend selector, accepting only
# `postgres` or `postgresql`, and selecting the postgres measurement. The
# database NAME is `--db-name`. `--database` used to name the database and
# now means the engine again — a name silently becoming a selector is how
# `--database postgres` ended up pointing at a database that does not exist.
#
# Requires: docker, cargo, curl, openssl. Nothing else — no k6, no wrk.
set -euo pipefail

ARGS=("$@")
cd "$(dirname "$0")/.."
# shellcheck source=bin/lib/queue.sh
. bin/lib/queue.sh

QUERIES=2000
CONCURRENT=8
WARMUP=200
OUT="benchmarks/results/latest.json"
BACKEND=postgres
# Set when the legacy `--database` selector was used, so a conflict with
# `--backend` can be reported instead of silently picking one.
BACKEND_SET=""
INSTANCES=1
DB_NAME=app
RESOURCE_SAMPLE_MS=1000
MYSQL_REJECTION=0
REFERENCE=""
ROUNDS=100

# The bench YAML declares both targets; the harness picks the one it measures
# via `--server`.
SERVER_TARGET="target"
SERVER_MONGO="mongo"
SERVER_TARGET_WRITE="target-write"

# Base port for the first gateway instance; instance i binds base+i.
GATEWAY_BASE_PORT=8899
# Each instance also opens its own `/metrics` listener (METRICS_BIND, default
# 127.0.0.1:9090). Instances sharing one host need one port each, or every
# instance after the first fails to boot. Instance i binds base+i.
METRICS_BASE_PORT=9899
# The reference gateway of a paired run, clear of any instance's ports.
REFERENCE_PORT=8898
REFERENCE_METRICS_PORT=9898

# Config declaring a `kind: mysql` query target. Never booted as a working
# target — it exists so the harness can prove the boot-time rejection.
MYSQL_REJECTION_CONFIG="benchmarks/gateway.bench.mysql.yaml"

COMPOSE=(docker compose -f docker-compose.dev.yml)

usage() {
  cat <<'EOF'
benchmarks/gateway_overhead.sh — measure what the gateway adds over talking to
the same database directly, from this host, at this moment.

Usage:
  ./benchmarks/gateway_overhead.sh [options]

Options:
  --backend postgres|postgres-write|mongo
                            What to measure (default: postgres).
                            postgres-write measures an UPDATE through the
                            write tier under a query_write grant
  --queries N               Measured requests per path, per shape (default: 2000)
  --concurrent N            Concurrent in-flight requests (default: 8)
  --warmup N                Requests discarded before measuring (default: 200)
  --instances N             Gateway instances to boot and spread load over
                            (default: 1). On one host this measures contention,
                            not horizontal scaling.
  --db-name NAME            Database name for the measured request (default:
                            app). Only `app` is supported — the database the
                            dev stack provisions and the bench config grants;
                            any other name exits 2 before the stack starts
  --database postgres|postgresql
                            Legacy alias for `--backend postgres`; picks the
                            postgres target. Not a database name.
  --out PATH                Where to write the raw JSON result
                            (default: benchmarks/results/latest.json)
  --resource-sample-ms N    Interval between gateway resource samples
                            (default: 1000)
  --mysql-rejection         Also verify that a `kind: mysql` query target is
                            refused at boot, reported in its own section
  --reference REF           Compare the gateway of HEAD, without uncommitted
                            changes, with commit REF's, interleaved on this
                            host, instead of measuring the overhead. One
                            instance, no --mysql-rejection.
                            --queries counts the lone caller's requests,
                            rounded up to full rounds; --concurrent sizes the
                            crowd, 1 leaves it out. REF is a commit, or a branch
                            or tag, here or on origin. Measuring ends after 30
                            minutes; what is complete by then is judged
  --rounds N                Rounds --queries is spread over in a --reference
                            run (default: 100, at least 6)
  -h, --help                Print this help and exit

Backends:
  postgres  target-db    localhost:5434  database `app`  server `target`
  postgres-write  target-db  localhost:5434  database `app`  server `target-write`
  mongo     target-mongo localhost:27018 database `app`  server `mongo`

Requires: docker, cargo, curl, openssl. Nothing else — no k6, no wrk.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --queries)    QUERIES="$2"; shift 2 ;;
    --concurrent) CONCURRENT="$2"; shift 2 ;;
    --warmup)     WARMUP="$2"; shift 2 ;;
    --out)        OUT="$2"; shift 2 ;;
    --db-name)
      [[ $# -ge 2 ]] || { echo "--db-name needs a value" >&2; exit 2; }
      DB_NAME="$2"; shift 2 ;;
    --instances)  INSTANCES="$2"; shift 2 ;;
    --resource-sample-ms) RESOURCE_SAMPLE_MS="$2"; shift 2 ;;
    --database)
      [[ $# -ge 2 ]] || { echo "--database needs a value" >&2; exit 2; }
      # Legacy meaning: a backend selector, not a database name. It accepted
      # only postgres spellings and exited 2 on anything else — kept here so
      # the flag that used to work still works, and still fails loudly on a
      # value it never accepted.
      case "$2" in
        postgres|postgresql)
          if [[ -n "$BACKEND_SET" && "$BACKEND" != "postgres" ]]; then
            echo "--database selects postgres but --backend $BACKEND was requested" >&2
            exit 2
          fi
          BACKEND=postgres
          BACKEND_SET="--database"
          ;;
        *)
          echo "--database must be postgres or postgresql (got: $2)" >&2
          exit 2
          ;;
      esac
      shift 2 ;;
    --backend)
      case "$2" in
        postgres|postgres-write|mongo) BACKEND="$2" ;;
        *) echo "--backend must be postgres, postgres-write or mongo (got: $2)" >&2; exit 2 ;;
      esac
      if [[ -n "$BACKEND_SET" && "$BACKEND_SET" != "--backend" && "$BACKEND" != "postgres" ]]; then
        echo "--backend $BACKEND conflicts with $BACKEND_SET (postgres)" >&2
        exit 2
      fi
      BACKEND_SET="--backend"
      shift 2 ;;
    --mysql-rejection) MYSQL_REJECTION=1; shift ;;
    --reference)
      [[ -n "${2:-}" ]] || { echo "--reference needs a commit" >&2; exit 2; }
      REFERENCE="$2"; shift 2 ;;
    --rounds)     ROUNDS="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

if ! [[ "$INSTANCES" =~ ^[1-9][0-9]*$ ]]; then
  echo "--instances must be a positive integer (got: $INSTANCES)" >&2
  exit 2
fi
if ! [[ "$QUERIES" =~ ^[0-9]+$ ]] || ! [[ "$CONCURRENT" =~ ^[0-9]+$ ]] \
   || ! [[ "$WARMUP" =~ ^[0-9]+$ ]] || ! [[ "$RESOURCE_SAMPLE_MS" =~ ^[0-9]+$ ]] \
   || ! [[ "$ROUNDS" =~ ^[0-9]+$ ]]; then
  echo "--queries/--concurrent/--warmup/--resource-sample-ms/--rounds must be integers" >&2
  exit 2
fi
if [[ -n "$REFERENCE" ]] && { [[ "$INSTANCES" -ne 1 ]] || [[ "$MYSQL_REJECTION" -eq 1 ]]; }; then
  echo "--reference compares one gateway with one gateway: no --instances, no --mysql-rejection" >&2
  exit 2
fi

# Only the database the dev stack provisions is supported. The bench gateway
# config declares and grants exactly one database per target (`app`), the
# direct baseline URLs name the same one, and the containers are bootstrapped
# with it. Another name would be seeded and only then refused — by the
# gateway's grants, or by the harness's database-match guard — after the
# whole stack had been brought up. Reject it here, before anything starts.
if [[ "$DB_NAME" != "app" ]]; then
  echo "--db-name must be app — the only database the dev stack provisions (got: $DB_NAME)" >&2
  exit 2
fi

case "$BACKEND" in
  mongo)          SERVER="$SERVER_MONGO" ;;
  postgres-write) SERVER="$SERVER_TARGET_WRITE" ;;
  *)              SERVER="$SERVER_TARGET" ;;
esac

# A benchmark next to someone else's build measures the build, and the seed
# drops and recreates tables other suites' databases share.
queue_heavy_reexec benchmarks/gateway_overhead.sh "${ARGS[@]+"${ARGS[@]}"}"
queue_lock heavy "benchmarks/gateway_overhead.sh"
queue_lock db "benchmarks/gateway_overhead.sh"

# fetch_reference — get $REFERENCE, which this checkout does not have, from
# origin into FETCH_HEAD: a commit id, or a tag or branch by its whole name.
# `git fetch` reads what it is given as a refspec: `+name` would fetch `name`,
# and `a:b` write a branch here.
fetch_reference() {
  local ref said errors="" refs=("refs/tags/$REFERENCE" "refs/heads/$REFERENCE")
  if [[ "$REFERENCE" =~ ^[0-9a-f]{40}$ || "$REFERENCE" == refs/* ]]; then
    refs=("$REFERENCE")
  fi
  for ref in "${refs[@]}"; do
    git check-ref-format --allow-onelevel "$ref" || break
    ! said="$(git fetch --quiet --depth 1 origin "$ref" 2>&1)" || return 0
    errors+="$said"$'\n'
  done
  printf '%sno commit %s here or on origin\n' "$errors" "$REFERENCE" >&2
  return 1
}

# Before anything is started or built: a commit that cannot be found should
# cost a second, not a build. A shallow CI checkout has only its own commit,
# and a fetched branch or tag gets no local name, only FETCH_HEAD.
if [[ -n "$REFERENCE" ]]; then
  if ! commit="$(git rev-parse --quiet --verify "$REFERENCE^{commit}")"; then
    fetch_reference
    commit="$(git rev-parse --verify 'FETCH_HEAD^{commit}')"
  fi
  REFERENCE="$commit"
  CANDIDATE="$(git rev-parse --verify 'HEAD^{commit}')"
fi

# A port something else holds stops our gateway from booting, or answers in its
# place: neither says anything about this checkout. curl exits 7 when nothing
# listens.
GATEWAY_PORTS=()
METRICS_PORTS=()
for i in $(seq 0 $((INSTANCES - 1))); do
  GATEWAY_PORTS+=($((GATEWAY_BASE_PORT + i)))
  METRICS_PORTS+=($((METRICS_BASE_PORT + i)))
done
if [[ -n "$REFERENCE" ]]; then
  GATEWAY_PORTS+=("$REFERENCE_PORT")
  METRICS_PORTS+=("$REFERENCE_METRICS_PORT")
fi
for port in "${GATEWAY_PORTS[@]}" "${METRICS_PORTS[@]}"; do
  curl_status=0
  curl -s --connect-timeout 2 --max-time 5 "http://127.0.0.1:${port}/" >/dev/null || curl_status=$?
  if [[ "$curl_status" -ne 7 ]]; then
    echo "port ${port} is taken: stop what listens there first" >&2
    exit 1
  fi
done

# What `cleanup` may undo. Nothing is this run's until it has made it, or has
# seen that it was not there.
STACK_STARTED_BY_US=0
MONGO_STARTED_BY_US=0
SCRATCH_DBS=()
GATEWAY_PIDS=()

# is_running SERVICE — whether the dev stack already has it up. Not knowing ends
# the run: taken for "no", it would tear down somebody else's stack. No pipe, or
# a `grep -q` that stops reading early fails it under pipefail, a "no" as well.
is_running() {
  local running
  running="$("${COMPOSE[@]}" ps --status running)" || exit 1
  grep -q "$1" <<<"$running"
}

state_psql() {
  "${COMPOSE[@]}" exec -T state-db psql -U "${STATE_DB_USER:-gateway}" \
    -d "${STATE_DB_NAME:-gateway}" -qAt -v ON_ERROR_STOP=1 "$@"
}

# new_state_db SIDE — create an empty database for one gateway of a paired run
# and leave its name in NEW_STATE_DB. Only a CREATE that succeeded makes it this
# run's to drop: one that failed may have met somebody else's database.
new_state_db() {
  local stop=0
  NEW_STATE_DB="bench_$1_$(openssl rand -hex 8)"
  # An interrupt waits for that answer: ending in between would leave a database
  # behind that nobody knows the owner of. `set -m` gives the CREATE a process
  # group of its own, out of Ctrl-C's reach; ignoring the signal is not enough,
  # docker compose handles it anyway.
  trap 'stop=130' INT
  trap 'stop=143' TERM
  if (
    trap '' INT TERM
    set -m
    state_psql -c "CREATE DATABASE $NEW_STATE_DB" < /dev/null &
    wait "$!"
  ); then
    SCRATCH_DBS+=("$NEW_STATE_DB")
  else
    echo "could not create the scratch database $NEW_STATE_DB in state-db" >&2
    [[ "$stop" -ne 0 ]] || stop=1
  fi
  trap 'exit 130' INT
  trap 'exit 143' TERM
  [[ "$stop" -eq 0 ]] || exit "$stop"
}

cleanup() {
  local status=$?
  local pid db
  # A second Ctrl-C would cut the cleanup short.
  trap '' INT TERM
  # The gateways still running, by the shell's own list: the pid of one that died
  # long ago may be somebody else's process by now. A stopped one is in it too:
  # without job control the shell does not notice.
  for pid in $(jobs -pr); do
    kill "$pid" 2>/dev/null || continue
    # One that hangs may not even stop when asked, and waiting for it would
    # keep the result this run already has from being uploaded.
    for _ in $(seq 50); do
      kill -0 "$pid" 2>/dev/null || continue 2
      sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  # Before the stack goes: `bin/dev down` keeps its volumes, databases included.
  for db in ${SCRATCH_DBS[@]+"${SCRATCH_DBS[@]}"}; do
    state_psql -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 \
      || echo "could not drop the scratch database $db in state-db" >&2
  done
  # Only tear down what we brought up. A dev stack that was already running
  # belongs to whoever started it.
  if [[ "$STACK_STARTED_BY_US" -eq 1 ]]; then
    echo "-- tearing down the dev stack this run started"
    bin/dev down >/dev/null 2>&1 || true
    exit "$status"
  fi
  if [[ "$MONGO_STARTED_BY_US" -eq 1 ]]; then
    # The stack was already up but the mongo container was not part of it.
    # Stop just that container — the rest of the stack is not ours.
    echo "-- stopping the mongo container this run started"
    "${COMPOSE[@]}" stop target-mongo >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if is_running state-db; then
  echo "-- dev stack already running, leaving it up afterwards"
else
  echo "-- starting dev stack"
  # Before `up`: one that fails halfway has containers to take down too.
  STACK_STARTED_BY_US=1
  bin/dev up >/dev/null
fi

if [[ "$BACKEND" != "mongo" ]]; then
  echo "-- waiting for Postgres"
  postgres_ready=0
  for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T target-db \
         pg_isready -U app -d app >/dev/null 2>&1; then
      postgres_ready=1
      break
    fi
    sleep 1
  done
  if [[ "$postgres_ready" -ne 1 ]]; then
    echo "target-db did not become ready in 60s" >&2
    exit 1
  fi
else
  # The mongo container is part of the same compose file, but a stack that was
  # already up may have been started without it. Start it if it is missing —
  # and remember that we did, so the teardown stops exactly that container.
  if ! is_running target-mongo; then
    echo "-- starting the mongo container"
    # The ownership flag is set BEFORE `up`: under `set -e`, a container that
    # starts but fails the `--wait` health check would otherwise exit here
    # with the flag unset and leak a running container past cleanup. On its
    # own line: as a prefix to the command it would reach only the command.
    MONGO_STARTED_BY_US=1
    "${COMPOSE[@]}" up -d --wait target-mongo >/dev/null
  fi

  echo "-- waiting for Mongo"
  mongo_ready=0
  for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T target-mongo \
         mongosh --quiet --eval "db.adminCommand('ping').ok" >/dev/null 2>&1; then
      mongo_ready=1
      break
    fi
    sleep 1
  done
  if [[ "$mongo_ready" -ne 1 ]]; then
    echo "target-mongo did not become ready in 60s" >&2
    exit 1
  fi
fi

# Minted per run and never written to disk. A benchmark has no reason to hold
# a durable credential.
SERVICE_TOKEN_BENCH="dbmcp_svc_$(openssl rand -hex 32)"
export SERVICE_TOKEN_BENCH
# The gateway refuses to boot on a weak or committed signing key. The benchmark
# never mints a session JWT — it authenticates with the service token — but the
# key is still required at boot, so generate a throwaway one per run.
SESSION_SIGNING_KEY="$(openssl rand -hex 32)"
export SESSION_SIGNING_KEY
# OIDC issuer and client id are required at boot too. Discovery is lazy and
# the benchmark never logs in, so a loopback issuer nothing listens on is
# never contacted.
export OIDC_ISSUER="${OIDC_ISSUER:-http://127.0.0.1:9}"
export OIDC_CLIENT_ID="${OIDC_CLIENT_ID:-bench}"
# url_encode TEXT — every byte of it, so whatever a password holds stays out of
# the URL's own syntax.
url_encode() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n' | sed 's/../%&/g'; }

# Ask compose for the port: `.env` may publish state-db somewhere else.
state_db_port="$("${COMPOSE[@]}" port state-db 5432)"
state_db_login="$(url_encode "${STATE_DB_USER:-gateway}"):$(url_encode "${STATE_DB_PASSWORD:-gateway-dev-only}")"
state_db_server="postgres://${state_db_login}@localhost:${state_db_port##*:}"
export STATE_DB_URL="${STATE_DB_URL:-${state_db_server}/$(url_encode "${STATE_DB_NAME:-gateway}")}"
export BENCH_DIRECT_URL="${BENCH_DIRECT_URL:-postgres://app:app-dev-only@localhost:5434/app}"
# Dev credential already public in docker-compose.dev.yml — the mongo
# container's root user, verified against `admin`.
export BENCH_MONGO_DIRECT_URL="${BENCH_MONGO_DIRECT_URL:-mongodb://app:app-dev-only@localhost:27018/app}"
export TLS_DISABLED=1
# Quiet: per-request span logging would be measured as gateway latency.
export RUST_LOG="${RUST_LOG:-warn}"

# build_commit NAME COMMIT CARGO-ARGUMENT... — build COMMIT into
# target/bench-NAME/target, from inside its own tree, so that the
# rust-toolchain.toml it shipped with picks the compiler.
build_commit() {
  local dir="target/bench-$1" commit="$2"
  echo "-- building the $1 ($commit)"
  shift 2
  rm -rf "$dir/tree"
  mkdir -p "$dir/tree"
  # -m dates the files now. Under the commit's date the tree of an older commit
  # looks unchanged to cargo, which then keeps what it built from a newer one.
  git archive "$commit" | tar -xm -C "$dir/tree"
  (cd "$dir/tree" && CARGO_TARGET_DIR=../target cargo build --release --locked --quiet "$@")
}

# Gateway and harness in one command, so the library is compiled and
# link-optimised once: the feature only switches the harness binary on, no
# gateway code depends on it.
GATEWAY_AND_HARNESS=(--features bench-harness --bin db-mcp-gateway --bin bench-harness)
if [[ -n "$REFERENCE" ]]; then
  build_commit candidate "$CANDIDATE" "${GATEWAY_AND_HARNESS[@]}"
  build_commit reference "$REFERENCE" --bin db-mcp-gateway
  BUILT=target/bench-candidate/target/release
  GATEWAY_CONFIG=target/bench-candidate/tree/benchmarks/gateway.bench.yaml
  new_state_db reference
  REFERENCE_STATE_DB_URL="$state_db_server/$NEW_STATE_DB"
  new_state_db candidate
  STATE_DB_URL="$state_db_server/$NEW_STATE_DB"
else
  echo "-- building release gateway + harness"
  # Built where it is run from: with another target directory in the
  # environment, an older gateway left in ./target would be measured instead.
  CARGO_TARGET_DIR="$PWD/target" cargo build --release --quiet "${GATEWAY_AND_HARNESS[@]}"
  BUILT=target/release
  GATEWAY_CONFIG=benchmarks/gateway.bench.yaml
fi

GATEWAY_URLS=()
for i in $(seq 0 $((INSTANCES - 1))); do
  port=$((GATEWAY_BASE_PORT + i))
  GATEWAY_URLS+=("http://127.0.0.1:${port}")
done

# The first instance is the "gateway" the harness talks to; the full list is
# what a multi-instance run spreads the load over.
export BENCH_GATEWAY_URL="${GATEWAY_URLS[0]}"
export BENCH_SERVICE_TOKEN="$SERVICE_TOKEN_BENCH"
GATEWAY_URL_LIST="$(IFS=,; echo "${GATEWAY_URLS[*]}")"

for i in $(seq 0 $((INSTANCES - 1))); do
  port=$((GATEWAY_BASE_PORT + i))
  echo "-- booting gateway on 127.0.0.1:${port}"
  GATEWAY_BIND="127.0.0.1:${port}" \
  METRICS_BIND="127.0.0.1:$((METRICS_BASE_PORT + i))" \
    "$BUILT/db-mcp-gateway" --config "$GATEWAY_CONFIG" &
  GATEWAY_PIDS+=($!)
done
if [[ -n "$REFERENCE" ]]; then
  echo "-- booting the reference gateway on 127.0.0.1:${REFERENCE_PORT}"
  GATEWAY_BIND="127.0.0.1:${REFERENCE_PORT}" \
  METRICS_BIND="127.0.0.1:${REFERENCE_METRICS_PORT}" \
  STATE_DB_URL="$REFERENCE_STATE_DB_URL" \
    target/bench-reference/target/release/db-mcp-gateway --config "$GATEWAY_CONFIG" &
  GATEWAY_PIDS+=($!)
fi

# await_gateway INDEX DEADLINE — wait until that gateway serves. One that does
# not by DEADLINE is stopped, and the status is 1. It is asked once even after
# DEADLINE, which may have passed while an earlier one was waited for.
#
# PID check first — an /healthz reply from a stale process on port 8899 must
# not satisfy readiness for a gateway that already exited.
#
# Wall-clock deadline (not `seq 1 60`) because `curl` without `--max-time` can
# hang on a stalled socket for far longer than one iteration, blowing past the
# advertised 60 s bound. `--connect-timeout` caps the TCP handshake, `--max-time`
# caps the whole request; a single stalled probe can no longer wedge the loop.
await_gateway() {
  local pid="${GATEWAY_PIDS[$1]}" port="${GATEWAY_PORTS[$1]}"
  while true; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "gateway on port ${port} exited during boot" >&2
      return 1
    fi
    if curl -fsS --connect-timeout 2 --max-time 5 \
         "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    (( $(date +%s) < $2 )) || break
    sleep 1
  done
  echo "gateway on port ${port} did not become ready in time" >&2
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  return 1
}

# All were started together and share one minute. In a paired run the reference
# goes first, and the candidate gets a minute more than it took: one that still
# does not serve is not just on a slow host. It is measured like any other: all
# its requests fail, and that is a regression. Without a reference there is
# nothing to compare.
deadline=$(( $(date +%s) + 60 ))
if [[ -n "$REFERENCE" ]]; then
  await_gateway "$INSTANCES" "$deadline" || exit 1
  deadline=$(( $(date +%s) + 60 ))
fi
for i in $(seq 0 $((INSTANCES - 1))); do
  await_gateway "$i" "$deadline" || [[ -n "$REFERENCE" ]] || exit 1
done

# Best-effort channel for the harness's resource sampler: the PIDs of the
# gateway processes this run started. The harness may also discover them from
# the listening ports; this is a convenience, not a contract.
BENCH_GATEWAY_PIDS="$(IFS=,; echo "${GATEWAY_PIDS[*]:0:INSTANCES}")"
export BENCH_GATEWAY_PIDS

HARNESS_ARGS=(
  --backend "$BACKEND"
  --server "$SERVER"
  --database "$DB_NAME"
  --queries "$QUERIES"
  --concurrent "$CONCURRENT"
  --warmup "$WARMUP"
  --out "$OUT"
  --instances "$INSTANCES"
  --gateway-url-list "$GATEWAY_URL_LIST"
  --resource-sample-ms "$RESOURCE_SAMPLE_MS"
)

if [[ "$BACKEND" == "mongo" ]]; then
  # The mongo baseline URL travels by environment ONLY (BENCH_MONGO_DIRECT_URL,
  # exported above — the harness's Cli declares the same env fallback). A
  # credential-bearing URL must not sit in a process argument, where `ps`
  # exposes it to every local user on the host.
  #
  # The baseline names the same database as the gateway path (`--db-name`).
  # The two paths must query one database or the comparison is meaningless,
  # and the harness refuses to run when they disagree — so the name is
  # shared rather than configured twice.
  HARNESS_ARGS+=(
    --mongo-database "$DB_NAME"
  )
fi

if [[ "$MYSQL_REJECTION" -eq 1 ]]; then
  HARNESS_ARGS+=(--mysql-rejection-config "$MYSQL_REJECTION_CONFIG")
fi

if [[ -n "$REFERENCE" ]]; then
  export BENCH_REFERENCE_PID="${GATEWAY_PIDS[INSTANCES]}"
  HARNESS_ARGS+=(
    --candidate "$CANDIDATE"
    --reference "$REFERENCE"
    --reference-gateway-url "http://127.0.0.1:${REFERENCE_PORT}"
    --rounds "$ROUNDS"
  )
fi

echo "-- measuring (backend=$BACKEND queries=$QUERIES concurrent=$CONCURRENT warmup=$WARMUP instances=$INSTANCES)"
"$BUILT/bench-harness" "${HARNESS_ARGS[@]}"
