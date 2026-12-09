#!/usr/bin/env bash
# Isolated tests for bin/run: no Docker, cargo or database is invoked — stubs
# on PATH record each call. Pins: dev defaults, .env vs shell precedence, the
# one-time token mint, the port-rendered config, and starting only the
# services that are not running.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

fixture() {
  rm -rf "$work/repo" "$work/tools"
  mkdir -p "$work/repo/bin/lib" "$work/repo/config" "$work/tools"
  cp bin/run "$work/repo/bin/"
  cp bin/lib/dotenv.sh "$work/repo/bin/lib/"
  # bin/run sources the real helper under set -e. Load the real logic, then
  # override only the TCP probe so the persisted port is used without a socket.
  {
    cat bin/lib/port.sh
    cat <<'PORT'
check_port_available() {
  local port
  port=$(__dbmcp_validate_port "${1-}") || return 1
  [[ -e "occupied/$port" ]] && return 1
  return 0
}
PORT
  } > "$work/repo/bin/lib/port.sh"
  cp config/dev.yaml "$work/repo/config/"
  for tool in bash dirname grep sed mkdir cat mktemp mv rm seq cut head stat chmod; do
    ln -s "$(command -v "$tool")" "$work/tools/$tool"
  done
  cat > "$work/tools/stub" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$CALLS"
if [[ $name == docker ]]; then
  printf 'docker published=%s\n' "${TARGET_DB_PORT-unset}" >> "$CALLS"
  printf 'compose-env-port=%s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null | cut -d= -f2 || true)" >> "$CALLS"
fi
case "$name $*" in
  'docker compose '*' ps --status running --services') printf '%s\n' ${RUNNING:-} ;;
  'docker compose '*' port target-db 5432') printf '%s\n' "0.0.0.0:${PUBLISHED_PORT:-5434}" ;;
  'docker compose '*' exec -T '*' pg_isready '*) [[ -z ${NOT_READY:-} ]] ;;
  'openssl rand -hex 32')
    # A failing openssl may still have written part of its output.
    if [[ -n ${OPENSSL_FAIL:-} ]]; then printf 'abc'; exit 1; fi
    printf '%064d\n' 7 ;;
  'cargo '*)
    # The environment the gateway would boot with.
    for var in STATE_DB_URL TARGET_DB_PASSWORD TARGET_DB_RO_PASSWORD TLS_DISABLED OIDC_ISSUER OIDC_CLIENT_ID \
      OIDC_CLIENT_SECRET ALLOW_INSECURE_SIGNING_KEY DBMCP_DEV_SERVICE_TOKEN; do
      printf 'env %s=%s\n' "$var" "${!var-<unset>}" >> "$CALLS"
    done ;;
esac
STUB
  chmod +x "$work/tools/stub"
  for tool in docker cargo openssl sleep; do ln -s stub "$work/tools/$tool"; done
  cat > "$work/repo/bin/seed" <<'STUB'
#!/usr/bin/env bash
echo bin/seed >> "$CALLS"
STUB
  chmod +x "$work/repo/bin/seed"
  : > "$work/calls"
}

run() {
  (cd "$work/repo" && env -i PATH="$work/tools" HOME="$work" CALLS="$work/calls" "$@" bash bin/run) \
    > "$work/output" 2>&1
}

expect_call() { grep -qxF -- "$1" "$work/calls" || { cat "$work/calls" >&2; fail "missing call: $1"; }; }
reject_call() { ! grep -qF -- "$1" "$work/calls" || { cat "$work/calls" >&2; fail "unexpected call: $1"; }; }
rendered_port() {
  local file="$work/repo/config/dev.yaml" used
  used=$(grep -m1 -o -- '--config [^ ]*' "$work/calls" | cut -d' ' -f2 || true)
  [[ -n $used ]] && file="$work/repo/$used"
  grep -m1 '^    port: ' "$file" | sed 's/^    port: //'
}
compose_port() { grep -o 'published=[0-9][0-9]*' "$work/calls" | head -1 | cut -d= -f2; }

# Defaults, nothing running: both services started, committed config used, token minted.
fixture
run || fail 'bin/run failed with defaults'
expect_call 'docker compose -f docker-compose.dev.yml up -d --wait state-db target-db'
expect_call 'cargo run --bin db-mcp-gateway -- --config config/dev.yaml'
expect_call 'env STATE_DB_URL=postgres://gateway:gateway-dev-only@localhost:5433/gateway'
expect_call 'env TLS_DISABLED=true'
expect_call 'env OIDC_ISSUER=http://localhost:5556'
expect_call 'env OIDC_CLIENT_SECRET=dev-only-oidc-secret'
# The gateway gets only the read-only login; the owner password stays with bin/seed.
expect_call 'env TARGET_DB_RO_PASSWORD=gateway-ro-dev-only'
expect_call 'env TARGET_DB_PASSWORD=<unset>'
# bin/seed (the read-only role) runs after the stack is up and before the gateway boots.
[[ $(grep -nE '^(docker compose .* up |bin/seed|cargo run)' "$work/calls" | cut -d: -f2 | cut -c1-8) == $'docker c\nbin/seed\ncargo ru' ]] \
  || { cat "$work/calls" >&2; fail 'bin/seed not between compose up and cargo run'; }
token=$(<"$work/repo/target/dev/service-token")
[[ $token =~ ^dbmcp_svc_[0-9a-f]{64}$ ]] || fail 'minted token has the wrong shape'
[[ $(stat -c %a "$work/repo/target/dev/service-token") == 600 ]] || fail 'token file is not 0600'
expect_call "env DBMCP_DEV_SERVICE_TOKEN=$token"
# The persisted port reaches both compose and the rendered config.
[[ $(rendered_port) == 5434 ]] || fail "rendered config port is $(rendered_port), expected 5434"
[[ $(compose_port) == 5434 ]] || fail "compose port is $(compose_port), expected 5434"

# The token is minted once, then reused.
: > "$work/calls"
run || fail 'second bin/run failed'
reject_call 'openssl rand'
expect_call "env DBMCP_DEV_SERVICE_TOKEN=$token"

# Running services are never re-upped (an `up` under other env recreates them).
: > "$work/calls"
run RUNNING='state-db target-db' || fail 'bin/run failed with the stack running'
reject_call 'up -d --wait'
: > "$work/calls"
run RUNNING='state-db' || fail 'bin/run failed with target-db stopped'
expect_call 'docker compose -f docker-compose.dev.yml up -d --wait target-db'

# Running is not ready: both databases are asked over TCP before seeding,
# running or just started; one that never answers boots nothing.
: > "$work/calls"
run RUNNING='state-db target-db' || fail 'bin/run failed with the stack running'
expect_call 'docker compose -f docker-compose.dev.yml exec -T state-db pg_isready -q -h 127.0.0.1 -U gateway'
expect_call 'docker compose -f docker-compose.dev.yml exec -T target-db pg_isready -q -h 127.0.0.1 -U app'
: > "$work/calls"
if run RUNNING='state-db target-db' NOT_READY=1; then fail 'bin/run booted with a database not ready'; fi
reject_call 'bin/seed'
reject_call 'cargo'
grep -qF 'state-db does not accept TCP connections' "$work/output" || fail "no readiness error: $(<"$work/output")"

# .env fills unset values; the shell wins over .env; a moved port renders a copy.
fixture
printf 'TARGET_DB_PORT=5999\nTLS_DISABLED=from-dotenv\nOIDC_CLIENT_ID=from-dotenv\n' > "$work/repo/.env"
run OIDC_CLIENT_ID=from-shell || fail 'bin/run failed with .env'
expect_call 'env TLS_DISABLED=from-dotenv'
expect_call 'env OIDC_CLIENT_ID=from-shell'
expect_call 'cargo run --bin db-mcp-gateway -- --config target/dev/config.yaml'
grep -qx '    port: 5999' "$work/repo/target/dev/config.yaml" || fail 'rendered config keeps the old port'
diff <(sed 's/^    port: 5999$/    port: 5434/' "$work/repo/target/dev/config.yaml") config/dev.yaml >/dev/null || fail 'rendered config changed other lines'

# A persisted port held by our own stack is kept: rendered config and compose
# agree with the persisted value, and the listener is not disturbed.
fixture
printf 'TARGET_DB_PORT=5436\nSTATE_DB_URL=postgres://state:state@127.0.0.1:5433/dbmcp_state\n' > "$work/repo/.env"
mkdir -p "$work/repo/occupied"
: > "$work/repo/occupied/5436"
run RUNNING='state-db target-db' PUBLISHED_PORT=5436 || fail "bin/run failed with own-stack port: $(<"$work/output")"
reject_call 'up -d --wait'
[[ $(rendered_port) == 5436 ]] || fail "own-stack port churned in config: $(rendered_port)"
[[ $(compose_port) == 5436 ]] || fail "own-stack port churned in compose: $(compose_port)"
expect_call 'compose-env-port=5436'
grep -qxF 'TARGET_DB_PORT=5436' "$work/repo/.env" || fail '.env port changed for own stack'
grep -qF 'TARGET_DB_PORT=5436' "$work/repo/.env" || fail 'own-stack persisted port changed'

# --idp adds Dex under its profile; other flags reach cargo.
fixture
run || true
: > "$work/calls"
(cd "$work/repo" && env -i PATH="$work/tools" HOME="$work" CALLS="$work/calls" bash bin/run --idp --release) \
  > "$work/output" 2>&1 || fail 'bin/run --idp failed'
expect_call 'docker compose -f docker-compose.dev.yml --profile idp up -d --wait state-db target-db dex'
expect_call 'cargo run --bin db-mcp-gateway --release -- --config config/dev.yaml'

# A failed mint leaves no token file (and no temp file) behind, and boots nothing.
fixture
if run OPENSSL_FAIL=1; then fail 'bin/run succeeded with openssl failing'; fi
[[ -z $(ls -A "$work/repo/target/dev") ]] || fail "failed mint left files: $(ls -A "$work/repo/target/dev")"
reject_call 'cargo'
run || fail 'bin/run failed after a failed mint'
[[ $(<"$work/repo/target/dev/service-token") =~ ^dbmcp_svc_[0-9a-f]{64}$ ]] || fail 'retry did not mint a full token'

# An owner password exported by the shell or .env never reaches the gateway.
fixture
run TARGET_DB_PASSWORD=owner-from-shell || fail 'bin/run failed with an owner password in the shell'
expect_call 'env TARGET_DB_PASSWORD=<unset>'
fixture
printf 'TARGET_DB_PASSWORD=owner-from-dotenv\n' > "$work/repo/.env"
run || fail 'bin/run failed with an owner password in .env'
expect_call 'env TARGET_DB_PASSWORD=<unset>'

# A non-numeric port is refused before anything starts.
fixture
if run TARGET_DB_PORT=abc; then fail 'non-numeric TARGET_DB_PORT accepted'; fi
reject_call 'cargo'
# Leading zeros and out-of-range ports fail closed too.
fixture
if run TARGET_DB_PORT=05434; then fail 'leading-zero TARGET_DB_PORT accepted'; fi
reject_call 'cargo'
fixture
if run TARGET_DB_PORT=65536; then fail 'out-of-range TARGET_DB_PORT accepted'; fi
reject_call 'cargo'

echo 'ok: bin/run'
