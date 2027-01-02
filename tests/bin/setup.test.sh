#!/usr/bin/env bash
# Isolated tests for bin/setup: every external tool is a stub recording its
# calls. Pins: the non-Debian path checks instead of installing, a failed
# stage shows the log's tail, prebuilt nextest before compiling it, cargo-audit
# installed, git hooks only on --hooks, and the chosen target-db port is
# persisted to .env and reaches the compose consumer in every port case.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

fixture() {
  rm -rf "${work:?}/repo" "${work:?}/tools" "${work:?}/home"
  mkdir -p "$work/repo/bin/lib" "$work/tools" "$work/home/.cargo/bin"
  cp bin/setup "$work/repo/bin/"
  for tool in bash dirname mkdir tail sed grep mktemp mv stat chmod cut cat rm ln python3; do
    ln -s "$(command -v "$tool")" "$work/tools/$tool"
  done
  cp bin/lib/port.sh "$work/repo/bin/lib/port.sh"
  # Stub only the TCP probe by overriding this one function after the real
  # helper loads. Validation, scanning, .env rewrite and export in
  # reserve_ports stay the real implementation, so this fixture cannot drift.
  cat >> "$work/repo/bin/lib/port.sh" <<'PORT'
check_port_available() {
  local port
  port=$(__dbmcp_validate_port "${1-}") || return 1
  [[ -e "occupied/$port" ]] && return 1
  return 0
}
PORT
  cat > "$work/tools/stub" <<'STUB'
#!/usr/bin/env bash
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$CALLS"
if [[ $name == docker ]]; then
  printf 'TARGET_DB_PORT=%s\n' "${TARGET_DB_PORT-}" >> "$CALLS"
  printf 'COMPOSE_ENV_PORT=%s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null | cut -d= -f2 || true)" >> "$CALLS"
fi
install_nextest_fixture() {
  [[ ${NO_RUNNER_AFTER_INSTALL:-0} == 1 ]] || ln -s "${CALLS%/*}/tools/stub" "$1/cargo-nextest"
}
case "$name $*" in
  'docker compose '*' ps --status running --services') [[ -z ${PUBLISHED_PORT:-} ]] || echo target-db ;;
  'docker compose '*' port target-db 5432') echo "0.0.0.0:$PUBLISHED_PORT" ;;
  'docker compose version --short') echo "${COMPOSE_VERSION-v2.24.0}" ;;
  'docker version --format {{.Server.Version}}') echo "${ENGINE_VERSION-29.1.0}" ;;
  'uname -s') echo Linux ;;
  'uname -m') echo x86_64 ;;
  'cargo nextest --version') exec cargo-nextest --version ;;
  'cargo-nextest --version') echo 'cargo-nextest 0.9.151' ;;
  'cargo binstall --no-confirm --locked cargo-nextest@0.9.151')
    install_nextest_fixture "${CARGO_HOME:-$HOME/.cargo}/bin" || exit 1 ;;
  'curl '*) echo 'tarball-bytes' ;;
  'tar -xzf - -C '*)
    cat > /dev/null
    install_nextest_fixture "$4" || exit 1 ;;
esac
if [[ "$name $*" == "${FAIL_AT:-}" ]]; then
  echo 'simulated failure detail'
  exit 42
fi
STUB
  chmod +x "$work/tools/stub"
  for tool in cargo docker git cc make openssl curl tar uname; do
    ln -s stub "$work/tools/$tool"
  done
  : > "$work/calls"
  port_fixture free
}

setup() {
  (cd "$work/repo" && env -i PATH="$work/tools" HOME="$work/home" CALLS="$work/calls" "${env[@]}" bash bin/setup "$@") \
    > "$work/output" 2>&1
}
env=()

# Occupancy is a marker file per port; both free and occupied cases use the
# same real helper. The occupied fixture marks 5434, so 5435 is the next free.
port_fixture() {
  local mode=$1
  mkdir -p "$work/repo/occupied"
  case $mode in
    free) rm -f "$work/repo/occupied"/543{4,5,6} ;;
    occupied) : > "$work/repo/occupied/5434" ;;
    *) fail "unknown port fixture: $mode" ;;
  esac
}

called() { grep -qxF -- "$1" "$work/calls" || { cat "$work/calls" >&2; fail "missing call: $1"; }; }
not_called() { ! grep -qF -- "$1" "$work/calls" || fail "unexpected call: $1"; }

broken_nextest_shim() {
  printf '#!/usr/bin/env bash\necho "mise ERROR No version is set for shim: cargo-nextest" >&2\nexit 1\n' \
    > "$work/tools/cargo-nextest"
  chmod +x "$work/tools/cargo-nextest"
}

# The compose stub records TARGET_DB_PORT as it sees it, immediately after
# the docker compose call line. Read the value paired with that call only.
compose_port() {
  local expected=$1 actual
  actual=$(grep -A1 -xF 'docker compose -f docker-compose.dev.yml up -d --wait' "$work/calls" \
    | grep '^TARGET_DB_PORT=' | sed 's/^TARGET_DB_PORT=//') || true
  [[ $actual == "$expected" ]] || fail "compose received '$actual', expected '$expected'"
  # Compose interpolates the .env file; the stub records that value too.
  grep -qxF "COMPOSE_ENV_PORT=$expected" "$work/calls" || fail "compose .env port is not $expected"
}

# Non-Debian host (no dpkg): no package manager is driven; nextest comes from
# its release tarball (no cargo-binstall), cargo-audit from cargo install.
fixture
setup || fail "setup failed: $(<"$work/output")"
grep -qF 'non-Debian host' "$work/output" || fail 'non-Debian path not announced'
called 'curl -fsSL https://get.nexte.st/0.9.151/linux'
not_called 'cargo install --locked cargo-nextest'
called 'cargo install --locked cargo-audit@0.23.0'
called 'cargo fetch --locked'
called 'docker compose -f docker-compose.dev.yml up -d --wait'
not_called 'git config'
grep -qF 'bin/setup --hooks' "$work/output" || fail 'hooks opt-in hint missing'

# cargo-binstall present: both tools come prebuilt from it.
fixture
ln -s stub "$work/tools/cargo-binstall"
setup || fail 'setup with binstall failed'
called 'cargo binstall --no-confirm --locked cargo-nextest@0.9.151'
called 'cargo binstall --no-confirm --locked cargo-audit@0.23.0'
not_called 'curl'

# A discoverable shim is not necessarily runnable. Recover via the pinned
# installer even with a custom Cargo home whose bin directory is not on PATH.
fixture
broken_nextest_shim
env=(CARGO_HOME="$work/home/custom-cargo")
setup || fail "setup did not repair the nextest shim: $(<"$work/output")"
env=()
called 'curl -fsSL https://get.nexte.st/0.9.151/linux'
called 'cargo-nextest --version'
[[ -x $work/home/custom-cargo/bin/cargo-nextest ]] || fail 'runner not installed in CARGO_HOME'
called 'cargo fetch --locked'

# An installer returning success is not enough if Cargo still hits the shim.
fixture
broken_nextest_shim
env=(NO_RUNNER_AFTER_INSTALL=1)
if setup; then fail 'setup accepted an unusable nextest after install'; fi
env=()
called 'curl -fsSL https://get.nexte.st/0.9.151/linux'
grep -qF 'Cargo cannot run nextest after installation' "$work/output" || fail 'nextest dispatch failure not named'
not_called 'cargo fetch'
not_called 'docker compose -f docker-compose.dev.yml up'

# A file at the Cargo bin path makes mkdir fail even when run as root.
fixture
broken_nextest_shim
ln -s stub "$work/tools/cargo-binstall"
mkdir "$work/home/custom-cargo"
: > "$work/home/custom-cargo/bin"
env=(CARGO_HOME="$work/home/custom-cargo")
if setup; then fail 'setup accepted a blocked Cargo bin directory'; fi
env=()
grep -qF 'setup: cargo-nextest install failed.' "$work/output" || fail 'nextest installation failure not named'
not_called 'cargo binstall'
not_called 'curl'
not_called 'tar -xzf'
not_called 'cargo install'
not_called 'cargo fetch'
not_called 'docker compose -f docker-compose.dev.yml up'

# Already installed: nothing reinstalled. --hooks sets core.hooksPath.
fixture
ln -s stub "$work/tools/cargo-nextest"
ln -s stub "$work/tools/cargo-audit"
setup --hooks || fail 'setup --hooks failed'
called 'cargo-nextest --version'
not_called 'install'
not_called 'curl'
called 'git config core.hooksPath .githooks'

# Non-Debian and a tool missing: named, nothing installed.
fixture
rm "$work/tools/make"
if setup; then fail 'missing make accepted'; fi
grep -qF "'make' is missing" "$work/output" || fail 'missing tool not named'
not_called 'cargo fetch'

# A failed stage prints its message and the log tail; the log is 0600.
fixture
env=(FAIL_AT='cargo fetch --locked')
if setup; then fail 'failed fetch accepted'; fi
env=()
grep -qF 'Locked dependency fetch failed' "$work/output" || fail 'stage message missing'
grep -qF 'simulated failure detail' "$work/output" || fail 'log tail not shown'
[[ $(stat -c %a "$work/repo/target/setup.log") == 600 ]] || fail 'setup.log is not 0600'
not_called 'docker compose -f docker-compose.dev.yml up'

# Unknown flag: usage, exit 2.
fixture
rc=0; setup --bogus || rc=$?
[[ $rc == 2 ]] || fail "unknown flag exited $rc"

# --- Regression tests for port detection ---

# Free 5434, no .env: setup completes and creates .env with the default port.
fixture
port_fixture free
setup || { cat "$work/output"; fail "setup failed when port 5434 free"; }
grep -qF "checking dev stack ports" "$work/output" || fail 'port check not announced'
not_called 'find_free_port'
grep -qxF 'TARGET_DB_PORT=5434' "$work/repo/.env" || fail 'free setup did not persist 5434'
compose_port 5434

# Free 5434, another port configured in .env and free: kept, .env untouched.
fixture
port_fixture free
printf 'SOME_OTHER_KEY=keep-me\nTARGET_DB_PORT=5437\nTARGET_DB_NAME=app\n' > "$work/repo/.env"
chmod 640 "$work/repo/.env"
setup || fail "setup failed with a stale .env and free port: $(<"$work/output")"
[[ $(stat -c %a "$work/repo/.env") == 640 ]] || fail 'atomic .env rewrite did not preserve its mode'
grep -qxF 'TARGET_DB_PORT=5437' "$work/repo/.env" || fail 'a configured free port was replaced'
grep -qxF 'SOME_OTHER_KEY=keep-me' "$work/repo/.env" || fail 'unrelated .env line was dropped'
compose_port 5437

# Occupied 5434 without .env: setup skips 5435 (target-yugabyte's) for 5436.
fixture
port_fixture occupied
setup || fail "setup failed when port 5434 occupied: $(<"$work/output")"
grep -qF "port 5434 occupied" "$work/output" || fail 'occupied port message missing'
grep -qF "using port 5436" "$work/output" || fail 'alternative port message missing'
grep -qxF 'TARGET_DB_PORT=5436' "$work/repo/.env" || fail 'TARGET_DB_PORT not set to alternative 5436 in .env'
compose_port 5436

# Occupied state-db port: that service moves too, and target-db keeps its own.
fixture
: > "$work/repo/occupied/5433"
setup || fail "setup failed when port 5433 occupied: $(<"$work/output")"
grep -qxF 'STATE_DB_PORT=5436' "$work/repo/.env" || fail 'STATE_DB_PORT not moved off a busy port'
compose_port 5434

# The configured port is occupied: rewrite the persisted port and export the
# same value to compose.
fixture
port_fixture occupied
: > "$work/repo/occupied/5437"
printf 'SOME_OTHER_KEY=keep-me\nTARGET_DB_PORT=5437\nTARGET_DB_NAME=app\n' > "$work/repo/.env"
setup || fail "setup failed with an existing .env: $(<"$work/output")"
! grep -qF 'local: can only be used in a function' "$work/output" || fail 'top-level local error in output'
grep -qxF 'TARGET_DB_PORT=5436' "$work/repo/.env" || fail 'existing .env port not replaced with 5436'
grep -qxF 'SOME_OTHER_KEY=keep-me' "$work/repo/.env" || fail 'unrelated .env line was dropped'
compose_port 5436

# A persisted port held by our own running stack is not churned, even when
# the default 5434 is free: re-picking would desync the rendered config from
# the published port. No listener is stopped or rebound.
fixture
port_fixture free
: > "$work/repo/occupied/5435"
printf 'TARGET_DB_PORT=5435\n' > "$work/repo/.env"
env=(PUBLISHED_PORT=5435)
setup || fail "setup churned own-stack port: $(<"$work/output")"
env=()
grep -qxF 'TARGET_DB_PORT=5435' "$work/repo/.env" || fail 'own-stack persisted port rewritten'
grep -qF 'held by the running dev stack' "$work/output" || fail 'own-stack port not identified'
compose_port 5435

# find_free_port failing must abort before compose is started: no silent
# fallback to a port that may be occupied by a foreign listener.
fixture
port_fixture occupied
cat >> "$work/repo/bin/lib/port.sh" <<'PORT'
find_free_port() { return 1; }
PORT
if setup; then fail 'failed find_free_port accepted'; fi
grep -qF 'checking dev stack ports' "$work/output" || fail 'port selection was not announced'
not_called 'docker compose -f docker-compose.dev.yml up'

# A Docker too old for docker-compose.dev.yml is named before anything starts.
for old in 'COMPOSE_VERSION=2.23.0|Docker Compose 2.24' 'ENGINE_VERSION=24.0.9|Docker Engine 25.0' \
  'COMPOSE_VERSION=|Docker Compose 2.24'; do
  fixture
  env=("${old%%|*}")
  if setup; then fail "accepted ${old%%|*}"; fi
  grep -qF "${old#*|} or newer is required" "$work/output" || fail "no version named for ${old%%|*}"
  not_called 'docker compose -f docker-compose.dev.yml up'
done
env=()

# A malformed persisted port is never adopted: it is treated as stale and
# rewritten to the validated default, so compose cannot publish port 0.
fixture
port_fixture free
printf 'TARGET_DB_PORT=05434\n' > "$work/repo/.env"
setup || fail "setup failed with malformed persisted port: $(<"$work/output")"
grep -qxF 'TARGET_DB_PORT=5434' "$work/repo/.env" || fail 'malformed persisted port not repaired'
compose_port 5434

echo 'ok: bin/setup'
