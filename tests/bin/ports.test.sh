#!/usr/bin/env bash
# Isolated tests for bin/lib/port.sh. Real helper logic, stubbed TCP probe:
# the occupancy map is a set of "127.0.0.1"/"0.0.0.0" keys, so we exercise the
# resolver and .env rewrite without binding sockets or starting containers.
set -euo pipefail

# The caller's exported port values must not pick this fixture's ports. Every
# case sets its own TARGET_DB_PORT (inline for the invalid-input override) and
# the docker stub's published port is set explicitly where it is needed.
unset STATE_DB_PORT TARGET_DB_PORT PERMISSIONS_MYSQL_PORT TARGET_MONGO_PORT \
  TARGET_REDIS_PORT TARGET_DRAGONFLY_PORT TEST_PUBLISHED_PORT

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

cp "$ROOT/bin/lib/port.sh" port.sh
mkdir -p fakebin
# The probe is the only stubbed part: occupied ports fail the connect, free
# ports succeed. Both Docker bind forms count as occupied.
cat > fakebin/fake_probe <<'PROBE'
#!/usr/bin/env bash
port=${3:-${1:-}}   # /dev/tcp/HOST/PORT -> $3, direct PORT -> $1
# strip leading zeros from the probed port before comparison
port=$((10#$port))
probe_file="occupied/$port"
[[ -e $probe_file ]] && exit 1
exit 0
PROBE
chmod +x fakebin/fake_probe
mkdir -p occupied

# Override the connect by defining check_port_available after sourcing? No:
# keep the real function under test, stub /dev/tcp via a wrapper that sources
# the helper with the probe replaced. We instead stub check_port_available
# itself for resolver tests, and separately test the real function with real
# sockets where safe.
cat > resolve.sh <<'RESOLVE'
#!/usr/bin/env bash
set -euo pipefail
. ./port.sh
occupied_dir=occupied

# Stub only the TCP probe. check_port_available's validation, find_free_port's
# loop and reserve_ports' persistence logic are all the real implementations.
check_port_available() {
  local p
  p=$(__dbmcp_validate_port "${1-}") || return 1
  [[ -e "$occupied_dir/$p" ]] && return 1
  return 0
}

case ${1:-} in
  check)
    check_port_available "${2-}"
    ;;
  find)
    find_free_port "${2-}"
    ;;
  reserve)
    reserve_ports
    printf 'EXPORTED=%s\n' "$TARGET_DB_PORT"
    printf 'STATE=%s MYSQL=%s REDIS=%s\n' "$STATE_DB_PORT" "$PERMISSIONS_MYSQL_PORT" "$TARGET_REDIS_PORT" >&2
    ;;
  *)
    exit 2
    ;;
esac
RESOLVE
chmod +x resolve.sh
export PATH="$TMP/fakebin:$PATH"
cat > fakebin/docker <<'DOCKER'
#!/usr/bin/env bash
case "$*" in
  *'ps --status running --services') [[ -z ${TEST_PUBLISHED_PORT:-} ]] || echo target-db ;;
  *'port target-db 5432') echo "0.0.0.0:$TEST_PUBLISHED_PORT" ;;
esac
DOCKER
chmod +x fakebin/docker

pass=0
fail=0
ok() { printf 'ok: %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=$((fail + 1)); }
occ() { : > "occupied/$1"; }

# Hold a non-default loopback address while exercising the real wildcard bind.
if python3 - <<'PY'
import socket, subprocess
with socket.socket() as listener:
    listener.bind(('127.0.0.2', 0))
    listener.listen()
    port = str(listener.getsockname()[1])
    result = subprocess.run(['bash', '-c', '. ./port.sh; check_port_available "$1"', '_', port])
    if result.returncode != 1:
        raise SystemExit('wildcard probe did not detect the address-specific listener')
PY
then ok 'real wildcard probe detects address-specific listener'; else bad 'real wildcard probe misses address-specific listener'; fi

status=0
PYTHONHOME="$TMP/nonexistent" bash -c '. ./port.sh; check_port_available 5434' >/dev/null 2>&1 || status=$?
if [[ $status == 2 ]]; then ok 'interpreter failure is a probe error'; else bad "interpreter failure returned $status"; fi

# check_port_available: strict input, inverse of the probe.
for p in '' 0 65536 99999 0123 '1a' '-1' ' 1' 1.2; do
  if PATH="$TMP:$PATH" ./resolve.sh check "$p" >/dev/null 2>&1; then
    bad "check_port_available rejects invalid '$p'"
  else
    ok "check_port_available rejects invalid '$p'"
  fi
done
if ./resolve.sh check 5434; then ok 'free port reported available'; else bad 'free port reported available'; fi
occ 5434
if ./resolve.sh check 5434; then bad 'occupied port reported available'; else ok 'occupied port reported available'; fi
if ./resolve.sh check 65535; then ok 'boundary 65535 available'; else bad 'boundary 65535 available'; fi

# find_free_port: no fallback onto an occupied port.
occ 5435
occ 5436
got=$(./resolve.sh find 5434)
[[ $got == 5437 ]] && ok 'consecutive occupied ports skip to next free' || bad "consecutive occupied ports: got $got"
occ 65535
if ./resolve.sh find 65535 >/dev/null 2>&1; then bad 'out-of-range scan fails closed'; else ok 'out-of-range scan fails closed'; fi

# reserve_ports on a fresh box. No listener is left over from the scan cases.
rm -rf occupied; mkdir -p occupied
: > .env
printf 'OTHER=value\n' >> .env
chmod 640 .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5434' ]] && ok 'fresh port 5434 exported' || bad "fresh port: $out"
grep -qx 'TARGET_DB_PORT=5434' .env && ok 'fresh port persisted' || bad 'fresh port not persisted'
grep -qx 'OTHER=value' .env && ok 'other .env keys preserved' || bad 'other .env keys lost'
[[ $(stat -c %a .env) == 640 ]] && ok '.env mode preserved' || bad '.env mode changed'

# Verify the final content is present before applying a read-only mode.
printf 'OTHER=value\n' > .env
chmod 444 .env
cat > fakebin/chmod <<'STUB'
#!/usr/bin/env bash
grep -q '^STATE_DB_PORT=' "$2" || exit 1
exec /bin/chmod "$@"
STUB
/bin/chmod +x fakebin/chmod
if ./resolve.sh reserve >/dev/null 2>&1 && [[ $(stat -c %a .env) == 444 ]]; then
  ok 'read-only mode applied after final write'
else
  bad 'read-only mode applied before final write'
fi
rm fakebin/chmod
/bin/chmod 640 .env

printf 'TARGET_DB_PORT=5434\nOTHER=value\nTARGET_DB_PORT=5435\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
if [[ $out == 'EXPORTED=5434' && $(grep -c '^TARGET_DB_PORT=' .env) == 1 ]] && grep -qx 'TARGET_DB_PORT=5434' .env; then
  ok 'duplicate ports normalized to selected port'
else
  bad 'duplicate ports not normalized'
fi

# Foreign occupant of the default moves to the next free, never back onto an
# occupied port.
occ 5434
occ 5435
occ 5436
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5437' ]] && ok 'occupied default moves to next free' || bad "occupied default: $out"
grep -qx 'TARGET_DB_PORT=5437' .env && ok 'chosen port persisted' || bad 'chosen port not persisted'

# A persisted port held by our own stack must not be churned, even though the
# default is now free. This pins the config-vs-published-port regression.
: > occupied/5437
rm -f occupied/5434
export TEST_PUBLISHED_PORT=5437
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5437' ]] && ok 'own-stack persisted port not churned' || bad "own-stack port churned: $out"
unset TEST_PUBLISHED_PORT

# A configured port is deliberate: kept while it is free, whatever the default.
rm -f occupied/5434
printf 'TARGET_DB_PORT=6300\nOTHER=value\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=6300' ]] && ok 'configured free port kept' || bad "configured free port: $out"
grep -qx 'TARGET_DB_PORT=6300' .env && ok '.env port untouched' || bad 'configured .env port rewritten'

# Every service of the default stack moves off a busy port, not only target-db,
# and never onto a port another service is meant to get: 5434 is target-db's,
# 5435 target-yugabyte's. STATE_DB_URL, which the tests and bin/run read before
# STATE_DB_PORT, moves along; a URL that names another server does not.
rm -rf occupied; mkdir -p occupied
occ 5433; occ 3307; occ 6380
cat > .env <<'ENV'
STATE_DB_PORT=5433
STATE_DB_URL=postgres://gateway:p@localhost:5433/gateway
PERMISSIONS_DB_DSN=mysql://p:p@localhost:5433/x
ENV
out=$(./resolve.sh reserve 2>&1 >/dev/null | tail -1)
[[ $out == 'STATE=5436 MYSQL=3308 REDIS=6382' ]] && ok 'every busy service moved past the others' || bad "moved: $out"
grep -qx 'STATE_DB_PORT=5436' .env && grep -qx 'STATE_DB_URL=postgres://gateway:p@localhost:5436/gateway' .env \
  && ok 'STATE_DB_URL follows the state port' || bad "state port and URL disagree: $(<.env)"
grep -qx 'PERMISSIONS_DB_DSN=mysql://p:p@localhost:5433/x' .env && ok 'other URLs untouched' || bad 'another URL was rewritten'
# So do the other two URLs the tests read before the port.
rm -rf occupied; mkdir -p occupied
occ 5434; occ 3307
cat > .env <<'ENV'
TARGET_DB_URL=postgres://app:p@127.0.0.1:5434/app?sslmode=disable
PERMISSIONS_DB_DSN=mysql://p:p@localhost:3307/permissions
# PERMISSIONS_DB_DSN=mysql://p:p@localhost:3307/commented
ENV
./resolve.sh reserve >/dev/null 2>&1
grep -qx 'TARGET_DB_URL=postgres://app:p@127.0.0.1:5436/app?sslmode=disable' .env \
  && ok 'TARGET_DB_URL follows the target port' || bad "target port and URL disagree: $(<.env)"
grep -qx 'PERMISSIONS_DB_DSN=mysql://p:p@localhost:3308/permissions' .env \
  && ok 'PERMISSIONS_DB_DSN follows the MySQL port' || bad "MySQL port and DSN disagree: $(<.env)"
# Whatever the URL leaves out or a shell needs around it, and nothing that only
# looks alike.
moves() {
  printf 'TARGET_DB_URL=%s\n' "$1" > .env
  ./resolve.sh reserve >/dev/null 2>&1
  if grep -qxF "TARGET_DB_URL=$2" .env; then ok "$1 -> $2"; else bad "$1 became $(grep URL .env)"; fi
}
moves 'postgres://localhost:5434/app?user=app' 'postgres://localhost:5436/app?user=app'
moves 'postgres://app:p@localhost:5434?sslmode=disable' 'postgres://app:p@localhost:5436?sslmode=disable'
moves 'postgres://localhost:5434' 'postgres://localhost:5436'
moves '"postgres://app@[::1]:5434/app?a=1&b=2"' '"postgres://app@[::1]:5436/app?a=1&b=2"'
for other in postgres://localhost:54340/app 'postgres://db.example.invalid:5434/app' \
  'postgres://db.example.invalid/app?host=x@localhost:5434' postgres://notlocalhost:5434/app \
  postgres://localhost:5434@db.example.invalid/app postgres://app:localhost:5434@db.example.invalid:5434/app \
  postgres://localhost:5434x@db.example.invalid/app postgres://localhost:5434,db.example.invalid:5434/app; do
  moves "$other" "$other"
done
printf 'PERMISSIONS_DB_DSN=mysql://p:p@db.example.invalid:3307/x\n' > .env
./resolve.sh reserve >/dev/null 2>&1
grep -qx 'PERMISSIONS_DB_DSN=mysql://p:p@db.example.invalid:3307/x' .env \
  && ok 'remote PERMISSIONS_DB_DSN untouched' || bad 'remote PERMISSIONS_DB_DSN rewritten'

# A free port goes to one service only: nothing listens yet when the next one is
# asked for. A port that merely starts with a default's digits stays reserved.
rm -rf occupied; mkdir -p occupied
printf 'STATE_DB_PORT=5434\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5436' ]] && grep -qx 'STATE_DB_PORT=5434' .env && ok 'one port, one service' || bad "two services on one port: $out"
printf 'STATE_DB_PORT=7000\nTARGET_DB_PORT=7000\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5434' ]] && ok 'two configured alike are told apart' || bad "both configured on 7000: $out"
printf 'STATE_DB_URL=postgres://g:p@db.example.invalid:5433/gateway\n' > .env
./resolve.sh reserve >/dev/null 2>&1
grep -qx 'STATE_DB_URL=postgres://g:p@db.example.invalid:5433/gateway' .env \
  && ok 'remote STATE_DB_URL untouched' || bad 'remote STATE_DB_URL rewritten'
rm -rf occupied; mkdir -p occupied; occ 5435; occ 5436; occ 5437

# Invalid requested port fails closed: no .env rewrite, no export.
printf 'TARGET_DB_PORT=5434\n' > .env
if TARGET_DB_PORT=65536 ./resolve.sh reserve >/dev/null 2>&1; then
  bad 'invalid requested port fails closed'
else
  ok 'invalid requested port fails closed'
fi
grep -qx 'TARGET_DB_PORT=5434' .env && ok 'invalid input left .env untouched' || bad 'invalid input rewrote .env'

# A foreign listener on a persisted port is not evidence of ownership.
printf 'TARGET_DB_PORT=5437\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5434' ]] && ok 'foreign persisted listener not reused' || bad "foreign listener reused: $out"

# A symlink must never be replaced with a world-readable copy of its target.
rm .env
printf 'SECRET=private\n' > private
chmod 600 private
ln -s private .env
if ./resolve.sh reserve >/dev/null 2>&1; then bad 'symlink accepted'; else ok 'symlink rejected'; fi
[[ -L .env && $(stat -c %a private) == 600 ]] && ok 'private target unchanged' || bad 'private target changed'
rm .env

# A failed read must not truncate or replace an existing environment file.
printf 'OTHER=preserve\n' > .env
cat > fakebin/cat <<'STUB'
#!/usr/bin/env bash
if compgen -G '.env.tmp.*' >/dev/null; then : > cat-failed; exit 1; fi
exec /bin/cat "$@"
STUB
chmod +x fakebin/cat
if ./resolve.sh reserve >/dev/null 2>&1; then bad 'read error ignored'; else ok 'read error aborts'; fi
if [[ -e cat-failed && $(<.env) == 'OTHER=preserve' ]]; then
  ok 'rewrite read error preserves file'
else
  bad 'rewrite read error was not reached or replaced file'
fi
rm -f fakebin/cat cat-failed

# Force the temporary file's writes to fail without changing the original.
cat > fakebin/mktemp <<'STUB'
#!/usr/bin/env bash
ln -s /dev/full .env.tmp.fail
printf '%s\n' .env.tmp.fail
STUB
chmod +x fakebin/mktemp
if ./resolve.sh reserve >/dev/null 2>&1; then bad 'write error ignored'; else ok 'write error aborts'; fi
[[ $(<.env) == 'OTHER=preserve' && ! -e .env.tmp.fail ]] && ok 'write error preserves file and cleans temporary' || bad 'write error damaged file or left temporary'
rm fakebin/mktemp

# Unexpected probe errors abort the scan rather than being mistaken for busy.
cat >> port.sh <<'STUB'
check_port_available() { [[ $1 == 5434 ]] && return 2; return 0; }
STUB
# resolve.sh overrides the probe, so exercise the helper directly.
status=0
out=$(bash -c '. ./port.sh; find_free_port 5434' 2>/dev/null) || status=$?
if [[ $status == 2 && -z $out ]]; then ok 'probe error propagated'; else bad "probe error returned $status, output '$out'"; fi

printf 'ports.test.sh: %s passed, %s failed\n' "$pass" "$fail"
(( fail == 0 ))
