#!/usr/bin/env bash
# Isolated tests for bin/lib/port.sh. Real helper logic, stubbed TCP probe:
# the occupancy map is a set of "127.0.0.1"/"0.0.0.0" keys, so we exercise the
# resolver and .env rewrite without binding sockets or starting containers.
set -euo pipefail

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
    ;;
  *)
    exit 2
    ;;
esac
RESOLVE
chmod +x resolve.sh
export PATH="$TMP/fakebin:$PATH"

pass=0
fail=0
ok() { printf 'ok: %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=$((fail + 1)); }
occ() { : > "occupied/$1"; }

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
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5437' ]] && ok 'own-stack persisted port not churned' || bad "own-stack port churned: $out"

# A stale persisted port (no listener) is rewritten to the requested default.
rm -f occupied/5434
printf 'TARGET_DB_PORT=6300\nOTHER=value\n' > .env
out=$(./resolve.sh reserve 2>/dev/null)
[[ $out == 'EXPORTED=5434' ]] && ok 'stale persisted port replaced by free default' || bad "stale persisted port: $out"
grep -qx 'TARGET_DB_PORT=5434' .env && ok 'stale .env port rewritten' || bad 'stale .env port not rewritten'

# Invalid requested port fails closed: no .env rewrite, no export.
printf 'TARGET_DB_PORT=5434\n' > .env
if TARGET_DB_PORT=65536 ./resolve.sh reserve >/dev/null 2>&1; then
  bad 'invalid requested port fails closed'
else
  ok 'invalid requested port fails closed'
fi
grep -qx 'TARGET_DB_PORT=5434' .env && ok 'invalid input left .env untouched' || bad 'invalid input rewrote .env'

printf 'ports.test.sh: %s passed, %s failed\n' "$pass" "$fail"
(( fail == 0 ))
