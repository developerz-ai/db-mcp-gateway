#!/usr/bin/env bash
# Isolated stubbed tests for bin/dev port reservation. Real bin/dev logic,
# stubbed compose, stubbed TCP probe. No container is started or stopped.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
mkdir -p bin/lib fakebin occupied

cp "$ROOT/bin/dev" bin/dev
cp "$ROOT/bin/lib/port.sh" bin/lib/port.sh
cp "$ROOT/bin/lib/dotenv.sh" bin/lib/dotenv.sh

# Stubbed TCP probe: occupancy is a marker file per port. Both 127.0.0.1 and
# 0.0.0.0 listeners count as occupied (the real helper checks 127.0.0.1).
cat > bin/lib/port_probe_stub <<'STUB'
# sourced by the port helper override below
:
STUB
# Patch only check_port_available's socket line by defining a wrapper after
# the helper loads: dev sources port.sh at runtime, so override via a stub
# copy that keeps every other line of the real helper intact.
python3 - "$ROOT/bin/lib/port.sh" <<'PY'
import sys
src = open(sys.argv[1]).read()
needle = '''# A successful TCP connect means somebody listens on 127.0.0.1 or 0.0.0.0
# (how Docker publishes ports). The contract is the inverse of the connect.
check_port_available() {
  local port
  port=$(__dbmcp_validate_port "${1-}") || return 1
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    return 1
  fi
  return 0
}
'''
replacement = '''# Stub probe for tests: a marker file means "a listener holds this port".
# All validation, scanning and persistence remain from the real helper.
check_port_available() {
  local port
  port=$(__dbmcp_validate_port "${1-}") || return 1
  [[ -e "occupied/$port" ]] && return 1
  return 0
}
'''
assert needle in src, "port.sh probe block changed; update this fixture"
open("bin/lib/port.sh", "w").write(src.replace(needle, replacement))
PY

cat > fakebin/docker <<'DOCKER'
#!/usr/bin/env bash
printf 'compose args: %s\n' "$*"
if [[ ${1:-} == compose ]]; then
  printf 'PUBLISHED=%s\n' "${TARGET_DB_PORT:-unset}"
  printf 'ENVFILE_PORT=%s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null || echo missing)"
  # Mirror compose interpolation from the .env, as docker compose would.
  printf 'INTERPOLATED=%s\n' "$(grep '^TARGET_DB_PORT=' .env 2>/dev/null | cut -d= -f2 || echo missing)"
fi
exit 0
DOCKER
chmod +x fakebin/docker
export PATH="$TMP/fakebin:$PATH"

pass=0
fail=0
ok() { printf 'ok: %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=$((fail + 1)); }

run_dev() { PATH="$TMP/fakebin:$PATH" ./bin/dev up > out.txt 2>&1; }

# Free default: 5434 for compose, .env, and the Rust fixtures.
printf 'OTHER=value\n' > .env
chmod 640 .env
run_dev || bad "dev up exited $?"
grep -q 'PUBLISHED=5434' out.txt && ok 'free 5434 published by compose' || bad "free 5434 not published: $(cat out.txt)"
grep -qx 'TARGET_DB_PORT=5434' .env && ok 'free 5434 persisted' || bad 'free 5434 not persisted'
[[ $(stat -c %a .env) == 640 ]] && ok '.env mode preserved' || bad '.env mode changed'

# Occupied default: next free port is chosen and reaches compose and .env.
: > occupied/5434
printf 'OTHER=value\n' > .env
run_dev || bad "dev up exited $?"
grep -q 'PUBLISHED=5435' out.txt && ok 'occupied 5434 moves compose to 5435' || bad "compose port wrong: $(cat out.txt)"
grep -qx 'TARGET_DB_PORT=5435' .env && ok 'occupied 5434 persists 5435' || bad '5435 not persisted'
grep -q 'INTERPOLATED=5435' out.txt && ok 'compose interpolates persisted port' || bad 'compose interpolation mismatch'

# A persisted port held by our own stack must not be churned.
printf 'TARGET_DB_PORT=5436\nOTHER=value\n' > .env
: > occupied/5436
run_dev || bad "dev up exited $?"
grep -q 'PUBLISHED=5436' out.txt && ok 'own-stack port kept' || bad "own-stack port churned: $(cat out.txt)"

# Non-up subcommands must not touch .env at all.
printf 'OTHER=value\n' > .env
PATH="$TMP/fakebin:$PATH" ./bin/dev ps > out.txt 2>&1 || bad "dev ps exited $?"
grep -qx 'TARGET_DB_PORT=' .env && bad 'dev ps wrote .env' || ok 'non-up dev subcommand leaves .env alone'

# A failed port resolution aborts before compose is invoked.
cat > fakebin/fake_fail <<'FAIL'
#!/usr/bin/env bash
exit 1
FAIL
chmod +x fakebin/fake_fail
cat >> bin/lib/port.sh <<'STUB'
# Simulate a failed search without looping through the whole port range.
find_free_port() { return 1; }
STUB
rm -f out.txt
if PATH="$TMP/fakebin:$PATH" ./bin/dev up > out.txt 2>&1; then
  bad 'failed port resolution did not abort'
else
  ok 'failed port resolution aborted'
fi
if grep -q 'compose args:' out.txt; then bad 'compose ran after resolution failure'; else ok 'compose skipped on resolution failure'; fi

printf 'dev.test.sh: %s passed, %s failed\n' "$pass" "$fail"
(( fail == 0 ))
