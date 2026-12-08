#!/usr/bin/env bash
# Isolated tests for bin/setup: every external tool is a stub recording its
# calls. Pins: the non-Debian path checks instead of installing, a failed
# stage shows the log's tail, prebuilt nextest before compiling it, cargo-audit
# installed, git hooks only on --hooks, and an occupied default target-db port
# resolved to a free one before compose starts.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'kill "${listener_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

fixture() {
  kill "${listener_pid:-}" 2>/dev/null || true
  listener_pid=
  rm -rf "${work:?}/repo" "${work:?}/tools" "${work:?}/home"
  mkdir -p "$work/repo/bin" "$work/tools" "$work/home/.cargo/bin"
  cp bin/setup "$work/repo/bin/"
  mkdir -p "$work/repo/bin/lib"
  cp bin/lib/ports.sh "$work/repo/bin/lib/"
  for tool in bash dirname mkdir tail sleep python3 printf seq mktemp chmod mv; do
    ln -s "$(command -v "$tool")" "$work/tools/$tool"
  done
  cat > "$work/tools/stub" <<'STUB'
#!/usr/bin/env bash
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$CALLS"
if [[ $name == docker && ${1:-} == compose ]]; then
  printf 'env TARGET_DB_PORT=%s\n' "${TARGET_DB_PORT-}" >> "$CALLS"
fi
case "${name} ${1:-}" in
  'uname -s') echo Linux ;;
  'uname -m') echo x86_64 ;;
  'curl -fsSL') echo 'tarball-bytes' ;;
  'tar '*) cat > /dev/null ;;
esac
if [[ "$name $*" == "${FAIL_AT:-}" ]]; then
  echo 'simulated failure detail'
  exit 42
fi
STUB
  chmod +x "$work/tools/stub"
  for tool in cargo docker git cc make openssl curl tar uname cat; do
    ln -s stub "$work/tools/$tool"
  done
  : > "$work/calls"
}

setup() {
  (cd "$work/repo" && env -i PATH="$work/tools" HOME="$work/home" CALLS="$work/calls" "${env[@]}" bash bin/setup "$@") \
    > "$work/output" 2>&1
}
env=()
called() { grep -qxF -- "$1" "$work/calls" || { cat "$work/calls" >&2; fail "missing call: $1"; }; }
not_called() { ! grep -qF -- "$1" "$work/calls" || fail "unexpected call: $1"; }

# Hold a real listener on 127.0.0.1 for the duration of one fixture. An
# already-bound default port is the whole point of the conflict case.
start_listener() {
  python3 - "$1" >/dev/null 2>&1 <<'PY' &
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1])))
s.listen(5)
time.sleep(120)
PY
  listener_pid=$!
  for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then return 0; fi
    sleep 0.02
  done
  fail "could not bind a listener on $1"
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

# Already installed: nothing reinstalled. --hooks sets core.hooksPath.
fixture
ln -s stub "$work/tools/cargo-nextest"
ln -s stub "$work/tools/cargo-audit"
setup --hooks || fail 'setup --hooks failed'
not_called 'install'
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

# Port conflict: a listener on the default target-db port (5434) must not stop
# setup. It picks a free port, exports it to compose, and still starts cleanly.
fixture
printf '# keep me\nUNRELATED_KEY=preserved\n' > "$work/repo/.env"
start_listener 5434
setup || fail "setup failed with port 5434 occupied: $(<"$work/output")"
line=$(grep -m1 -F 'target-db port 5434 busy, using' "$work/output") \
  || fail "port fallback not announced: $(<"$work/output")"
[[ $line =~ using[[:space:]]+([0-9]+) ]] \
  || fail "no alternative port reported: $line"
port_out=${BASH_REMATCH[1]}
[[ $port_out != 5434 ]] || fail 'default target-db port was not replaced'
# bind_port checks the same way find_free_port does: it must really be free.
(exec 3<>"/dev/tcp/127.0.0.1/$port_out") 2>/dev/null \
  && fail "setup chose busy port $port_out" || true
called 'docker compose -f docker-compose.dev.yml up -d --wait'
called "env TARGET_DB_PORT=$port_out"
# The fallback must survive into the fixture repo's .env: later bin scripts
# and the Rust fixtures read that file, not this one-shot setup process.
[[ -f $work/repo/.env ]] || fail 'setup did not write .env'
[[ $(sed -n 's/^TARGET_DB_PORT=//p' "$work/repo/.env") == "$port_out" ]] \
  || fail "persisted TARGET_DB_PORT: $(<"$work/repo/.env")"
# Persistence is an upsert: existing unrelated settings and comments survive.
grep -qxF '# keep me' "$work/repo/.env" || fail 'setup dropped an .env comment'
grep -qxF 'UNRELATED_KEY=preserved' "$work/repo/.env" \
  || fail 'setup dropped an unrelated .env key'
[[ $(grep -c '^TARGET_DB_PORT=' "$work/repo/.env") == 1 ]] \
  || fail 'setup wrote duplicate TARGET_DB_PORT entries'

echo 'ok: bin/setup'
