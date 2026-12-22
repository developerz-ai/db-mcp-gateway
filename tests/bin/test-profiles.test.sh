#!/usr/bin/env bash
# bin/test-yugabyte and bin/test-k8s with stub docker and nextest: the runner's
# exit code survives, the verdict is the last line, a stack that never becomes
# healthy, or runs on another port than asked for, is 75 and not a red change,
# and bin/test-k8s removes the cluster token it wrote.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n--- output\n%s\n' "$1" "$(cat "$work/out" 2>/dev/null)" >&2; exit 1; }

mkdir -p "$work/repo/bin" "$work/tools" "$work/tmp"
cp bin/test-yugabyte bin/test-k8s "$work/repo/bin/"
cp -r bin/lib "$work/repo/bin/"
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *' up -d --wait '*) exit "${UP_RC:-0}" ;;
  *' ps -a '*) echo 'state-db running unhealthy' ;;
  *' config state-db target-'*) printf '  state-db:\n        target: 5432\n        published: "%s"\n' "${STATE_DB_PORT:-5433}" ;;
  *' ps --format '*) echo 'state-db 127.0.0.1:5433->5432/tcp' ;;
  *' create token '*) echo not-a-real-token ;;
esac
STUB
cat > "$work/tools/cargo" <<'STUB'
#!/usr/bin/env bash
echo "cargo $*"
echo "${TARGET_K8S_TOKEN_FILE:-}" > "$SEEN"
[[ -z ${TARGET_K8S_TOKEN_FILE:-} || -s $TARGET_K8S_TOKEN_FILE ]] || exit 9
echo '     Summary [   1.0s] 2 tests run: 2 passed, 0 skipped'
exit "${CARGO_RC:-0}"
STUB
printf '#!/usr/bin/env bash\n' > "$work/tools/cargo-nextest"
chmod +x "$work/tools/"*

run() {
  local script=$1
  shift
  rc=0
  (cd "$work/repo" && env -u GITHUB_ACTIONS -u DBMCP_VERBOSE PATH="$work/tools:$PATH" TMPDIR="$work/tmp" SEEN="$work/seen" \
    DBMCP_NO_QUEUE=1 "$@" bash "bin/$script" extra_filter) > "$work/out" 2>&1 || rc=$?
}

for script in test-yugabyte test-k8s; do
  run "$script" A=b
  [[ $rc == 0 && $(tail -1 "$work/out") == "bin/$script: PASSED in "*'2 tests run: 2 passed, 0 skipped'* ]] || fail "$script green (rc=$rc)"
  run "$script" CARGO_RC=100
  [[ $rc == 100 && $(tail -1 "$work/out") == "bin/$script: FAILED (exit 100) in "* ]] || fail "$script red (rc=$rc)"
  run "$script" UP_RC=1
  [[ $rc == 75 && $(tail -1 "$work/out") == "bin/$script: NOT RUN (exit 75) in "* ]] || fail "$script unhealthy (rc=$rc)"
  grep -qF 'state-db running unhealthy' "$work/out" || fail "$script does not name the unhealthy service"
  run "$script" STATE_DB_PORT=5443
  [[ $rc == 75 ]] && grep -q 'not published where .*: state-db:5443$' "$work/out" && ! grep -q '^cargo' "$work/out" \
    || fail "$script dials a port nothing is published on (rc=$rc)"
done
run test-k8s A=b
[[ -s $work/seen && ! -e $(<"$work/seen") ]] || fail 'the cluster token outlived the run'
! grep -qF not-a-real-token "$work/out" "$work/repo/target/logs/"* || fail 'the cluster token was printed'

echo 'ok: bin/test-yugabyte, bin/test-k8s'
