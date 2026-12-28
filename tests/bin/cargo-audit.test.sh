#!/usr/bin/env bash
# .github/scripts/cargo_audit.sh: a fetch that hangs is tried again, and cargo
# audit's own answer is final, a finding above all.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# A cargo that hangs as often as HANGS says, and then exits RC.
cat > "$work/cargo" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
(($(wc -l < "$CALLS") > HANGS)) || exec sleep 30
exit "$RC"
STUB
chmod +x "$work/cargo"

audit() { # <hangs> <rc>: prints "<exit> <calls>"
  local rc=0
  : > "$work/calls"
  PATH="$work:$PATH" CALLS="$work/calls" HANGS=$1 RC=$2 AUDIT_TIMEOUT=1 .github/scripts/cargo_audit.sh > "$work/output" 2>&1 || rc=$?
  echo "$rc $(grep -c '^audit$' "$work/calls")"
}
[[ $(audit 0 0) == '0 1' ]] || fail 'a clean audit'
[[ $(audit 0 1) == '1 1' ]] || fail 'a finding is final, and red'
[[ $(audit 1 0) == '0 2' ]] || fail 'a hung fetch is tried again'
[[ $(audit 2 1) == '1 3' ]] || fail 'a finding after two hung fetches is red'
[[ $(audit 9 0) == '124 3' ]] || fail 'no answer at all must not read as clean'
grep -q 'did not answer, attempt 3 of 3' "$work/output" || fail 'it does not say what happened'
for workflow in ci audit; do
  grep -q 'cargo_audit.sh' ".github/workflows/$workflow.yml" || fail "$workflow.yml audits without it"
done
echo 'ok: cargo_audit.sh'
