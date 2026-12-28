#!/usr/bin/env bash
# Every script in bin/ answers `--help` before it does anything: the header
# comment, its manual, and exit 0, or its usage line and exit 2. None starts a
# container, compiles or takes a turn in a queue to do so.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/tools"
for tool in cargo rustc docker gh heavy flock curl npm; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "%s/calls"\nexit 9\n' "$tool" "$work" > "$work/tools/$tool"
done
chmod +x "$work/tools/"*

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

for script in bin/*; do
  # The gateway's own `mint-service-token --help` answers for this one.
  [[ -f $script && -x $script && $script != bin/mint-service-token ]] || continue
  : > "$work/calls"
  rc=0
  (cd tests && PATH="$work/tools:$PATH" "../$script" --help) > "$work/out" 2>&1 || rc=$?
  case $rc in
    0) (( $(wc -l < "$work/out") > 3 )) && grep -qF "$script" "$work/out" || fail "$script --help is not its manual: $(<"$work/out")" ;;
    2) grep -q "^usage: $script" "$work/out" || fail "$script --help does not say how to use it: $(<"$work/out")" ;;
    *) fail "$script --help exited $rc: $(<"$work/out")" ;;
  esac
  [[ ! -s $work/calls ]] || fail "$script --help did something: $(<"$work/calls")"
done

# The gate takes no paths: one that is given is not quietly ignored.
for script in bin/check bin/ci; do
  rc=0
  PATH="$work/tools:$PATH" "$script" src > "$work/out" 2>&1 || rc=$?
  [[ $rc == 2 && ! -s $work/calls ]] || fail "$script src exited $rc or did something: $(<"$work/out")"
done

echo 'ok: bin/* --help'
