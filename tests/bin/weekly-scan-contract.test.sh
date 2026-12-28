#!/usr/bin/env bash
# Pin the weekly image-scan contract: advisory job, blocking Trivy verdict.
# The scan step is extracted from the real workflow and executed against stub
# fixtures, so weakening --exit-code or swallowing rc fails this test, and so
# does taking a scan that did not run (Trivy's own exit 1) for a finding.
set -euo pipefail
cd "$(dirname "$0")/../.."

pass=0
failed=0

ok() {
  pass=$((pass + 1))
}

bad() {
  printf 'FAIL: %s\n' "$1"
  failed=$((failed + 1))
}

assert_has() {
  local label=$1 file=$2 needle=$3
  if grep -qF -- "$needle" "$file"; then ok; else bad "$label: missing '$needle'"; fi
}

assert_lacks() {
  local label=$1 file=$2 needle=$3
  if grep -qF -- "$needle" "$file"; then bad "$label: unexpected '$needle'"; else ok; fi
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

workflow=.github/workflows/weekly.yml

# Static contract, applied to the checked-in workflow and to the fixtures.
check_contract() {
  local label=$1 file=$2
  assert_has "$label" "$file" 'image-scan:'
  assert_has "$label" "$file" 'platform: [linux/amd64, linux/arm64]'
  assert_has "$label" "$file" 'fail-fast: false'
  assert_has "$label" "$file" 'PLATFORM: ${{ matrix.platform }}'
  assert_has "$label" "$file" 'image="ghcr.io/${GITHUB_REPOSITORY,,}:latest"'
  assert_has "$label" "$file" 'aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c'
  assert_has "$label" "$file" '--platform "$PLATFORM"'
  assert_has "$label" "$file" '--ignore-unfixed'
  assert_has "$label" "$file" '--severity HIGH,CRITICAL'
  assert_has "$label" "$file" '--exit-code 3'
  assert_has "$label" "$file" '| tee -a "$GITHUB_STEP_SUMMARY" || rc=$?'
}

# Extract the scan step's `run:` block from the YAML, not from a copy kept here:
# a second copy let the fixture pass while the workflow drifted.
extract_scan_step() {
  local file=$1 destination=$2
  awk '
    function indentation(line) {
      match(line, /[^[:space:]]/)
      return RSTART ? RSTART - 1 : length(line)
    }
    /^[[:space:]]*-[[:space:]]+name:[[:space:]]+trivy image scan / {
      scan_step = 1
      next
    }
    scan_step && /^[[:space:]]+run:[[:space:]]*\|[[:space:]]*$/ {
      run_indentation = indentation($0)
      in_run_block = 1
      next
    }
    in_run_block {
      if ($0 !~ /^[[:space:]]*$/ && indentation($0) <= run_indentation) {
        exit
      }
      print substr($0, run_indentation + 3)
    }
  ' "$file" > "$destination"
  if [[ ! -s $destination ]]; then
    bad "$file: could not extract the trivy scan step"
  fi
}

# Reject any invocation that does not exactly match the scan contract before
# returning the fixture's Trivy status.
make_stubs() {
  local bin=$1
  mkdir -p "$bin"
  cat > "$bin/docker" <<'STUB'
#!/usr/bin/env bash
expected=(run --rm
  'aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c'
  image --no-progress --platform "$EXPECTED_PLATFORM" --ignore-unfixed
  --severity HIGH,CRITICAL --exit-code 3
  'ghcr.io/developerz-ai/db-mcp-gateway:latest')
actual=("$@")
printf '%s\n' "$@" > "$SCAN_ARGV"
if [[ $# != ${#expected[@]} ]]; then
  printf 'unexpected docker argument count: %s\n' "$#" >&2
  exit 97
fi
for ((i = 0; i < ${#expected[@]}; i++)); do
  if [[ ${actual[i]} != "${expected[i]}" ]]; then
    printf 'unexpected docker argument at position %s\n' "$((i + 1))" >&2
    exit 97
  fi
done
printf '%s\n' "$SCAN_OUTPUT"
echo x >> "$SCAN_ARGV.attempts"
(( $(wc -l < "$SCAN_ARGV.attempts") <= ${SCAN_FAILS:-0} )) && exit 1
exit "$SCAN_RC"
STUB
  printf '#!/usr/bin/env bash\n' > "$bin/sleep"
  chmod +x "$bin/docker" "$bin/sleep"
}

# Run the extracted step with fixture environment; return its rc.
run_scan() {
  local label=${1////-} rc=0
  local output="$work/$label.output"
  (
    PATH="$work/bin:$PATH" \
    GITHUB_REPOSITORY=developerz-ai/db-mcp-gateway \
    GITHUB_STEP_SUMMARY="$work/$label.summary" \
    PLATFORM="$2" \
    EXPECTED_PLATFORM="$2" \
    SCAN_ARGV="$work/$label.argv" \
    SCAN_OUTPUT="$3" \
    SCAN_RC="$4" \
    bash "$work/scan.sh"
  ) > "$output" 2>&1 || rc=$?
  printf '%s\n' "$rc"
}

# Build a workflow fixture from the real one, optionally mutating one line of
# the scan step, then run both platforms through its extracted step.
exercise_workflow() {
  local label=$1 source=$2 expected=$3 platform rc
  extract_scan_step "$source" "$work/scan.sh"
  for platform in linux/amd64 linux/arm64; do
    rc=$(run_scan "$label-$platform" "$platform" 'HIGH: CVE-2026-84782' 3)
    if [[ $rc == "$expected" ]]; then ok; else bad "$label $platform: expected exit $expected, got $rc"; fi
  done
  # Clean Trivy result must not be turned into a failure by the tee wrapper.
  rc=$(run_scan "$label-clean" linux/amd64 'no findings' 0)
  if [[ $rc == 0 ]]; then ok; else bad "$label clean: expected exit 0, got $rc"; fi
  for platform in linux/amd64 linux/arm64; do
    if [[ -f $work/${label//\//-}-${platform//\//-}.argv ]]; then
      ok
    else
      bad "$label $platform: docker stub was not invoked"
    fi
  done
}

make_stubs "$work/bin"

# Positive fixture: the checked-in workflow. Static assertions alone are not
# enough: a `|| true` after the pipeline or a dropped `exit $rc` passes them
# while making a HIGH finding green.
check_contract 'workflow' "$workflow"
# The matrix is paid for by the scan step itself: exercise both platforms.
for platform in linux/amd64 linux/arm64; do
  assert_has 'workflow matrix' "$workflow" "$platform"
done
exercise_workflow 'workflow' "$workflow" 1

# A scan that cannot run is tried again; one that never ran is red, and says so
# instead of naming the image.
rc=$(SCAN_FAILS=2 run_scan retried linux/amd64 'no database' 0)
if [[ $rc == 0 && $(wc -l < "$work/retried.argv.attempts") == 3 ]]; then ok; else bad "two failed attempts, then a clean scan: got $rc"; fi
rc=$(SCAN_FAILS=9 run_scan never linux/amd64 'no database' 0)
if [[ $rc == 1 && $(wc -l < "$work/never.argv.attempts") == 3 ]]; then ok; else bad "a scan that never ran: expected exit 1 after 3 attempts, got $rc"; fi
assert_has 'never ran' "$work/never.output" 'the scan did not run'
assert_lacks 'never ran' "$work/never.output" 'the next release has to carry the fix'
assert_has 'finding' "$work/workflow-linux-amd64.output" 'the next release has to carry the fix'

# Mutation fixture: the scan rc is swallowed. Static assertions alone would
# not notice, so the fail-open verdict is pinned by executing the mutant too.
cp "$workflow" "$work/fail-open.yml"
python3 - "$work/fail-open.yml" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
old = '              | tee -a "$GITHUB_STEP_SUMMARY" || rc=$?\n'
new = '              | tee -a "$GITHUB_STEP_SUMMARY" || true\n'
if old not in source:
    raise SystemExit('could not mutate the trivy exit-code propagation')
path.write_text(source.replace(old, new, 1))
PY
exercise_workflow 'fail-open fixture' "$work/fail-open.yml" 0

# Malformed invocations must be rejected, not treated as Trivy findings.
for mutation in exit-code platform; do
  python3 - "$workflow" "$work/$mutation.yml" "$mutation" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text()
old, new = {
    'exit-code': ('--exit-code 3 ', '--exit-code 30 '),
    'platform': ('            docker run --rm', '            PLATFORM=linux/amd64\n            docker run --rm'),
}[sys.argv[3]]
if old not in source:
    raise SystemExit(f'could not mutate {sys.argv[3]}')
Path(sys.argv[2]).write_text(source.replace(old, new, 1))
PY
  extract_scan_step "$work/$mutation.yml" "$work/scan.sh"
  rc=$(run_scan "mutation-$mutation" linux/arm64 'finding' 3)
  if [[ $rc == 1 ]] && grep -qF 'did not run (exit 97)' "$work/mutation-$mutation.output"; then ok; else bad "$mutation mutation: expected rejection 97, got $rc"; fi
done

printf 'weekly image-scan contract: %s passed, %s failed\n' "$pass" "$failed"
if (( failed > 0 )); then exit 1; fi
