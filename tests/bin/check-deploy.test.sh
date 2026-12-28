#!/usr/bin/env bash
# bin/check-deploy: runs promtool (rules + rule tests), helm lint, the chart's
# refusals and kubeconform (on the rendered chart, the chart with each other
# top-level key null, and the kustomize base) through digest-pinned images,
# deploy/ mounted read-only; a failing stage fails the run before the next one;
# a refused value that renders, or fails outside the chart's own check, fails
# the run, and so does a null key that does not render; no Docker is exit 75.
# Docker is a stub: the real run is CI's `deploy` job.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

values=deploy/helm/db-mcp-gateway/values.yaml
mkdir -p "$work/repo/bin/lib" "$work/repo/${values%/*}" "$work/tools"
cp bin/check-deploy "$work/repo/bin/"
cp bin/lib/{help,report}.sh "$work/repo/bin/lib/"
printf '%s\n' 'image:' '  tag: ""' '# note:' 'configCheck:' '  enabled: false' 'tolerations: []' > "$work/repo/$values"
for tool in bash dirname mktemp mkdir find rm grep cat tr id; do
  ln -s "$(command -v "$tool")" "$work/tools/$tool"
done
printf '#!/usr/bin/env bash\n' > "$work/tools/sleep"
chmod +x "$work/tools/sleep"
cat > "$work/tools/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CALLS"
[[ -n ${FAIL_ON:-} && $* == *"$FAIL_ON"* ]] && exit 3
if [[ $* == *' --set '* && $* != *' --set '@(configCheck|tolerations)=null ]]; then
  [[ -n ${RENDERS:-} ]] && exit 0
  key=$*; key=${key##* --set }; key=${key%%=*}
  case $key in
    tls) own='- (root): tls is required' ;;
    tls.enabled) own='- tls: enabled is required' ;;
    *) own="Error: execution error at (db-mcp-gateway/templates/x.yaml:1:1): $key must be set" ;;
  esac
  echo "${REFUSAL:-$own}" >&2
  exit 1
fi
if [[ $* == *kubeconform* && $(grep -c kubeconform "$CALLS") -le ${DOWNLOADS_FAIL:-0} ]]; then
  echo 'stdin - Certificate x failed validation: failed downloading schema at https://x: EOF'
  exit 1
fi
[[ $* == *' template '* || $* == *' kustomize '* ]] && echo 'kind: Service'
exit 0
STUB
chmod +x "$work/tools/docker"

check() {
  : > "$work/calls"
  (cd "$work/repo" && env -i PATH="$work/tools" CALLS="$work/calls" ${FAIL_ON:+FAIL_ON="$FAIL_ON"} \
    ${DOWNLOADS_FAIL:+DOWNLOADS_FAIL="$DOWNLOADS_FAIL"} ${RENDERS:+RENDERS=1} ${REFUSAL:+REFUSAL="$REFUSAL"} bash bin/check-deploy) > "$work/out" 2>&1
}

check || fail "bin/check-deploy failed: $(<"$work/out")"
[[ $(tail -1 "$work/out") == 'bin/check-deploy: PASSED in '* ]] || fail "no verdict: $(<"$work/out")"
[[ $(wc -l < "$work/calls") == 27 ]] || fail "expected 27 docker runs: $(<"$work/calls")"
while IFS= read -r call; do
  [[ $call =~ \ [^\ ]+:[^\ ]+@sha256:[0-9a-f]{64}( |$) ]] || fail "image not pinned by digest: $call"
  [[ $call == *kubeconform* || $call == *" --user $(id -u):$(id -g) "*'/deploy:ro '* ]] \
    || fail "deploy/ not mounted read-only, or read as another user: $call"
done < "$work/calls"
for stage in 'promtool prom/prometheus' '-w /deploy/prometheus --entrypoint promtool prom/prometheus:v2' \
  '-w /deploy/prometheus --entrypoint promtool prom/prometheus:v3' 'test rules rules.test.yaml' \
  '--set networkPolicy.ingress.gatewayFrom=null' '--set networkPolicy.ingress.gatewayFrom=all' '--set tls.certManager.dnsNames=null' \
  '--set tls=null' '--set networkPolicy=null' '--set configCheck=null' '--set tolerations=null' 'lint --strict /deploy/helm/db-mcp-gateway -f /deploy/helm/db-mcp-gateway/ci/full-values.yaml' \
  'template db-mcp-gateway' 'kustomize /deploy/kustomize/base' '-strict'; do
  grep -qF -- "$stage" "$work/calls" || fail "missing stage '$stage': $(<"$work/calls")"
done

rc=0; FAIL_ON='lint --strict' check || rc=$?
[[ $rc == 3 ]] || fail "failing helm lint exited $rc"
! grep -q template "$work/calls" || fail 'a stage ran after helm lint failed'

rc=0; RENDERS=1 check || rc=$?
[[ $rc == 1 ]] || fail "a refused value that rendered exited $rc"
grep -qF 'must refuse it' "$work/out" || fail 'a refused value that rendered was not reported'
for unrelated in 'Error: unknown flag' '- (root): tls is required' \
  'Error: execution error at (db-mcp-gateway/templates/x.yaml:1:1): workerThreads must be set'; do
  rc=0; REFUSAL=$unrelated check || rc=$?
  [[ $rc == 1 ]] || fail "refused with '$unrelated', it exited $rc"
  grep -qF "not in the chart's own check of networkPolicy.ingress.gatewayFrom" "$work/out" || fail "'$unrelated' was not reported"
  ! grep -q kubeconform "$work/calls" || fail 'kubeconform ran after a refusal check failed'
done

rc=0; FAIL_ON='--set tolerations=null' check || rc=$?
[[ $rc == 3 ]] || fail "a null key that does not render exited $rc"
! grep -q kubeconform "$work/calls" || fail 'kubeconform ran after a null key did not render'

# A schema that does not download is asked for again, a verdict is not.
kubeconforms() { grep -c kubeconform "$work/calls"; }
DOWNLOADS_FAIL=2 check || fail "two failed downloads failed the run: $(<"$work/out")"
[[ $(kubeconforms) == 5 ]] || fail "after two failed downloads, $(kubeconforms) runs of kubeconform"
rc=0; DOWNLOADS_FAIL=3 check || rc=$?
[[ $rc == 1 && $(kubeconforms) == 3 ]] || fail "schemas that never download: exit $rc after $(kubeconforms) runs"
rc=0; FAIL_ON=kubeconform check || rc=$?
[[ $rc == 3 && $(kubeconforms) == 1 ]] || fail "an invalid manifest: exit $rc after $(kubeconforms) runs"

rm "$work/tools/docker"
rc=0; check || rc=$?
[[ $rc == 75 && $(tail -1 "$work/out") == 'bin/check-deploy: NOT RUN (exit 75) '* ]] || fail "no docker exited $rc, want 75 and a verdict: $(<"$work/out")"

echo 'ok: bin/check-deploy'
