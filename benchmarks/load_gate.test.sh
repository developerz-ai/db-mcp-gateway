#!/usr/bin/env bash
# load_gate.sh's decision over several runners: a majority of passes is green,
# anything else is red, and "measure again" is never reported as a regression.
set -euo pipefail
cd "$(dirname "$0")"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# result NAME VERDICT MEDIAN LOW — the fields of a paired result load_gate.sh
# reads, with one figure of that ratio.
result() {
  jq -n --arg run "$1" --arg verdict "$2" --argjson median "$3" --argjson low "$4" '{
    run_id: $run, environment: {cpu_model: "test cpu", git_commit: "aaaaaaaaaa", git_dirty: false},
    reference: "bbbbbbbbbb", verdict: $verdict, rounds: 100, noise_floor: 1.05, limit: 1.15,
    effective_config: {backend: "postgres", concurrency: 8, requests_per_phase: 2000, warmup: 200,
      row_limit_per_shape: [{shape: "point_lookup", limit: 10}], direct_target_host: "localhost:5434"},
    shapes: [{shape: "point_lookup", callers: 1, direct_errors: 0, reference_errors: 0, candidate_errors: 0,
      first_error: null,
      comparisons: [
        {metric: "added_p50", reference_ms: 4, candidate_ms: 6, must_conclude: true, verdict: $verdict,
         ratio: {median: $median, low: $low, high: ($median + 0.1), rounds: 100}},
        {metric: "added_p95", reference_ms: 0, candidate_ms: 1, must_conclude: false,
         verdict: "inconclusive", ratio: null}]}],
    peak_rss: {reference_bytes: 35651584, candidate_bytes: 35651584, ratio: 1, verdict: "pass"}
  }' > "$tmp/$1.json"
}
result ok1 pass 1 0.97
result ok2 pass 1 0.98
result creeping1 pass 1.04 1.02
result creeping2 pass 1.03 1.01
result slow1 regressed 1.5 1.4
result slow2 regressed 1.6 1.5
# amend NAME FROM FILTER — another run, which differs from FROM only as FILTER says.
amend() { jq --arg run "$1" "$3 | .run_id = \$run" "$tmp/$2.json" > "$tmp/$1.json"; }
amend memory ok1 '.verdict = "regressed" | .peak_rss.verdict = "regressed" | .peak_rss.ratio = 1.31'
amend failing ok1 '.verdict = "regressed" | .shapes[0] |= (.candidate_errors = 3 | .first_error = "candidate: refused")'
amend dead ok1 '.verdict = "regressed" | .shapes[0] |= (.candidate_errors = 200 | .rounds = []
  | .comparisons[] |= (.reference_ms = null | .candidate_ms = null | .ratio = null | .verdict = "inconclusive"))
  | .peak_rss |= (.candidate_bytes = null | .ratio = null | .verdict = "regressed")'
amend cut_off ok1 '.verdict = "inconclusive" | .shapes[0] |= (.planned_rounds = 100 | .rounds = [1, 2]
  | .comparisons[].verdict = "inconclusive")'
amend elsewhere ok2 '.effective_config.direct_target_host = "localhost:6000"'
for n in 1 2; do
  amend "no_baseline$n" "slow$n" '.verdict = "inconclusive" | .shapes[0] |= (.direct_errors = 1
    | .comparisons[].verdict = "inconclusive")'
done
result noisy1 inconclusive 1 0.8
result noisy2 inconclusive 1 0.7

# expect STATUS LAST-LINE-PATTERN NAME... — names are results; `gone` has none.
expect() {
  local want=$1 pattern=$2 status=0 out paths=() name
  shift 2
  for name in "$@"; do paths+=("$tmp/$name.json"); done
  out=$(./load_gate.sh "${paths[@]}") || status=$?
  [[ $status -eq $want ]] || fail "$*: exit $status, want $want"
  # shellcheck disable=SC2053 # the pattern is one
  [[ $(tail -n 1 <<<"$out") == $pattern ]] || fail "$*: said '$(tail -n 1 <<<"$out")'"
}
plain='load gate: PASS (*'
but_worse='load gate: PASS, BUT WORSE*'
expect 0 "$plain" ok1 ok2 gone
expect 0 "$plain" ok1 ok2 creeping1
expect 0 "$plain" ok1
expect 1 'load gate: REGRESSION*' slow1 slow2 ok1
expect 1 'load gate: REGRESSION*' slow1 slow2 gone
expect 1 'load gate: REGRESSION*' slow1
expect 1 'load gate: REGRESSION*' dead failing ok1
expect 1 'load gate: NO VERDICT*' ok1 noisy1 noisy2
expect 1 'load gate: NO VERDICT*' ok1 slow1 noisy1
expect 1 'load gate: NO VERDICT*' ok1 no_baseline1 no_baseline2
expect 1 'load gate: NO VERDICT*' gone gone gone

# A pass is never plain when a runner saw a regression of any kind, or two saw
# the same figure slower by less than the gate acts on.
# names LINE NAME... — a pass over these results that lists exactly LINE.
names() {
  local want=$1 listed paths
  shift
  expect 0 "$but_worse" "$@"
  paths=("${@/#/$tmp/}")
  listed=$(./load_gate.sh "${paths[@]/%/.json}" | grep -E ' on [0-9]+ of [0-9]+ runner')
  [[ $listed == "$want" ]] || fail "$*: listed '$listed', want '$want'"
}
names 'slower on 1 of 3 runner(s): point_lookup, 1 caller(s), added_p50: 1.5x' ok1 ok2 slow1
names 'slower on 2 of 3 runner(s): point_lookup, 1 caller(s), added_p50: 1.04x, 1.03x' ok1 creeping1 creeping2
names 'more memory on 1 of 3 runner(s): peak RSS: 1.31x' ok1 ok2 memory
names 'failed requests on 1 of 3 runner(s): point_lookup, 1 caller(s): 3' ok1 ok2 failing
names 'failed requests on 1 of 3 runner(s): point_lookup, 1 caller(s): 200
more memory on 1 of 3 runner(s): peak RSS: process gone' ok1 ok2 dead
# Without a baseline a ratio is no slowdown, however large.
expect 0 "$plain" ok1 ok2 no_baseline1
expect 0 "$plain" ok1 cut_off elsewhere
./load_gate.sh "$tmp/cut_off.json" > "$tmp/out" || true
grep -q '1 | complete rounds .* 2 of 100 |' "$tmp/out" || fail "cut off: $(cat "$tmp/out")"

# refused WHY NAME... — these results are not votes on one question.
refused() {
  local why=$1 paths status=0
  shift
  paths=("${@/#/$tmp/}")
  ./load_gate.sh "${paths[@]/%/.json}" > "$tmp/out" 2>&1 || status=$?
  [[ $status -eq 2 ]] || fail "$*: exit $status, want 2"
  grep -q "$why" "$tmp/out" || fail "$*: $(tail -n 1 "$tmp/out")"
}
# Two passes for other commits, another load or other thresholds do not outvote a
# regression here.
for other in '.environment.git_commit = "c"' '.reference = "c"' '.rounds = 50' '.limit = 2' \
  '.effective_config.backend = "mongo"' '.effective_config.concurrency = 1' \
  '.effective_config.requests_per_phase = 200' '.effective_config.warmup = 0' \
  '.effective_config.row_limit_per_shape[0].shape = "aggregate"'; do
  amend other1 ok1 "$other"
  amend other2 ok2 "$other"
  refused 'do not compare the same commits under the same load' other1 other2 slow1
done
# Nor does one pass that is given twice, by its name or as a copy, reformatted.
jq -c . "$tmp/ok1.json" > "$tmp/copy.json"
refused 'the same run is given more than once: ok1' ok1 ok1 slow1
refused 'the same run is given more than once: ok1' ok1 slow1 copy
# Nor do two passes of something that was never committed, or may not have been.
for dirty in '.environment.git_dirty = true' 'del(.environment.git_dirty)'; do
  amend dirty1 ok1 "$dirty"
  amend dirty2 ok2 "$dirty"
  refused 'did not call clean' dirty1 dirty2 slow1
done

# A result without a verdict (an overhead run, a format change) is refused.
echo '{"environment":{"cpu_model":"x","git_commit":"a"},"reference":"b","shapes":[],"peak_rss":{"reference_bytes":1,"candidate_bytes":1}}' > "$tmp/odd.json"
status=0
./load_gate.sh "$tmp/odd.json" >/dev/null 2>&1 || status=$?
[[ $status -eq 2 ]] || fail "a result without a verdict: exit $status, want 2"

echo 'ok: load gate'
