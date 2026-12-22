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
  jq -n --arg verdict "$2" --argjson median "$3" --argjson low "$4" '{
    environment: {cpu_model: "test cpu", git_commit: "aaaaaaaaaa"},
    reference: "bbbbbbbbbb", verdict: $verdict,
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
# amend NAME FROM FILTER — a result that differs from FROM only as FILTER says.
amend() { jq "$3" "$tmp/$2.json" > "$tmp/$1.json"; }
amend memory ok1 '.verdict = "regressed" | .peak_rss.verdict = "regressed" | .peak_rss.ratio = 1.31'
amend failing ok1 '.verdict = "regressed" | .shapes[0] |= (.candidate_errors = 3 | .first_error = "candidate: refused")'
amend dead ok1 '.verdict = "regressed" | .shapes[0] |= (.candidate_errors = 200 | .rounds = []
  | .comparisons[] |= (.reference_ms = null | .candidate_ms = null | .ratio = null | .verdict = "inconclusive"))
  | .peak_rss |= (.candidate_bytes = null | .ratio = null | .verdict = "regressed")'
amend not_started ok1 '.verdict = "regressed" | .shapes = [] | .candidate_down = "exited during boot"
  | .peak_rss |= (.candidate_bytes = null | .ratio = null | .verdict = "regressed")'
amend other_candidate ok1 '.environment.git_commit = "cccccccccc"'
amend other_reference ok1 '.reference = "cccccccccc"'
amend no_baseline slow1 '.verdict = "inconclusive" | .shapes[0] |= (.direct_errors = 1
  | .comparisons[].verdict = "inconclusive")'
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
expect 1 'load gate: REGRESSION*' not_started slow1 ok1
expect 1 'load gate: NO VERDICT*' ok1 noisy1 noisy2
expect 1 'load gate: NO VERDICT*' ok1 slow1 noisy1
expect 1 'load gate: NO VERDICT*' ok1 no_baseline no_baseline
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
names 'did not start on 1 of 3 runner(s): exited during boot' ok1 ok2 not_started
# Without a baseline a ratio is no slowdown, however large.
expect 0 "$plain" ok1 ok2 no_baseline

# Two passes for another pair of commits do not outvote a regression in this one.
for other in other_candidate other_reference; do
  status=0
  ./load_gate.sh "$tmp"/{$other,$other,slow1}.json > "$tmp/out" 2>&1 || status=$?
  [[ $status -eq 2 ]] || fail "$other: exit $status, want 2"
  grep -q 'do not compare the same commits' "$tmp/out" || fail "$other: $(tail -n 1 "$tmp/out")"
done

# A result without a verdict (an overhead run, a format change) is refused.
echo '{"environment":{"cpu_model":"x","git_commit":"a"},"reference":"b","shapes":[],"peak_rss":{"reference_bytes":1,"candidate_bytes":1}}' > "$tmp/odd.json"
status=0
./load_gate.sh "$tmp/odd.json" >/dev/null 2>&1 || status=$?
[[ $status -eq 2 ]] || fail "a result without a verdict: exit $status, want 2"

echo 'ok: load gate'
