#!/usr/bin/env bash
# load_gate.sh's decision over several runners: a majority of passes is green,
# anything else is red, and "measure again" is never reported as a regression.
set -euo pipefail
cd "$(dirname "$0")"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

# result NAME VERDICT — the fields of a paired result load_gate.sh reads.
result() {
  jq -n --arg verdict "$2" '{
    environment: {cpu_model: "test cpu", git_commit: "aaaaaaaaaa"},
    reference: "bbbbbbbbbb", rounds: 20, verdict: $verdict,
    shapes: [{shape: "point_lookup", reference_errors: 0, candidate_errors: 0, first_error: null,
      overhead: [
        {percentile: "p50", reference_ms: 4, candidate_ms: 6, must_conclude: true, verdict: $verdict,
         ratio: {median: 1.5, low: 1.4, high: 1.6, rounds: 20}},
        {percentile: "p95", reference_ms: 0, candidate_ms: 1, must_conclude: false,
         verdict: "inconclusive", ratio: null}]}],
    peak_rss: {reference_bytes: 35651584, candidate_bytes: 35651584, ratio: 1, verdict: "pass"}
  }' > "$tmp/$1.json"
}
result ok1 pass
result ok2 pass
result slow1 regressed
result slow2 regressed
result noisy1 inconclusive
result noisy2 inconclusive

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
expect 0 'load gate: PASS*' ok1 ok2 slow1
expect 0 'load gate: PASS*' ok1 ok2 gone
expect 1 'load gate: REGRESSION*' slow1 slow2 ok1
expect 1 'load gate: REGRESSION*' slow1 slow2 gone
expect 1 'load gate: NO VERDICT*' ok1 noisy1 noisy2
expect 1 'load gate: NO VERDICT*' ok1 slow1 noisy1
expect 1 'load gate: NO VERDICT*' gone gone gone
expect 0 'load gate: PASS*' ok1
expect 1 'load gate: REGRESSION*' slow1

# A result without a verdict (an overhead run, a format change) is refused.
echo '{"environment":{"cpu_model":"x","git_commit":"a"},"reference":"b","shapes":[],"peak_rss":{"reference_bytes":1,"candidate_bytes":1}}' > "$tmp/odd.json"
status=0
./load_gate.sh "$tmp/odd.json" >/dev/null 2>&1 || status=$?
[[ $status -eq 2 ]] || fail "a result without a verdict: exit $status, want 2"

echo 'ok: load gate'
