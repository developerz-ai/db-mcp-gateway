#!/usr/bin/env bash
# benchmarks/load_gate.sh — decide over the paired results of several runners.
#
#   ./benchmarks/load_gate.sh RESULT.json...
#
# Each result comes from `gateway_overhead.sh --reference`: the reference and
# the candidate gateway measured side by side on one host, already judged there
# (benchmarks/harness/verdict.rs holds the thresholds and why). Nothing here
# compares milliseconds between hosts. A path that is not a file is a runner
# that died; it counts against the gate like any result that is not a pass.
# All of them have to compare the same two commits under the same load, and each
# is one run: votes on different questions, or one vote cast twice, are not a
# majority.
#
# Exit 0: a majority passed. Exit 1: a majority regressed, or no majority —
# the two print different messages, because the second means "measure again",
# not "find the slow commit". Exit 2: the results cannot be judged together. A
# pass still names what got worse: a gateway that did not start, failed
# requests, memory or a figure that one runner calls a regression, or a figure
# that at least two measured as slower by less than the gate acts on. Requires
# jq.
set -euo pipefail

[[ $# -gt 0 ]] || { echo 'usage: load_gate.sh RESULT.json...' >&2; exit 2; }

passed=0
regressed=0
results=()
for result in "$@"; do
  echo "### $(basename "$result" .json)"
  echo
  if [[ ! -f $result ]]; then
    printf 'no result (the measuring run failed)\n\n'
    continue
  fi
  verdict=$(jq -r .verdict "$result")
  case $verdict in
    pass) passed=$((passed + 1)) ;;
    regressed) regressed=$((regressed + 1)) ;;
    inconclusive) ;;
    *) echo "load gate: $result has no verdict" >&2; exit 2 ;;
  esac
  # By content: no two runs measure the same samples.
  for other in ${results[@]+"${results[@]}"}; do
    if cmp -s "$other" "$result"; then
      echo "load gate: $other and $result are the same run" >&2
      exit 2
    fi
  done
  results+=("$result")
  jq -r '
    def x: if . == null then "?" else (. * 100 | round / 100 | tostring) end;
    def mib: if . == null then "gone" else "\(. / 1048576 | round) MiB" end;
    "\(.environment.cpu_model), candidate `\(.environment.git_commit[:7])` against reference `\(.reference[:7])`: **\(.verdict)**",
    "",
    "| shape | callers | figure | reference | candidate | ratio | 95% interval | verdict |",
    "|---|---|---|---|---|---|---|---|",
    (.candidate_down // empty | "| all | | start | served | \(.) | | | regressed |"),
    (.shapes[] | "| \(.shape) | \(.callers) |" as $row
      | (.comparisons[]
          | "\($row) \(.metric) | \(.reference_ms | x) ms | \(.candidate_ms | x) ms | \(.ratio.median | x) | \(.ratio.low | x) – \(.ratio.high | x) | \(.verdict)\(if .must_conclude then "" else " (advisory unless regressed)" end) |"),
        (select(.direct_errors + .reference_errors + .candidate_errors > 0)
          | "\($row) failed requests | \(.reference_errors) (direct path: \(.direct_errors)) | \(.candidate_errors) | | | \(.first_error) |"),
        (select((.rounds | length) < .planned_rounds)
          | "\($row) complete rounds | | | | | \(.rounds | length) of \(.planned_rounds) |")),
    (.peak_rss | "| all | | peak RSS | \(.reference_bytes | mib) | \(.candidate_bytes | mib) | \(.ratio | x) | | \(.verdict) |"),
    ""
  ' "$result"
done

# What was compared, under which load and by which thresholds; the database's
# address is no part of that.
if ((${#results[@]} > 0)); then
  compared=$(jq -cS '{candidate: .environment.git_commit, reference, rounds, noise_floor, limit}
    + (.effective_config | del(.direct_target_host))' "${results[@]}" | sort -u)
  if [[ $compared == *$'\n'* ]]; then
    printf 'load gate: the results do not compare the same commits under the same load:\n%s\n' "$compared" >&2
    exit 2
  fi
fi

# What got worse, by runner. A latency figure counts when its whole interval
# lies above 1: noise does that to one figure in forty, hardly ever to the same
# one twice. A shape whose direct or reference requests failed says nothing.
worse=""
if ((${#results[@]} > 0)); then
  worse=$(jq -rs --argjson runners "$#" '
    def on: "on \(length) of \($runners) runner(s)";
    def list(f): map(f | tostring) | join(", ");
    def ratios: list(if . == null then "process gone" else "\(. * 100 | round / 100)x" end);
    def at: "\(.shape), \(.callers) caller(s)";
    ([.[] | .candidate_down // empty]
      | select(length > 0)
      | "did not start \(on): \(list(.))"),
    ([.[] | .shapes[] | select(.candidate_errors > 0) | {at: at, n: .candidate_errors}]
      | group_by(.at)[]
      | "failed requests \(on): \(.[0].at): \(list(.n))"),
    ([.[] | select(.candidate_down == null) | .peak_rss | select(.verdict == "regressed")]
      | select(length > 0)
      | "more memory \(on): peak RSS: \(map(.ratio) | ratios)"),
    ([.[] | .shapes[] | select(.direct_errors + .reference_errors == 0) | at as $at
        | .comparisons[] | select(.ratio != null and .ratio.low > 1)
        | {figure: "\($at), \(.metric)", verdict, ratio: .ratio.median}]
      | group_by(.figure)[]
      | select(length > 1 or .[0].verdict == "regressed")
      | "slower \(on): \(.[0].figure): \(map(.ratio) | ratios)")
  ' "${results[@]}")
fi
[[ -z $worse ]] || printf '%s\n\n' "$worse"

tally="$passed of $# passed, $regressed regressed, $(($# - passed - regressed)) without a verdict"
if ((passed * 2 > $#)); then
  echo "load gate: PASS${worse:+, BUT WORSE as listed above} ($tally)"
elif ((regressed * 2 > $#)); then
  echo "load gate: REGRESSION ($tally)"
  exit 1
else
  echo "load gate: NO VERDICT ($tally) — too noisy or incomplete to rule a regression out; measure again"
  exit 1
fi
