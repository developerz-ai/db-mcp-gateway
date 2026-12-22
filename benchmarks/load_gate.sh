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
#
# Exit 0: a majority passed. Exit 1: a majority regressed, or no majority —
# the two print different messages, because the second means "measure again",
# not "find the slow commit". A pass still names what got slower: a figure
# that one runner calls a regression, or that at least two measured as slower
# by less than the gate acts on. Requires jq.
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
  results+=("$result")
  jq -r '
    def x: if . == null then "?" else (. * 100 | round / 100 | tostring) end;
    def mib: . / 1048576 | round | tostring;
    "\(.environment.cpu_model), candidate `\(.environment.git_commit[:7])` against reference `\(.reference[:7])`: **\(.verdict)**",
    "",
    "| shape | callers | figure | reference | candidate | ratio | 95% interval | verdict |",
    "|---|---|---|---|---|---|---|---|",
    (.shapes[] | "| \(.shape) | \(.callers) |" as $row
      | (.comparisons[]
          | "\($row) \(.metric) | \(.reference_ms | x) ms | \(.candidate_ms | x) ms | \(.ratio.median | x) | \(.ratio.low | x) – \(.ratio.high | x) | \(.verdict)\(if .must_conclude then "" else " (advisory unless regressed)" end) |"),
        (select(.reference_errors + .candidate_errors > 0)
          | "\($row) failed requests | \(.reference_errors) | \(.candidate_errors) | | | \(.first_error) |")),
    (.peak_rss | "| all | | peak RSS | \(.reference_bytes | mib) MiB | \(.candidate_bytes | mib) MiB | \(.ratio | x) | | \(.verdict) |"),
    ""
  ' "$result"
done

# Figures whose whole interval lies above 1, by runner: noise does that to one
# figure in forty, hardly ever to the same one twice.
slower=""
if ((${#results[@]} > 0)); then
  slower=$(jq -rs --argjson runners "$#" '
    [.[] | .shapes[] | . as $s | .comparisons[] | select(.ratio != null and .ratio.low > 1)
      | {figure: "\($s.shape), \($s.callers) caller(s), \(.metric)", verdict, ratio: .ratio.median}]
    | group_by(.figure)[]
    | select(length > 1 or .[0].verdict == "regressed")
    | "slower on \(length) of \($runners) runner(s): \(.[0].figure): \(map(.ratio * 100 | round / 100 | tostring) | join(", "))x"
  ' "${results[@]}")
fi
[[ -z $slower ]] || printf '%s\n\n' "$slower"

tally="$passed of $# passed, $regressed regressed, $(($# - passed - regressed)) without a verdict"
if ((passed * 2 > $#)); then
  echo "load gate: PASS${slower:+, BUT SLOWER as listed above} ($tally)"
elif ((regressed * 2 > $#)); then
  echo "load gate: REGRESSION ($tally)"
  exit 1
else
  echo "load gate: NO VERDICT ($tally) — too noisy or incomplete to rule a regression out; measure again"
  exit 1
fi
