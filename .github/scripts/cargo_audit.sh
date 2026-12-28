#!/usr/bin/env bash
# cargo audit, with the fetch of its advisory database tried again when it
# hangs: one hung for the job's whole five minutes, and the gate read as red. An
# answer, clean or not, is final. Exit: cargo audit's own, or 124 when no attempt
# got one.
set -uo pipefail
for attempt in 1 2 3; do
  timeout --kill-after=5 "${AUDIT_TIMEOUT:-75}" cargo audit
  rc=$?
  ((rc == 124 || rc == 137)) || exit "$rc"
  echo "::warning::cargo audit did not answer, attempt $attempt of 3" >&2
done
exit 124
