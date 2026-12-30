---
name: audit-cancel-recovery-from-intent
description: Use when changing audit dispatch cancellation or drop fallbacks, or when adding fields to audit_call_intents or the audit completion row. Covers recovering durably committed state when in-memory capture is empty.
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

# Recovering audit state after a cancelled dispatch

A dispatch future can be dropped after its intent row has committed but before the work publishes the same facts into the in-memory capture. An empty capture therefore does not mean nothing was decided.

## Procedure

1. For each completion row field that is also stored on `audit_call_intents` (access, `authorization_grants`, `permissions_version`), make the cancel fallback in `src/tools/audit_dispatch/cancel_guard.rs` recover it from the intent (`audit::intent::details_of`).
2. Fill only what the capture lacks. A captured decision can include later fence checkpoints, so the intent must not overwrite it.
3. Treat `authorization_grants` and `permissions_version` as one pair: recover both or neither.
4. Keep the lookup bounded by the `ACCESS_LOOKUP` timeout, which leaves the rest of the shutdown drain for writing the row.
5. Test the gap directly: commit the intent inside the work future, signal, stay pending, drop the dispatch, then assert the completion row carries the committed values. See `committed_intent_recovers_approval_when_capture_is_empty` in `tests/it_db/reaper_stream_real_db.rs`.
