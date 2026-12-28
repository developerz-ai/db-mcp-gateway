---
description: Write a concise, self-contained execution plan to docs/plans/<YYYY>/<MM>/<DD>/<1NN>-<slug>/ for another AI to implement
argument-hint: [what you want done]
allowed-tools: Write, Read, Glob, Grep, Task, Bash
---

# /planx

A plan another AI can execute with zero extra context. Plan only: no implementation, no edit outside the plan dir.

## Goal
$ARGUMENTS

## Steps

1. **Path.** `docs/plans/$(date +%Y/%m/%d)/<1NN>-<slug>/`: the number is the highest `1NN-*` there plus 1, else `101`; the slug is the title in kebab-case, at most 5 words.
2. **Explore**, unless the ask is trivial: at most 4 read-only `Task` agents at once, spawned only by you. Find the files to touch and the pattern to follow (`file:line`), the layer (`src/CLAUDE.md`), its typed errors and their client codes (`website/docs/initial-idea/03-mcp-tools.md`), the spec page, the tests, the gotchas.
3. **Write `overview.md`** plus one `<NN>-<aspect>.md` per separable area, never one big file.
4. **Write `status.yml`**, the tracker. The `.md` files are reference maps: no checkboxes.

**`overview.md`**

```markdown
# <Title>

## Goal
1-2 sentences: what + why.

## Context
- Stack facts the executor needs, only what is relevant.
- Non-negotiables at risk, by number.
- Pattern to follow: `src/<layer>/<thing>.rs:12`.
- `security review required` label: yes/no, which paths, what reviewers look for.

## Plan files (execute in order)
1. [`01-<aspect>.md`](01-<aspect>.md) — one line: what it covers.

## Done when
- Verifiable criteria for the whole. Includes `bin/check` green and an audit row asserted on every tool path, `forbidden` too.

## Risks / open questions
- What the executor must decide or watch (constraint-merge edges, timeout, row cap, cancellation, credentials in errors or logs).
```

**`<NN>-<aspect>.md`**

```markdown
# <NN> — <Aspect>

> Part of [`overview.md`](overview.md). Depends on: <NN or "none">.

## Files to change
- `path:line` — what changes, why.

## Steps
1. Ordered, concrete. Cite `Type::method` / `file:line`, don't restate.

## Tests
- What to add, the failing case first. Commands: `CLAUDE.md`'s loop, plus `bin/test-yugabyte` for the Postgres exec path.

## Done when
- Verifiable criteria for this slice.
```

**`status.yml`**

```yaml
plan: <1NN>-<slug>
title: <title from overview.md>
status: not_started        # not_started | in_progress | blocked | complete | superseded
created_by: <git config user.name>
worked_by: ""              # empty = unclaimed; the executor fills in their own git user.name
owner: <git config user.name>
percent: 0
current_focus: ""          # the next slice to pick up
slices:
  - {file: 01-<aspect>.md, status: not_started, percent: 0}   # not_started | in_progress | complete
evidence: []               # PRs, commits, tags
notes: ""
last_updated: <YYYY-MM-DD>
```

## Rules
- Compact English: fragments, tables, `file:line`. Point at code, don't paste or re-explain it.
- Self-contained: the executor reads `overview.md`, its slice and the files those cite. `CLAUDE.md` and `src/CLAUDE.md` load by themselves: name the rule a slice is at risk of breaking, never restate them.
- **Public tree.** A slice here changes this repository only. Measuring or changing a running deployment or the platform is a slice in that repository; this plan names it in one line, no detail (`docs/plans/README.md`).
- A state-DB change is a slice of its own: the new file under `migrations/` or `migrations-mysql/`, and its order against the code that reads it.
- Work split across agents: at most 4 a wave, disjoint file sets.
- Several waves are several PRs, one at a time, ≤100 changed files each; a bigger slice lists its PR sequence, the shared piece first. Never split a compile unit.

## Output
The files written, then: `Next: /plan-exec <plan dir>`.
