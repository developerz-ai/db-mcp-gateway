---
description: Take a feature or a bug sweep from a plain-language ask to merged — evidence, slices with disjoint file sets, parallel agents in this one checkout, bin/check, PR, squash-merge. Never cuts a release.
argument-hint: <what you want built or fixed, plain language> [+ reference URL(s)]
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, Agent, Task, SendMessage, TaskCreate, TaskUpdate, TaskList, Skill, WebFetch, mcp__sentry-mcp
---

# /feature

`CLAUDE.md` binds and is not repeated here. Read the spec pages in `website/docs/initial-idea/` that cover the ask first.

**Done** = merged, `main`'s image build green, the original symptom re-checked, issues and spec true. A green local gate or an open PR is not done. Merged is not released or live: say which of these you verified and which you did not.

## Request
$ARGUMENTS

Infer autonomy from the words. "Just ship it" → decide everything, merge on green, record decisions in the PR body. A tentative ask → clarify what is ambiguous and let the user review before the merge. Always stop for a true blocker: a Non-negotiable at risk, a credential leak, an authz bypass, a missing audit row, a destructive action on a real database.

## 1. Understand

- Restate the goal in one line; name the Non-negotiables it touches.
- Evidence before a theory, read-only: `mcp__sentry-mcp`; the audit log (a missing row or its `outcome` names the layer that bailed; `bin/dev psql state` locally, the operator for a deployment); `/metrics`; the JSON logs (`request_id`, `user`, `server`, `database`); `bin/run` + `bin/mcp-call` to reproduce. No DSN, password or role secret in a report.
- Check a spec page or status note against the code and `git log` before planning on it; say which claims were false. A user's trace outranks a finding made by reading.
- `gh issue list --search "<area>" --state all` before creating one. One parent issue, one checklist item per slice, `Fixes #NNN` in each PR.

## 2. Decide the shape

- A team pays off for a broad search, or for layer-separable work that is hours of serial effort. Otherwise do it yourself.
- One layer's concern per PR, merged one at a time; one PR for a coherent sweep if the user asks. Past about 100 files, split and say why. A shared primitive (error variant, newtype, migration) lands before its consumers.
- `git fetch origin`, clean `git status --short`, `git checkout -b <type>/<slug>`, before anyone starts.

## 3. Run the team

You coordinate: git, the ledger (`TaskCreate` per slice), the merge. You take no slice.

- **The file set is the lock.** Cut along `src/CLAUDE.md`'s layers; `src/main.rs` and `config/example.yaml` go to exactly one agent. Two agents that need one file are one slice. New work in a layer someone holds goes to that agent (`SendMessage`).
- An agent that needs a file it does not own reports the change; you place it. Assign a homeless finding at once.
- Read across reports: a cancel that never reaches the server and a missing `cancelled` row are one defect seen from two layers.

A brief carries:
1. its exclusive file set, and who else is live on which paths;
2. each finding as `file:line`, defect, concrete failure (input → wrong outcome); evidence first, your diagnosis labelled unverified, and leave to drop what the code contradicts;
3. the failing test first, then the fix;
4. its checks: `CLAUDE.md`'s loop in a slot of its own, never the full `bin/test`, `bin/check` or `bin/ci`;
5. no git, no spawning, and no "ask me": it decides and flags, or stops and reports with evidence.

It returns: what was fixed and the test that proves it, verdict lines, changes needed outside its set, false premises, what is left.

## 4. Gate, PR, merge

- Sweep leftovers: scratch files, `dbg!`, `println!`, temporary configs, commented-out tests.
- `bin/check` once, in the background, then the CI jobs it says it leaves out where `bin/dev status <path>...` names them.
- `git fetch`; merge a real overlap with `main` three-way, never one side whole. `git add <paths>`, read `git status --short`, commit, push.
- `gh pr create` with Summary and Test plan, claiming only what the diff does. A security path adds a line on what reviewers check. A new env var goes in `.env.example`, `config/example.yaml` and a PR-body note.
- `gh pr checks <pr> --watch`. Zero registered checks reads as a pass: wait for a plausible count and none pending. Address review, then `gh pr merge <pr> --squash`. One PR in flight.

## 5. After the merge

- Confirm `ci.yml`'s `build` and `merge` jobs on `main` and the short-SHA image tag.
- No release, `chore(release)` PR or `v*` tag unless the owner asks for that one in this session: releases come from `.dz/schedules/release-due.md`. Never edit a deployment from here.
- Re-check the symptom with what proved it in step 1. Broken → fix forward on a branch.
- Close the issues and correct the spec pages you falsified. A defect that can recur gets a mechanical guard: a proptest, a boot validation, an audit assertion.

## Output

```
Root cause:  <one line, for a bug>
Fixed:       <n> findings, PRs #…    sec-review label: <yes/no>
Deferred:    <n>, what and why       [never omit]
Falsified:   <spec or doc claims, now corrected>
Verify:      <commands run, their verdict lines>
Ship:        <image tag on main>     env asks: <VAR… or none>
Verified:    <the symptom, re-checked, and how>
```
