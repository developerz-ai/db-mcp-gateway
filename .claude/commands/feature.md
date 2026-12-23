---
description: End-to-end feature or bug-sweep workflow for db-mcp-gateway — understand, diagnose against real evidence, explore, split into slices with disjoint file sets, build with parallel agents in this one checkout (never worktrees), gate with bin/check, PR (security-review label where required), squash-merge. Never cuts a release. Tracks in GitHub issues. Reads intent from the prompt.
argument-hint: <what you want built or fixed, plain language> [+ reference URL(s)]
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, Agent, Task, SendMessage, TaskCreate, TaskUpdate, TaskList, Skill, WebFetch, mcp__sentry-mcp
---

# /feature

Take a feature or a bug sweep from a plain-language ask to merged and verified. `CLAUDE.md` binds: its Non-negotiables, NEVER table and loop are not repeated here. Read it and the spec pages in `website/docs/initial-idea/` that cover the ask first.

**Done** = merged, `main`'s image build green, the original symptom re-checked, issues and spec true. A green local gate is not done; an open PR is not done. Merged is not released or live either: releases are cut separately and operators deploy them, outside this command, so report no more than "merged". Report which of these you verified and which you did not.

## Request
$ARGUMENTS

Infer autonomy and scope from the words. "Just ship it" → decide everything, merge on green, record decisions in the issue and PR body. A tentative ask → clarify what is ambiguous and let the user review before the merge. Always stop for a true blocker: a Non-negotiable at risk, a credential leak, an authz bypass, a missing audit row, a destructive action on a real database.

## 1. Understand and diagnose

- Restate the goal in one line; name the Non-negotiables it touches.
- Distrust paperwork: check a spec page or status note against the code and `git log` before planning on it. Say which claims you falsified.
- Get evidence before a theory, read-only: `mcp__sentry-mcp`; the audit log (a missing row or its `outcome` names the layer that bailed; `bin/dev psql state` locally, the operator for a deployment); `/metrics`; the JSON logs (`request_id`, `user`, `server`, `database`); `bin/run` + `bin/mcp-call` to reproduce. Never mutate anyone's database; never paste a DSN, password or role secret into a report.
- A user's trace or log line outranks a finding made by reading. Fold it in mid-run.
- `gh issue list --search "<area>" --state all` before creating one. One parent issue, one checklist item per slice, `Fixes #NNN` in each PR.

## 2. Decide the shape

- **One agent or a team?** A team pays off for a broad search, or for layer-separable work that is hours of serial effort. Otherwise do it yourself.
- **PRs.** One layer's concern per PR, merged one at a time; one PR for a coherent sweep if the user asks. Cap at about 100 files: past that, review and bisect stop working. Split and say why. A shared primitive (error variant, newtype, migration) lands first, then its consumers.
- Branch before anyone starts: `git fetch origin`, clean `git status --short`, `git checkout -b <type>/<slug>`.

## 3. Run the team

You coordinate: git, the ledger (`TaskCreate` per slice), the merge. You do not take a slice.

- **The file set is the lock.** Cut along `src/CLAUDE.md`'s layers; give `src/main.rs` and `config/example.yaml` to exactly one agent. Two agents that need one file are one slice. An agent that needs a file it does not own reports it; you mediate.
- New work in a layer someone holds goes to that agent (`SendMessage`), never to a second one.
- Dispatch every slice you name. Assign a homeless finding ("the real fix is outside my set") at once.
- Look across reports: a cancel that never reaches the server and a missing `cancelled` row are one defect seen from two layers.

Every brief carries:
1. its exclusive file set, and who else is live on which paths;
2. each finding as `file:line`, defect, concrete failure (input → wrong outcome); evidence first, your diagnosis labelled unverified, with permission to drop what the code contradicts;
3. the rules of its layer (`src/CLAUDE.md`, `tests/CLAUDE.md`), tests with the code, the failing case first;
4. its checks: `bin/dev status <its paths>`, then `bin/snapshot-check --slot <name>` as in `CLAUDE.md`'s loop. Never the full `bin/test`, `bin/check` or `bin/ci`;
5. no git, no spawning, and no "ask me": it decides and flags, or stops and reports with evidence.

Require back: what was fixed and the test that proves it, exact commands and results, changes needed outside its set, false premises, what is left.

## 4. Gate, PR, merge

- Sweep leftovers: scratch files, `dbg!`, `println!`, temporary configs, commented-out tests.
- `bin/check` once, in the background; its last `bin/ci:` line is the verdict. Exit 75 means fix the box, not the change; `NOT RUN: <job>`, there and in the output, names a job whose own tool is missing. Then the CI jobs it says it leaves out, where `bin/dev status <path>...` names them.
- `git fetch`, and compare the files `main` changed with yours; merge a real overlap three-way, never take one side whole.
- `git add <paths>`, read `git status --short`, commit, push. Never `git stash`.
- `gh pr create` with Summary and Test plan, claiming only what the diff does. Security paths (`CLAUDE.md`) get the `security review required` label and a line on what reviewers check. A behaviour change updates its spec page in the same PR; `website/docs/usage/` is a public API.
- `gh pr checks <pr> --watch`. Zero registered checks reads as a pass: wait for a plausible count and none pending. Address review, then `gh pr merge <pr> --squash`. One PR in flight.

## 5. After the merge

- Confirm `ci.yml`'s `build` and `merge` jobs on `main` and the short-SHA image tag. A release or an operator starts from that image, not from the merge.
- Never cut a release, open a `chore(release)` PR or push a `v*` tag, unless the owner asks for that release in this session: releases come from `.dz/schedules/release-due.md`.
- Never edit a deployment from here. A new env var goes in `.env.example`, `config/example.yaml` and a PR-body note.
- Re-check the symptom with what proved it in step 1. Broken → fix forward on a branch.
- Close the children and then the parent. Correct the spec pages you falsified. A defect that can recur gets a mechanical guard: a proptest, a boot validation, an audit assertion.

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
