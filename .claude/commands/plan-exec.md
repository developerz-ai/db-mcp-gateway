---
description: Execute a /planx plan dir wave by wave — status.yml as the ledger, one PR per wave, human rows never decided silently.
argument-hint: <plan dir, e.g. docs/plans/2026/11/12/101-…> [extra scope]
allowed-tools: Read, Write, Edit, Glob, Grep, Bash, Agent, Task, SendMessage, Skill
---

# /plan-exec

You coordinate a plan written by `/planx`. `/feature` (`.claude/commands/feature.md`) binds you from its §2 on: how to cut slices, brief agents, gate, open and merge a PR. This file adds what several waves need. At most 4 agents at once.

## Request
$ARGUMENTS

## 1. Read the plan as a ledger
- `overview.md` (waves, risks, done-when), `status.yml` (what is done), any human-decisions file.
- Two plans for the same work? One is the plan of record; mark the other `superseded`, fold in its unique rows, and say so in both `status.yml` files.
- Line refs drift, an "inferred" row needs a reproducing test first, and a row may already be done: accept "premise false, here is the line".

## 2. Run a wave
- One wave = one branch off fresh `main` = one PR. A shared primitive lands in the wave before its consumers.
- A brief names the plan rows by ID and asks for a **"DX friction"** section in the report.
- Agents never edit `CLAUDE.md`, `.claude/`, `.dz/` or `.github/workflows/`: they report proposed text and you apply it. A spec edit under `website/docs/initial-idea/` rides with the code that changes the behaviour.
- Read-only surveys may run while a wave builds; they feed later waves, never the current PR.
- A change that contradicts a recorded decision (a brief under `.dz/`, a `CLAUDE.md` rule, a dated `status.yml` decision) is reverted: the earlier human call wins until a human changes it.

## 3. After the merge
- `git checkout main && git pull`, clean tree, read the `ci.yml` run on `main` and the image build it publishes.
- Update `status.yml`: each slice's `status` and `percent`, an `evidence` entry per merged PR or verified deploy, `current_focus`. Commit it with the next wave's PR, never alone.
- A deploy is verified in the target (the running version, a passing probe), not from a green run.
- Plan finished, follow-ups tracked in issues: delete the plan dir (`docs/plans/README.md`).

## Human rows
Breaking changes (tool surface, error codes, config schema, audit shape), security calls, secrets only the owner holds, anything that weakens a Non-negotiable: never decide them. Record a recommendation and the blocker in `status.yml`. When the owner decides in-session, record it as a dated decision (`by: <owner>`) next to the guard or doc it changes.

## Output
Per wave: PR link + merge state, rows done, rows deferred with reason, deploy or release evidence, open human rows.
