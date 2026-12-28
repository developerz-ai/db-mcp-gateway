# .claude/

| Path | What it is |
|---|---|
| `commands/` | `/feature` takes a change to merged; `/planx` writes a plan for another agent; `/plan-exec` runs a plan wave by wave |
| `agents/` | Layer agents: `mcp-transport`, `authz-permissions`, `query-exec`, `audit-log` |
| `skills/` | `stack` (dev stack), `state-migrations`, `verify-change` (what proves a change) |
| `settings.json` | Hooks, and the commands that run without a prompt: the `bin/` wrappers, `ulsp`, reads through `gh`. Read-only `git` never prompts. Raw `cargo` builds and `bin/dev up`/`down`/`reset`/`clean` ask on purpose. Personal overrides go in `settings.local.json` (gitignored) |
| `hooks/` | Python 3 stdlib, no packages. A box without `python3` skips them. Tests: `python3 -I .claude/hooks/test_hooks.py`, run by `workflow-lint.yml` |

Every agent and skill file here carries the marker `owned by this repository's maintainers`; `.github/scripts/public_tree.py` fails a file without it. The skill in `plugins/` has none: it is installed into other repositories, where that line would be false.

## Hooks

**`guard_bash.py`, before every Bash call, about 20ms.** Refuses:

- `--no-verify`, and a commit with `-c core.hooksPath=`;
- a force-push to `main` or one that does not name its branch, and `git push --mirror`;
- moving or deleting a published `v*` tag. Creating and pushing a new one is allowed: the release lane does that after the `chore(release)` PR merges (`.dz/schedules/release-due.md`);
- `gh pr merge --admin`, `gh release delete`, `docker push` of the gateway image;
- `git worktree add`, `git stash`, and any `reset --hard`, `checkout`, `restore` or `clean` that covers the whole tree: the work in it is other agents';
- a raw `cargo test` that does not name targets clear of the DB suites;
- `pkill -f` with a pattern that matches its own shell.

It reads the command's words, not quoted text, and fails open on anything it cannot parse. It is a seatbelt, not a sandbox: `bash -c "git push -f origin main"` gets past it.

**`post_edit.py`, after every Edit or Write.** `rustfmt --check` on an edited `.rs` file, about 50ms; a diff in that file goes back to the agent. The rest is advice, never a block: the security-review label, a spec update, a committed migration, the 300-LOC cap, the release-PR rule on `Cargo.toml`, `actionlint` on workflows, `shellcheck` on `bin/`, and another agent's edit of the same file in the last two hours (each edit leaves its agent id under `.git/dbmcp-edits/`; nothing to claim or release).

## If a hook refuses something legitimate

1. Read the reason. Most refusals have a narrower command that passes: a feature branch, a `[b]racket` pattern, a new patch tag instead of a moved one.
2. If the action is right, a person runs it in their own terminal, or starts the session with `DBMCP_HOOKS_OFF=1 claude`. As a prefix on the refused command it does nothing: the hook reads the session's environment.
3. Fix the false match in `guard_bash.py` in its own PR, and add the wrongly refused command to `ALLOWED` in `test_hooks.py`.

An agent never edits a hook to get its own command through, and never rewrites a command to dodge one.
