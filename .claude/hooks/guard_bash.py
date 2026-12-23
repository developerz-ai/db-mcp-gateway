"""PreToolUse hook on Bash: refuses what CLAUDE.md's NEVER list and the release lane forbid, and
what would throw away the other agents' uncommitted work in this shared checkout.

    refused        -> exit 2, reason on stderr (Claude Code feeds it back to the agent)
    anything else  -> exit 0, silent

It reads the command's words and nothing else, neither the tree's state nor where the command would
run: a whole-tree discard is refused in a clean checkout too, because there the command that keeps
local work does the same. Fails open on anything it cannot parse: a seatbelt for honest mistakes,
not a sandbox, and a broken hook must never wedge a session. Text inside quotes and heredocs is
removed first, so a commit message that says "git push --force" is not a push; a quoted single word
stays, so `git push -f origin 'main'` still names main. DBMCP_HOOKS_OFF=1 in the session's
environment turns it off (.claude/README.md); as a prefix on the refused command it does nothing,
because that never reaches this process. Stdlib only.
"""

import json
import os
import re
import sys

# What may stand before a command, and what may follow such a word: an option or a duration.
WRAPPERS = {"sudo", "command", "exec", "env", "time", "nice", "nohup", "timeout", "heavy",
            "{", "!", "if", "then", "else", "do", "while"}
WRAPPER_ARGUMENT = re.compile(r"\A(?:-\S*|\d+[smhd]?)\Z")
GIT_VALUE_OPTIONS = {"-C", "-c", "--git-dir", "--work-tree"}
CARGO_VALUE_OPTIONS = {"-C", "-Z", "--color", "--config"}
# The test targets that need the dev stack or a cluster (STACK_SUITES in ci.yml).
STACK_SUITES = {"it_db", "it_global", "it_k8s"}
PROTECTED_BRANCH = re.compile(r"\A\+?(?:refs/heads/)?main\Z")
# `-o` takes a value, so an `f` after it is the value's.
FORCE_FLAG = re.compile(r"\A(?:-[a-np-zA-Z]*f|--force|--force-with-lease|--force-if-includes)")
RELEASE_TAG = re.compile(r"\A\+?(?:refs/tags/)?v\d+\.\d+\.\d+\S*\Z")
# `-m`, `-F`, `-C`, `-c`, `-t`, `-S`, `-u` take an attached value: the `n` in `-uno` is not -n's.
COMMIT_NO_VERIFY = re.compile(r"\A-[^mFCctSu-]*n")
TAG_MOVE_OR_DELETE = re.compile(r"\A(?:-(?![-mFu])[a-zA-Z]*[fd]|--force\Z|--delete\Z)")
QUOTED_WORD = re.compile(r"""(["'])(?!-)([\w./:+@*-]*)\1""")
COMMENT = re.compile(r"(?<!\S)#.*")
REDIRECTION = re.compile(r"\d*[<>]+&?\s*[^\s;|&()<>]*")
# `.`, `..`, `./`, `*`, `:/` and the like.
WHOLE_TREE = re.compile(r"\A(?::/)?[./*]*\Z")
# `-e` takes an attached value: the `n` in `-enode_modules` is not -n's.
CLEAN_DRY_RUN = re.compile(r"\A(?:-[a-df-zA-Z]*n|--dry-run\Z)")
HEREDOC = re.compile(r"""<<-?\s*['"]?(\w+)['"]?.*?^\s*\1\s*$""", re.MULTILINE | re.DOTALL)
PKILL_SAFE_PATTERN = re.compile(r"""-\w*f\w*\s+['"]?\S*\[""")
IMAGE = "db-mcp-gateway"

NO_VERIFY = "--no-verify is forbidden (CLAUDE.md): fix the hook."
SHARED_TREE = (
    "this checkout holds other agents' uncommitted work. Name your own paths: git restore <path>, "
    "git checkout -- <path>, git clean -f <path>. To move a branch: git switch <branch>, "
    "git reset --keep <commit>, which stop at local work."
)
RAW_CARGO_TEST = (
    "this may reach the database suites, past the dev-DB lock: bin/test --test it_db <module>::. "
    "Cargo itself only for targets named without them: --lib, --bins, --doc, --test it_offline."
)


def refusal(command):
    for tokens in segments(command):
        reason = check(tokens, command)
        if reason:
            return reason
    return None


def segments(command):
    text = HEREDOC.sub(" ", command.replace("\\\n", " "))
    text = QUOTED_WORD.sub(r"\2", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"'[^']*'", "''", text)
    text = COMMENT.sub("", text)
    text = REDIRECTION.sub(" ", text)
    parts = re.split(r"[;|&()\n]", text)
    return [tokens for tokens in (strip_prefix(part.split()) for part in parts) if tokens]


def strip_prefix(tokens):
    wrapped = False
    while tokens and (
        re.match(r"\A\w+=", tokens[0]) or tokens[0] in WRAPPERS
        or wrapped and WRAPPER_ARGUMENT.match(tokens[0])
    ):
        wrapped = wrapped or tokens[0] in WRAPPERS
        tokens = tokens[1:]
    return tokens


def check(tokens, command):
    name = os.path.basename(tokens[0])
    args = tokens[1:]
    if name == "git":
        if any(a.lower().startswith("core.hookspath=") for a in args):
            return NO_VERIFY
        return check_git(drop_options(args, GIT_VALUE_OPTIONS))
    if name == "gh":
        return check_gh(args)
    if name == "docker":
        return check_docker(args)
    if name == "pkill":
        return check_pkill(args, command)
    if name == "cargo":
        return check_cargo(drop_options(args, CARGO_VALUE_OPTIONS))
    return None


def drop_options(args, with_value):
    """What follows a tool's global options (and cargo's `+toolchain`): the subcommand."""
    while args and args[0].startswith(("-", "+")):
        args = args[2:] if args[0] in with_value else args[1:]
    return args


def check_git(args):
    if not args:
        return None
    sub, rest = args[0], args[1:]
    if discards_everything(sub, rest):
        return f"git {sub}: {SHARED_TREE}"
    if sub == "commit" and any(a == "--no-verify" or COMMIT_NO_VERIFY.match(a) for a in rest):
        return NO_VERIFY
    if sub == "push":
        return check_push(rest)
    if sub == "worktree" and rest[:1] == ["add"]:
        return "No git worktrees (CLAUDE.md): split agents by file set in this one checkout."
    if sub == "tag":
        return check_tag(rest)
    return None


def discards_everything(sub, args):
    """A stash, or a discard with no path narrower than the whole tree."""
    if sub == "stash":
        return args[:1] in ([], ["push"], ["save"]) or (args[0].startswith("-") and args[0] != "--help")
    if sub == "reset":
        return "--hard" in args or "--merge" in args
    paths = [a for a in args if not a.startswith("-")]
    whole = not paths or any(WHOLE_TREE.match(p) for p in paths)
    if sub == "clean":
        # `-e <pattern>` takes a value, which is not a path to clean.
        whole = whole or any(re.match(r"\A(-\w*e|--exclude)", a) for a in args)
        return whole and not any(CLEAN_DRY_RUN.match(a) for a in args)
    if sub == "restore":
        # `--staged` alone leaves the files as they are; with `--worktree` it does not.
        unstages_only = has_flag(args, "--staged", "S") and not has_flag(args, "--worktree", "W")
        return whole and bool(paths) and not unstages_only
    if sub == "switch":
        return "--discard-changes" in args or has_flag(args, "--force", "f")
    if sub == "checkout":
        return whole and bool(paths) or has_flag(args, "--force", "f")
    return False


def has_flag(args, name, letter):
    """`name`, or `letter` on its own or in a cluster such as `-SW`."""
    return any(a == name or re.match(rf"\A-[A-Za-z]*{letter}", a) for a in args)


def check_push(args):
    if "--no-verify" in args:
        return NO_VERIFY
    if "--mirror" in args:
        return "git push --mirror force-updates and deletes every remote ref, main included."
    refspecs = [a for a in args if not a.startswith("-")][1:]
    forced = any(FORCE_FLAG.match(a) or a.startswith("+") for a in args)
    deleting = "--delete" in args or "-d" in args
    if any(RELEASE_TAG.match(ref.split(":")[-1]) for ref in refspecs) and (forced or deleting):
        return "A published v* tag is never moved or deleted (.dz/schedules/release-due.md): ship the fix as the next patch."
    if any(ref.startswith(":") and RELEASE_TAG.match(ref[1:]) for ref in refspecs):
        return "A published v* tag is never deleted (.dz/schedules/release-due.md): ship the fix as the next patch."
    if forced and any(PROTECTED_BRANCH.match(ref.split(":")[-1]) for ref in refspecs):
        return "Force-push to main is forbidden (CLAUDE.md)."
    if forced and (not refspecs or any(ref.lstrip("+") == "HEAD" for ref in refspecs)):
        return "Name the branch you force-push, so that it cannot be main: git push --force-with-lease origin <branch>."
    return None


def check_tag(args):
    moves = any(TAG_MOVE_OR_DELETE.match(a) for a in args)
    if moves and any(RELEASE_TAG.match(a) for a in args):
        return "A published v* tag is never moved or deleted (.dz/schedules/release-due.md): ship the fix as the next patch."
    return None


def check_gh(args):
    if args[:2] == ["pr", "merge"] and "--admin" in args:
        return "--admin bypasses the main-protection ruleset: get the required checks green."
    if args[:2] == ["release", "delete"]:
        return "Deleting a GitHub Release is a maintainer's recovery step, never an agent's."
    return None


def check_cargo(args):
    runs_tests = args[:1] in (["test"], ["t"]) or args[:2] in (["nextest", "run"], ["nextest", "r"])
    if runs_tests and not stays_off_the_stack(args):
        return RAW_CARGO_TEST
    return None


def stays_off_the_stack(args):
    """Whether it only compiles, or names its targets and none of them needs the dev stack."""
    if "--" in args:
        args = args[:args.index("--")]
    if {"--no-run", "--help", "-h"} & set(args):
        return True
    if {"--tests", "--all-targets"} & set(args):
        return False
    suites = [after for name, after in zip(args, args[1:] + [""]) if name == "--test"]
    suites += [a.partition("=")[2] for a in args if a.startswith("--test=")]
    if any(suite in STACK_SUITES or not re.match(r"\A[\w-]+\Z", suite) for suite in suites):
        return False
    return bool(suites) or any(re.match(r"\A--(lib|bins?|doc|examples?)(=|\Z)", a) for a in args)


def check_docker(args):
    pushes = args[:1] == ["push"] or (args[:1] == ["buildx"] and "--push" in args)
    if pushes and any(IMAGE in a for a in args):
        return "The image is published by release.yml and ci.yml only, never pushed by hand."
    return None


def check_pkill(args, command):
    if any(re.match(r"\A-\w*f\w*\Z", a) for a in args) and not PKILL_SAFE_PATTERN.search(command):
        return "pkill -f matches this very shell, whose command line holds the pattern: use a [b]racket pattern, or kill by pid."
    return None


def main():
    if os.environ.get("DBMCP_HOOKS_OFF") == "1":
        return 0
    try:
        command = json.load(sys.stdin).get("tool_input", {}).get("command")
        reason = refusal(command) if isinstance(command, str) else None
    except Exception:  # noqa: BLE001 -- fail open: a broken hook must never wedge a session
        reason = None
    if reason:
        print(f"Refused by .claude/hooks/guard_bash.py: {reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
