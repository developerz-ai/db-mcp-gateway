"""Tests for the Claude Code hooks. Stdlib only: `python3 -I .claude/hooks/test_hooks.py`."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = load("guard_bash")
post_edit = load("post_edit")

REFUSED = [
    "git commit --no-verify -m x",
    "git commit -nm x",
    "git push --force origin main",
    "git push -f origin main",
    "git push -f origin HEAD:main",
    "git push origin +main",
    "git push --no-verify origin feat/x",
    "git worktree add ../x",
    "git tag -d v1.2.3",
    "git tag -fa v2.0.3 -m x",
    "git push --delete origin v2.0.3",
    "git push origin :refs/tags/v2.0.3",
    "git push -f origin v2.0.3",
    "gh pr merge 12 --squash --admin",
    "gh release delete v2.0.3 --yes",
    "docker push ghcr.io/developerz-ai/db-mcp-gateway:2.1.0",
    "docker buildx build --push -t ghcr.io/developerz-ai/db-mcp-gateway:x .",
    "pkill -f cargo",
    "cd /x && git push --force origin main",
    "env FOO=1 git -C . push -f origin main",
    "git push --mirror origin",
    "git -c core.hooksPath=/dev/null commit -m x",
    "cargo test --test it_db explain_e2e::",
    "cargo nextest run --all-features --test it_db",
    "git push -f",
    "git push --force-with-lease origin HEAD",
    "git -C ../other push -f origin",
    "timeout -k 5 60 git push -f origin main",
    "echo a#b && git push -f origin main",
    "echo '# x' && git push -f origin main",
    "cargo test --lib # first\ngit push -f origin main",
]

# What covers the whole tree, wherever it runs and whatever is in it.
DISCARDS = [
    "git stash",
    "git stash push -m x",
    "git stash -u",
    "git reset --hard",
    "git reset --hard origin/main",
    "git checkout .",
    "git checkout -- .",
    "git checkout -f main",
    "git restore .",
    "git restore --staged --worktree .",
    "git restore -SW .",
    "git restore --worktree .",
    "git switch --discard-changes main",
    "git switch -f main",
    "git clean -fd",
    "cd /x && git clean -fdx .",
    "git -C ../other reset --hard",
    "git --git-dir ../other/.git --work-tree=../other checkout -f main",
    "git --git-dir=../other/.git stash",
    "(cd ../other && git reset --hard)",
    "if true; then git reset --hard; fi",
    "git clean -fdx",
    "git clean -fdX",
    "git clean -fdx -e node_modules",
    "git clean -fd --exclude target",
    "git clean -fd ..",
    "git clean -fdx -enode_modules",
    "git clean -fdx 2>&1 | tail",
    "git clean -fdx > /dev/null",
    "git clean \\\n  -fdx",
    "git checkout HEAD -- '*'",
    "git checkout -fB x origin/main",
    "git restore :/",
]

# A raw cargo test that names a database suite, or selects one without naming it.
RAW_CARGO_TESTS = [
    "cargo test",
    "cargo test --all-targets --all-features",
    "cargo test --all-features explain_e2e::",
    "cargo test --tests",
    "cargo test --lib --all-targets",
    "cargo test --lib --test it_db",
    "cargo test --test=it_global",
    "cargo test --test 'it_*'",
    "cargo test --test $SUITE",
    "cargo test --test it_k8s -- --ignored",
    "cargo +nightly test",
    "cargo --config net.offline=true test --workspace",
    "cargo t -p db-mcp-gateway",
    "cargo nextest run -E 'binary(it_db)'",
    "RUST_LOG=debug heavy cargo test --all-targets",
    "timeout 600 cargo test 2>&1 | tail -5",
]

ALLOWED = [
    "git tag -a v9.9.9 -m x",
    "git push origin v9.9.9",
    "git tag -a v2.1.0 -m \"v2.1.0\" abc123",
    "git commit -m \"fix: say git push --force main in msg\"",
    "git commit -um x",
    "git push -u origin feat/x",
    "git push --force-with-lease origin feat/x",
    "git worktree list",
    "git tag -l",
    "git tag",
    "gh pr merge 12 --squash",
    "gh release view v2.0.3",
    "docker build -t db-mcp-gateway:dev .",
    "pkill -f '[c]argo test'",
    "cargo test --test public_tree",
    "bin/ci",
    "echo \"git worktree add\" | cat",
    "git stash list",
    "git stash show -p",
    "git reset src/a.rs",
    "git reset --soft HEAD~1",
    "git checkout main",
    "git checkout -b feat/x",
    "git checkout -- src/a.rs",
    "git restore src/a.rs",
    "git restore --staged .",
    "git restore -S .",
    "git restore --staged --worktree src/a.rs",
    "git switch main",
    "git switch -c feat/x",
    "git clean -fd src/x",
    "git clean -n",
    "git clean -ndx",
    "git clean -nfdx .",
    "git reset --keep origin/main",
    "git stash list 2>/dev/null",
    "cargo test --test it_db --no-run",
    "cargo clippy --test it_db -- -D warnings",
    "cargo test --lib",
    "cargo test --lib x::  # no --all-targets",
    "git push --force-with-lease origin feat/x # not main",
    "# git push -f origin main",
    "cargo test --lib --bins --test it_offline --all-features -- --skip it_db",
    "cargo test --all-targets --no-run",
    "cargo test --all-features \\\n  --lib sql_guard::",
    "cargo nextest run --lib sql_guard:: 2>&1 | tail",
    "cargo +nightly test --doc",
    "cargo build --all-targets",
    "echo cargo test --all-targets",
    "bin/test --test it_db explain_e2e::",
    "bin/snapshot-check --slot a src/x.rs -- bin/test --test it_db a::",
]


def run_hook(script, payload, env=None):
    return subprocess.run(
        [sys.executable, "-I", os.path.join(HERE, script)],
        input=payload, capture_output=True, text=True, env=env, check=False,
    )


class GuardBashTest(unittest.TestCase):
    def test_discarding_the_whole_tree(self):
        for command in DISCARDS:
            with self.subTest(command=command):
                self.assertIn("other agents' uncommitted work", guard.refusal(command) or "")

    def test_a_raw_cargo_test_names_targets_that_need_no_stack(self):
        for command in RAW_CARGO_TESTS:
            with self.subTest(command=command):
                self.assertIn("bin/test --test it_db", guard.refusal(command) or "")

    def test_the_stack_suites_are_ci_s(self):
        root = os.path.dirname(os.path.dirname(HERE))
        with open(os.path.join(root, ".github/workflows/ci.yml"), encoding="utf-8") as ci:
            line = next(line for line in ci if line.startswith("  STACK_SUITES: "))
        self.assertEqual(guard.STACK_SUITES, set(line.split()[1:]))

    def test_refuses(self):
        for command in REFUSED:
            with self.subTest(command=command):
                self.assertIsNotNone(guard.refusal(command))

    def test_allows(self):
        for command in ALLOWED:
            with self.subTest(command=command):
                self.assertIsNone(guard.refusal(command))

    def test_refusal_exits_2_with_reason(self):
        done = run_hook("guard_bash.py", json.dumps({"tool_input": {"command": "git push -f origin main"}}))
        self.assertEqual(done.returncode, 2)
        self.assertIn("Force-push to main", done.stderr)

    def test_fails_open_on_bad_input(self):
        self.assertEqual(run_hook("guard_bash.py", "{bad json").returncode, 0)

    def test_off_switch(self):
        env = dict(os.environ, DBMCP_HOOKS_OFF="1")
        payload = json.dumps({"tool_input": {"command": "git push -f origin main"}})
        self.assertEqual(run_hook("guard_bash.py", payload, env).returncode, 0)


class PostEditTest(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())

    def write(self, path, lines):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as out:
            out.write("// x\n" * lines)

    def test_security_path_note(self):
        self.assertIn("security review required", post_edit.security_note("src/authz/mod.rs"))
        self.assertIsNone(post_edit.security_note("src/transport/mod.rs"))

    def test_spec_note(self):
        self.assertIsNotNone(post_edit.spec_note("src/tools/run_query.rs"))
        self.assertIsNone(post_edit.spec_note("src/audit/mod.rs"))

    def test_size_note(self):
        self.write("src/big.rs", post_edit.MAX_LOC + 1)
        self.write("src/small.rs", 10)
        self.assertIn("300 LOC", post_edit.size_note("src/big.rs", self.root))
        self.assertIsNone(post_edit.size_note("src/small.rs", self.root))

    def test_release_note(self):
        self.assertIn("chore(release)", post_edit.version_note("Cargo.toml"))
        self.assertIsNone(post_edit.version_note("README.md"))

    def test_committed_migration_note(self):
        self.write("migrations/0001_x.sql", 1)
        self.write("migrations/0002_new.sql", 1)
        subprocess.run(["git", "init", "-q", self.root], check=True)
        subprocess.run(["git", "-C", self.root, "add", "migrations/0001_x.sql"], check=True)
        self.assertIn("committed migration", post_edit.migration_note("migrations/0001_x.sql", self.root))
        self.assertIsNone(post_edit.migration_note("migrations/0002_new.sql", self.root))

    def test_two_agents_on_one_file(self):
        def edit(agent, path="src/a.rs"):
            return post_edit.collision_note(path, self.root, {"agent_id": agent, "agent_type": "query-exec"})

        self.assertIsNone(edit("aaaaaaaaaa"))  # no .git: nothing recorded, nothing said
        os.makedirs(os.path.join(self.root, ".git"))
        self.assertIsNone(edit("aaaaaaaaaa"))
        self.assertIsNone(edit("aaaaaaaaaa"))
        self.assertIsNone(edit("bbbbbbbbbb", "src/b.rs"))
        self.assertIn("query-exec aaaaaaaa", edit("bbbbbbbbbb"))
        self.assertIn("query-exec bbbbbbbb", edit("aaaaaaaaaa"))
        records = os.path.join(self.root, ".git", "dbmcp-edits")
        for record in os.listdir(records):
            os.utime(os.path.join(records, record), (0, 0))
        self.assertIsNone(edit("bbbbbbbbbb"))  # hours old: the other agent is done
        self.assertIsNone(post_edit.collision_note("src/a.rs", self.root, {}))

    def test_outside_root_is_ignored(self):
        self.assertIsNone(post_edit.relative("/etc/passwd", self.root))
        self.assertIsNone(post_edit.relative("missing.rs", self.root))

    def test_never_fails_the_edit(self):
        self.assertEqual(run_hook("post_edit.py", "{bad json").returncode, 0)
        payload = json.dumps({"tool_input": {"file_path": "/etc/passwd"}})
        self.assertEqual(run_hook("post_edit.py", payload).returncode, 0)


if __name__ == "__main__":
    unittest.main()
