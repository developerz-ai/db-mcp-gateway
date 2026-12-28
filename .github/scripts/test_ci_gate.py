"""Pins ci.yml's gate: green only on success, or a skip `changes` ordered."""

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ci_gate import SKIP_ONLY_WHEN, problems  # noqa: E402

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci_gate.py")
CI_YML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "workflows", "ci.yml")
DOCS_ONLY = {
    "code": "false",
    "deps": "false",
    "image": "false",
    "msrv": "false",
    "website": "true",
    "deploy": "false",
}


def run(changes_result="success", outputs=None, **results):
    needs = {job: {"result": "success", "outputs": {}} for job in SKIP_ONLY_WHEN}
    needs["changes"] = {"result": changes_result, "outputs": outputs or {}}
    for job, result in results.items():
        needs[job.replace("_", "-")] = {"result": result, "outputs": {}}
    return needs


SKIPPABLE = [job for job, answer in SKIP_ONLY_WHEN.items() if answer]


class Gate(unittest.TestCase):
    def test_all_green_passes(self):
        self.assertEqual(problems(run()), [])

    def test_docs_only_skips_pass(self):
        skipped = {job: "skipped" for job in SKIPPABLE if job not in ("website", "offline-tests")}
        needs = run(outputs=DOCS_ONLY)
        for job in skipped:
            needs[job]["result"] = "skipped"
        self.assertEqual(problems(needs), [])

    def test_a_run_without_test_or_offline_tests_fails(self):
        # Whatever `changes` answered: only one of the two may skip on it.
        for code in ("true", "false", ""):
            needs = run(outputs={**DOCS_ONLY, "code": code})
            needs["test"]["result"] = needs["offline-tests"]["result"] = "skipped"
            self.assertTrue(problems(needs), f"code={code}")

    def test_offline_tests_may_skip_only_when_test_runs(self):
        for code, found in (("true", []), ("false", ["offline-tests: skipped"])):
            needs = run(outputs={**DOCS_ONLY, "code": code})
            needs["offline-tests"]["result"] = "skipped"
            self.assertEqual(problems(needs), found, f"code={code}")

    def test_a_failed_changes_fails_even_when_everything_skipped(self):
        needs = run(changes_result="failure")
        for job in SKIPPABLE:
            needs[job]["result"] = "skipped"
        found = problems(needs)
        self.assertIn("changes: failure", found)
        for job in SKIPPABLE:
            self.assertIn(f"{job}: skipped", found)

    def test_outputs_of_a_failed_changes_are_ignored(self):
        # `changes` can write `code=false` and fail afterwards.
        needs = run(changes_result="failure", outputs=DOCS_ONLY)
        needs["test"]["result"] = "skipped"
        self.assertEqual(problems(needs), ["changes: failure", "test: skipped"])

    def test_a_skip_changes_did_not_order_fails(self):
        needs = run(outputs={"code": "true", "deps": "false"})
        needs["test"]["result"] = "skipped"
        needs["audit"]["result"] = "skipped"
        self.assertEqual(problems(needs), ["test: skipped"])

    def test_empty_filter_output_is_not_false(self):
        needs = run(outputs={})
        needs["clippy"]["result"] = "skipped"
        self.assertEqual(problems(needs), ["clippy: skipped"])

    def test_unskippable_jobs_must_succeed(self):
        for job in ("fmt", "secret-scan", "scripts", "public-tree"):
            needs = run(outputs=DOCS_ONLY)
            needs[job]["result"] = "skipped"
            self.assertEqual(problems(needs), [f"{job}: skipped"])

    def test_failure_and_cancelled_fail(self):
        for result in ("failure", "cancelled", ""):
            needs = run()
            needs["yugabyte"]["result"] = result
            self.assertEqual(len(problems(needs)), 1)

    def test_needs_and_table_stay_in_step(self):
        needs = run()
        del needs["msrv"]
        needs["new-job"] = {"result": "success"}
        self.assertEqual(
            problems(needs), ["msrv: missing from gate.needs", "new-job: not in ci_gate.py's table"]
        )


def job_needs(workflow, job):
    """The `needs: [...]` list of `job` in ci.yml (stdlib only, no YAML parser)."""
    found = re.search(rf"^  {re.escape(job)}:\n(?:    .*\n)*?    needs: \[([^\]]*)\]", workflow, re.M)
    if not found:
        raise AssertionError(f"ci.yml has no `{job}` job with a one-line needs list")
    return [name.strip() for name in found.group(1).split(",")]


class Workflow(unittest.TestCase):
    """The table above is only half the contract: ci.yml must list the same jobs."""

    def setUp(self):
        with open(CI_YML, encoding="utf-8") as f:
            self.workflow = f.read()

    def test_gate_needs_exactly_the_table(self):
        self.assertEqual(sorted(job_needs(self.workflow, "gate")), sorted(SKIP_ONLY_WHEN))

    def test_merge_waits_on_every_gated_job(self):
        needs = job_needs(self.workflow, "merge")
        self.assertEqual(sorted(set(needs) - {"build", "gate"}), sorted(SKIP_ONLY_WHEN))

    def test_every_skip_output_is_emitted_by_changes(self):
        outputs = set(re.findall(r"^      (\w+): \$\{\{ steps\.diff\.outputs\.\1 \}\}$", self.workflow, re.M))
        self.assertEqual({answer.split("=")[0] for answer in SKIP_ONLY_WHEN.values() if answer}, outputs)

    def test_each_job_skips_on_the_answer_the_table_allows(self):
        """A job whose `if:` skips on anything else is red on a good PR, or
        (`offline-tests`) skipped together with the job it stands in for."""
        for job, answer in SKIP_ONLY_WHEN.items():
            body = re.search(rf"^  {re.escape(job)}:\n((?:    .*\n)*?)    steps:", self.workflow, re.M).group(1)
            condition = re.search(r"^    if: (.*)$", body, re.M)
            if answer is None:
                self.assertIsNone(condition, job)
                continue
            output, value = answer.split("=")
            self.assertEqual(
                condition.group(1),
                f"${{{{ !cancelled() && needs.changes.outputs.{output} != '{value}' }}}}",
                job,
            )


class ChangesFilter(unittest.TestCase):
    """Runs the real `changes` step script from ci.yml over a throwaway PR checkout."""

    @staticmethod
    def step_script():
        with open(CI_YML, encoding="utf-8") as f:
            workflow = f.read()
        found = re.search(r"^      - id: diff\n(?:.*\n)*?        run: \|\n((?:          .*\n|\n)+)", workflow, re.M)
        assert found, "ci.yml has no `changes` step with id diff"
        return textwrap.dedent(found.group(1))

    def outputs(self, changed_paths):
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_OUTPUT": os.path.join(tmp, "out"),
                "RUNNER_TEMP": tmp,
                "BEFORE": "",
                "STACK_SUITES": "it_db",
            }

            def git(*args):
                subprocess.run(["git", "-C", repo, "-c", "commit.gpgsign=false", *args], env=env, check=True, capture_output=True)

            os.mkdir(repo)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            for path in changed_paths:
                os.makedirs(os.path.dirname(os.path.join(repo, path)) or repo, exist_ok=True)
                with open(os.path.join(repo, path), "w", encoding="utf-8") as f:
                    f.write("x\n")
            git("add", "-A")
            git("commit", "-q", "-m", "pr")
            subprocess.run(["bash", "-euo", "pipefail", "-c", self.step_script()], cwd=repo, env=env, check=True, capture_output=True)
            with open(env["GITHUB_OUTPUT"], encoding="utf-8") as f:
                return dict(line.strip().split("=", 1) for line in f if "=" in line)

    def test_a_dz_brief_alone_is_docs_only(self):
        self.assertEqual(self.outputs([".dz/schedules/release-due.md"])["code"], "false")

    def test_the_maintainer_policy_runs_the_code_jobs(self):
        changed = [".dz/schedules/release-due.md", ".dz/maintainer/maintainer.yml"]
        self.assertEqual(self.outputs(changed)["code"], "true")

    def test_the_plugin_for_other_projects_is_docs_only(self):
        changed = [".claude-plugin/marketplace.json", "plugins/db-gateway/.claude-plugin/plugin.json"]
        self.assertEqual(self.outputs(changed)["code"], "false")
        self.assertEqual(self.outputs([*changed, "src/main.rs"])["code"], "true")

    def test_a_source_change_runs_the_code_jobs(self):
        self.assertEqual(self.outputs(["src/main.rs"])["code"], "true")


class Cli(unittest.TestCase):
    def invoke(self, env):
        return subprocess.run(
            [sys.executable, "-I", SCRIPT], env=env, capture_output=True, text=True, check=False
        )

    def test_exit_codes(self):
        self.assertEqual(self.invoke({"NEEDS": json.dumps(run())}).returncode, 0)
        red = self.invoke({"NEEDS": json.dumps(run(changes_result="failure"))})
        self.assertEqual(red.returncode, 1)
        self.assertIn("::error::changes: failure", red.stdout)
        self.assertEqual(self.invoke({}).returncode, 2)
        self.assertEqual(self.invoke({"NEEDS": "not json"}).returncode, 2)


if __name__ == "__main__":
    unittest.main()
