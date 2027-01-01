"""Pins what ci.yml's speed depends on and must not cost: the shards of `test`
cover every test, the Rust cache week, the image layers a new commit keeps, and
the steps that run work side by side still fail when any of it fails. Step
scripts run verbatim, on stubbed tools."""

import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CI_YML = os.path.join(HERE, "..", "workflows", "ci.yml")
ROOT = os.path.join(HERE, "..", "..")
DOCKERFILE = os.path.join(ROOT, "Dockerfile")

# `date` at $NOW: the step's own `-d` words, if any, count from there.
DATE = """#!/usr/bin/env bash
relative=
while (( $# )); do
  case $1 in -u) ;; -d) relative=$2; shift ;; +*) format=$1 ;; esac
  shift
done
exec /usr/bin/env -i /usr/bin/date -u -d "$NOW $relative" "$format"
"""
# `gh api …caches…`: $CACHED entries under the key asked for, or an API error.
GH = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$CALLS"
[[ -n ${CACHED:-} ]] || exit 1
echo "$CACHED"
"""
# `docker buildx imagetools`: `create` fails for the registry in $BROKEN.
DOCKER = """#!/usr/bin/env bash
case "$*" in
  *"imagetools create"*)
    echo "$*" >> "$CALLS"
    [[ -z ${BROKEN:-} || $* != *"$BROKEN"* ]] ;;
  *"imagetools inspect ghcr"*) echo '{"digest":"sha256:ghcr"}' ;;
  *"imagetools inspect docr"*) echo '{"digest":"sha256:docr"}' ;;
esac
"""


def workflow():
    with open(CI_YML, encoding="utf-8") as f:
        return f.read()


def job(name):
    """The text of one job of ci.yml (stdlib only, no YAML parser)."""
    found = re.search(rf"^  {re.escape(name)}:\n((?:    .*\n|  #.*\n|\s*\n)*)", workflow(), re.M)
    if not found:
        raise AssertionError(f"ci.yml has no `{name}` job")
    return found.group(1)


def step(job_name, title):
    """The `run: |` script of the step whose `name:` or `id:` is `title`."""
    found = re.search(
        rf"^      (?:- |  )(?:name|id): {re.escape(title)}\n(?:        .*\n)*?        run: \|\n((?:          .*\n|\s*\n)+)",
        job(job_name),
        re.M,
    )
    if not found:
        raise AssertionError(f"`{job_name}` has no step `{title}` with a `run: |` script")
    return textwrap.dedent(found.group(1))


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.calls = os.path.join(self.dir, "calls")
        self.out = os.path.join(self.dir, "out")
        os.mkdir(os.path.join(self.dir, "tools"))
        for path in (self.calls, self.out):
            open(path, "w", encoding="utf-8").close()

    def write(self, path, text):
        path = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o755)

    def run_step(self, script, **env):
        tools = os.path.join(self.dir, "tools")
        return subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=self.dir,
            env={
                "PATH": f"{tools}:{os.environ['PATH']}",
                "CALLS": self.calls,
                "GITHUB_OUTPUT": self.out,
                "GITHUB_REPOSITORY": "o/r",
                **env,
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def outputs(self):
        with open(self.out, encoding="utf-8") as f:
            return dict(line.rstrip("\n").split("=", 1) for line in f)


class Shards(unittest.TestCase):
    def test_the_shards_are_every_slice(self):
        text = job("test")
        shards = [int(n) for n in re.search(r"^        shard: \[([\d, ]+)\]$", text, re.M).group(1).split(",")]
        self.assertEqual(shards, list(range(1, len(shards) + 1)))
        # The total is the matrix's size, never a number to keep in step.
        self.assertEqual(re.findall(r"--partition (.*)", text), ["slice:${{ matrix.shard }}/${{ strategy.job-total }}"])

    def test_a_failed_shard_leaves_the_others_running(self):
        self.assertRegex(job("test"), r"(?m)^      fail-fast: false\b")

    def test_one_shard_saves_the_cache(self):
        self.assertIn(
            "save-if: ${{ github.ref == 'refs/heads/main' && strategy.job-index == 0 }}\n",
            job("test"),
        )


class StackSuites(unittest.TestCase):
    """`changes` finds the docs a stack suite reads by the path in its source.
    `offline-tests` needs no such search: it runs every other target."""

    SUITES = re.search(r"^  STACK_SUITES: (.*)$", workflow(), re.M).group(1).split()

    def test_they_are_test_targets(self):
        for suite in self.SUITES:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "tests", suite, "main.rs")), suite)

    def test_they_spell_out_every_path_they_read(self):
        # A walked directory or a path put together at run time is invisible to
        # that search: the page could change with only the offline tests run.
        hidden = re.compile(r"CARGO_MANIFEST_DIR|\bread_dir\b|\bconcat!|\bcurrent_dir\b")
        found = []
        for name in ("common", *self.SUITES):
            for folder, _, files in os.walk(os.path.join(ROOT, "tests", name)):
                for file in (f for f in files if f.endswith(".rs")):
                    path = os.path.join(folder, file)
                    with open(path, encoding="utf-8") as f:
                        for number, line in enumerate(f, 1):
                            if hidden.search(line.split("//")[0]):
                                found.append(f"{os.path.relpath(path, ROOT)}:{number}: {line.strip()}")
        self.assertEqual(found, [], 'name the file in one literal, as include_str!("../../<path>") does')


class Week(Fixture):
    def week(self, now, event="pull_request", ref="refs/pull/1/merge", **env):
        self.write("tools/date", DATE)
        self.write("tools/gh", GH)
        result = self.run_step(
            step("changes", "week"), NOW=now, GITHUB_EVENT_NAME=event, GITHUB_REF=ref, **env
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.outputs()["week"]

    def test_a_pr_restores_this_weeks_entry(self):
        self.assertEqual(self.week("2026-12-21 06:27", CACHED="1"), "2026-W52")
        with open(self.calls, encoding="utf-8") as f:
            self.assertIn("key=v0-rust-ci-2026-W52-&", f.read())

    def test_a_pr_falls_back_to_last_weeks_entry(self):
        self.assertEqual(self.week("2026-12-21 06:27", CACHED="0"), "2026-W51")

    def test_a_failed_lookup_keeps_the_week_and_the_job(self):
        self.assertEqual(self.week("2026-12-21 06:27"), "2026-W52")

    def test_main_creates_this_weeks_entry(self):
        self.assertEqual(self.week("2026-12-21 06:38", "push", "refs/heads/main", CACHED="0"), "2026-W52")

    def test_the_sunday_run_writes_the_coming_week_however_late(self):
        for now, week in (
            ("2026-12-20 06:00", "2026-W52"),
            ("2026-12-21 04:00", "2026-W52"),  # started 22 h late, on Monday
            ("2027-01-03 06:00", "2027-W01"),  # over the ISO year
        ):
            self.assertEqual(self.week(now, "schedule", "refs/heads/main", CACHED="0"), week)

    def test_the_warm_run_is_on_sunday(self):
        self.assertIn('    - cron: "0 6 * * 0"\n', workflow())


class Publish(Fixture):
    """A `main` push publishes unless nothing since the last green run can
    reach the image. Run on a real repository, with `gh` stubbed."""

    def git(self, *args):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        return subprocess.run(
            ["git", *identity, *args], cwd=self.dir, env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, *paths):
        for path in paths:
            self.write(path, f"{self.git('rev-list', '--all', '--count')}\n")
            self.git("add", "-f", path)
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        super().setUp()
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", self.dir)
        self.green = self.commit("src/main.rs")

    def publish(self, green):
        """`green`: head commits of the green runs, newest first; None: the API fails."""
        body = "exit 1" if green is None else (
            """while (( $# )); do [[ $1 == --jq ]] && filter=$2; shift; done\n"""
            f"""printf '%s' '{json.dumps({"workflow_runs": [{"head_sha": sha} for sha in green]})}' | jq -r "$filter" """
        )
        self.write("tools/gh", f"#!/usr/bin/env bash\n{body}\n")
        head = self.git("rev-parse", "HEAD")
        result = self.run_step(step("changes", "publish"), GITHUB_SHA=head, RUNNER_TEMP=self.dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.outputs()["publish"]

    def test_docs_and_tests_publish_nothing(self):
        self.commit("website/docs/a.md", "tests/it_db/main.rs", "README.md", ".github/workflows/weekly.yml",
                    ".claude-plugin/marketplace.json", "plugins/x/.claude-plugin/plugin.json")
        self.assertEqual(self.publish([self.green]), "false")

    def test_the_image_and_unknown_paths_publish(self):
        for path in ("src/lib.rs", "src/CLAUDE.md", "Cargo.lock", "migrations/1.sql", "new-thing/x", "docs2", "plugins2/x",
                     "Dockerfile", ".dockerignore", "build.rs", ".cargo/config.toml", ".github/workflows/ci.yml"):
            base = self.git("rev-parse", "HEAD")
            self.commit(path, "docs/a.md")
            self.assertEqual(self.publish([base]), "true", path)

    def test_a_source_moved_to_docs_publishes(self):
        self.git("rm", "-q", "--cached", "src/main.rs")
        self.commit("docs/main.rs")
        self.assertEqual(self.publish([self.green]), "true")

    def test_a_change_whose_run_was_not_green_is_not_lost(self):
        self.commit("src/lib.rs")  # its run failed, or is still going
        self.commit("docs/a.md")
        self.assertEqual(self.publish([self.green]), "true")

    def test_a_re_run_is_not_compared_with_itself(self):
        head = self.commit("src/lib.rs")
        self.assertEqual(self.publish([head, self.green]), "true")

    def test_no_answer_publishes(self):
        self.commit("docs/a.md")
        for green in (None, [], ["0" * 40]):
            self.assertEqual(self.publish(green), "true", green)

    def test_a_publish_by_hand_runs_every_job(self):
        for publish, image in (("true", "true"), ("false", "false")):
            result = self.run_step(
                step("changes", "diff"), GITHUB_EVENT_NAME="workflow_dispatch", PUBLISH=publish, RUNNER_TEMP=self.dir
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            said = self.outputs()
            self.assertEqual({said[job] for job in ("image", "msrv", "website", "deploy")}, {image}, publish)
            self.assertEqual({said[job] for job in ("code", "deps")}, {"true"}, publish)

    def test_a_pr_that_changes_this_workflow_builds_the_site(self):
        # The job's Node version is set there: a PR once moved it and `gate` passed with the job skipped (#607).
        for path, builds in ((".github/workflows/ci.yml", "true"), ("src/lib.rs", "false")):
            self.commit(path)
            result = self.run_step(step("changes", "diff"), GITHUB_EVENT_NAME="pull_request", RUNNER_TEMP=self.dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.outputs()["website"], builds, path)

    def test_no_path_of_the_build_context_is_on_the_list(self):
        with open(os.path.join(ROOT, ".dockerignore"), encoding="utf-8") as f:
            context = [line[1:].strip() for line in f if line.startswith("!")]
        self.assertIn("src/", context)
        for path in context:
            base = self.git("rev-parse", "HEAD")
            self.commit(f"{path}x" if path.endswith("/") else path)
            self.assertEqual(self.publish([base]), "true", path)


class ShellTests(Fixture):
    def run_scripts(self, benchmark="echo benchmark", **scripts):
        for name, body in scripts.items():
            self.write(f"tests/bin/{name}.test.sh", body)
        if benchmark:
            self.write("benchmarks/a.test.sh", benchmark)
        return self.run_step(step("scripts", "shell regression scripts"))

    def test_every_script_runs_and_is_logged(self):
        names = [f"s{n}" for n in range(12)]
        result = self.run_scripts(**{name: f"echo ran {name}" for name in names})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in names:
            self.assertIn(f"::group::tests/bin/{name}.test.sh\nran {name}\n::endgroup::\n", result.stdout)

    def test_a_failing_script_fails_the_step_and_is_named(self):
        result = self.run_scripts(a="exit 3", b="echo fine", c="echo late; exit 1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::tests/bin/a.test.sh failed (3)", result.stdout)
        self.assertIn("::error::tests/bin/c.test.sh failed (1)", result.stdout)
        self.assertNotIn("b.test.sh failed", result.stdout)

    def test_a_script_without_an_exit_status_fails(self):
        # Killed with the shell that would have recorded its status.
        result = self.run_scripts(a='kill -9 "$PPID"', b="echo fine")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::tests/bin/a.test.sh failed (no exit status)", result.stdout)

    def test_the_benchmarks_scripts_run_too(self):
        # Same file name as one that passes in tests/bin: neither result may
        # stand in for the other.
        result = self.run_scripts(benchmark="exit 4", a="echo fine")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::benchmarks/a.test.sh failed (4)", result.stdout)
        self.assertNotIn("tests/bin/a.test.sh failed", result.stdout)

    def test_a_directory_without_scripts_is_a_failure(self):
        self.assertIn("no tests/bin/*.test.sh found", self.run_scripts().stdout)
        os.remove(os.path.join(self.dir, "benchmarks/a.test.sh"))
        result = self.run_scripts(benchmark=None, a="echo fine")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no benchmarks/*.test.sh found", result.stdout)


class BothRegistries(Fixture):
    """`merge` stages on GHCR and DOCR at once and publishes on one after the
    other: either one failing stops it."""

    def setUp(self):
        super().setUp()
        self.write("tools/docker", DOCKER)

    def test_staging(self):
        script = step("merge", "stage the indexes")
        env = {"SHORT": "abc1234", "GHCR_IMAGE": "ghcr.invalid/x", "DOCR_IMAGE": "docr.invalid/x"}
        for broken in ("ghcr", "docr"):
            self.assertNotEqual(self.run_step(script, BROKEN=broken, **env).returncode, 0, broken)
            self.assertEqual(self.outputs(), {}, "no digest to sign")
        result = self.run_step(script, **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"ghcr": "sha256:ghcr", "docr": "sha256:docr"})

    def test_publishing(self):
        script = step("merge", "publish the deployable tags")
        env = {f"{r}_JSON": f'{{"tags":["{r.lower()}.invalid/x:main","{r.lower()}.invalid/x:1"]}}' for r in ("GHCR", "DOCR")}
        env |= {f"{r}_REF": f"{r.lower()}.invalid/x@sha256:0" for r in ("GHCR", "DOCR")}
        # Each registry's tags on its own digest. Production rolls out what
        # DOCR has, so a GHCR that fails leaves DOCR's tags where they were.
        ghcr, docr = (
            f"buildx imagetools create -t {r}.invalid/x:main -t {r}.invalid/x:1 {r}.invalid/x@sha256:0"
            for r in ("ghcr", "docr")
        )
        for broken, calls in (("ghcr", [ghcr]), ("docr", [ghcr, docr]), ("", [ghcr, docr])):
            open(self.calls, "w").close()
            result = self.run_step(script, BROKEN=broken, **env)
            self.assertEqual(result.returncode == 0, not broken, result.stderr)
            with open(self.calls, encoding="utf-8") as f:
                self.assertEqual(f.read().splitlines(), calls, broken)


class ImageLayers(unittest.TestCase):
    def test_a_new_commit_sha_invalidates_no_layer(self):
        """GIT_SHA differs on every commit, so a layer built after it never
        hits the cache; in the builder stage that layer is the compile."""
        with open(DOCKERFILE, encoding="utf-8") as f:
            steps = [line for line in f if re.match(r"(FROM|ARG|ENV|RUN|COPY|WORKDIR|ADD) ", line)]
        first = next(i for i, line in enumerate(steps) if "GIT_SHA" in line)
        self.assertEqual(steps[first:], ["ARG GIT_SHA=unknown\n", "ENV GIT_SHA=${GIT_SHA}\n"])

    def test_only_the_image_nobody_runs_is_built_with_other_flags(self):
        """`image-check` builds the crate unoptimised. What is published takes the
        default, no flags; and the argument stands below the dependencies, whose
        layer both share."""
        with open(DOCKERFILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertGreater(lines.index("ARG CARGO_FLAGS="), next(i for i, l in enumerate(lines) if "chef cook" in l))
        self.assertIn("RUN cargo build --release --locked ${CARGO_FLAGS}", lines)
        folder = os.path.dirname(CI_YML)
        named = []
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                named += [name] * f.read().count("CARGO_FLAGS=")
        self.assertEqual(named, ["ci.yml"])
        # Its own crate only: a flag for the whole profile rebuilds the dependencies.
        self.assertRegex(
            job("image-check"), r"\n {12}CARGO_FLAGS=--config profile\.release\.package\.db-mcp-gateway\.opt-level=0\n"
        )


if __name__ == "__main__":
    unittest.main()
