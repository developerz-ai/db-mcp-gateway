"""Pins release.yml's mcp_registry job: it can neither hold back nor redden a
release, runs only the publisher it names, and lists the tag's version. Step
scripts run verbatim, on stubbed tools."""

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# Serves $ARCHIVE whatever the URL, which it logs.
CURL = """#!/usr/bin/env bash
while (( $# )); do
  case $1 in -o) out=$2; shift ;; https://*) echo "$1" >> "$CALLS" ;; esac
  shift
done
cp "$ARCHIVE" "$out"
"""
# Logs its arguments; `login` fails with $LOGIN_RC.
PUBLISHER = """#!/usr/bin/env bash
echo "$*" >> "$CALLS"
[[ $1 != login ]] || exit "${LOGIN_RC:-0}"
"""


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


WORKFLOW = read(".github/workflows/release.yml")


def job(name):
    return re.search(rf"^  {name}:\n((?:    .*\n|\n|  #.*\n)*)", WORKFLOW, re.M)[1]


JOB = job("mcp_registry")


def step(title):
    found = re.search(
        rf"^      - name: {re.escape(title)}\n(?:        .*\n)*?        run: \|\n((?:          .*\n)+)", JOB, re.M
    )
    return textwrap.dedent(found[1])


class Job(unittest.TestCase):
    def test_it_follows_the_release_and_nothing_waits_for_it(self):
        self.assertIn("    needs: [github_release]\n", JOB)
        self.assertEqual(WORKFLOW.count("mcp_registry"), 2)  # the job, and the note on OIDC

    def test_its_failure_does_not_fail_the_run_but_leaves_an_error(self):
        self.assertIn("    continue-on-error: true\n", JOB)
        self.assertRegex(JOB, r'\n        if: failure\(\)\n        run: echo "::error::\$GITHUB_REF_NAME is released, but ')

    def test_a_prerelease_is_not_listed(self):
        self.assertIn("    if: ${{ !contains(github.ref_name, '-') }}\n", JOB)

    def test_it_holds_no_more_than_the_login_needs(self):
        granted = re.search(r"    permissions:\n((?:      .*\n)+)", JOB)[1]
        self.assertEqual(
            sorted(re.findall(r"^      (\S+: \S+)$", granted, re.M)), ["contents: read", "id-token: write"]
        )
        self.assertNotIn("secrets.", JOB)


class Steps(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.calls = os.path.join(self.dir, "calls")
        open(self.calls, "w", encoding="utf-8").close()
        os.mkdir(os.path.join(self.dir, "tools"))
        self.write("tools/curl", CURL)

    def write(self, path, text):
        path = os.path.join(self.dir, path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o755)

    def run_step(self, title, **env):
        return subprocess.run(
            ["bash", "-e", "-c", step(title)],
            cwd=ROOT,
            env={
                "PATH": os.path.join(self.dir, "tools") + os.pathsep + os.environ["PATH"],
                "HOME": self.dir,
                "CALLS": self.calls,
                "RUNNER_TEMP": self.dir,
                "GITHUB_REF_NAME": "v9.8.7",
                "REGISTRY": "ghcr.io",
                "IMAGE_NAME": "developerz-ai/db-mcp-gateway",
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def called(self):
        with open(self.calls, encoding="utf-8") as f:
            return f.read().splitlines()

    def install(self, digest=None):
        archive = os.path.join(self.dir, "archive.tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            entry = tarfile.TarInfo("mcp-publisher")
            entry.size = len(PUBLISHER)
            tar.addfile(entry, io.BytesIO(PUBLISHER.encode()))
        with open(archive, "rb") as f:
            digest = digest or hashlib.sha256(f.read()).hexdigest()
        return self.run_step("install mcp-publisher", ARCHIVE=archive, VERSION="1.2.3", SHA256=digest)

    def test_the_publisher_is_pinned_by_version_and_checksum(self):
        self.assertRegex(JOB, r"\n          VERSION: \d+\.\d+\.\d+\n          SHA256: [0-9a-f]{64}\n")
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "mcp-publisher")))
        self.assertRegex(self.called()[0], r"/releases/download/v1\.2\.3/mcp-publisher_linux_amd64\.tar\.gz$")

    def test_another_archive_is_not_unpacked(self):
        self.assertNotEqual(self.install(digest="0" * 64).returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "mcp-publisher")))

    def test_the_tag_gives_both_versions_and_changes_nothing_else(self):
        run = self.run_step("set the version from the tag")
        self.assertEqual(run.returncode, 0, run.stderr)
        with open(os.path.join(self.dir, "server.json"), encoding="utf-8") as f:
            stamped = json.load(f)
        expected = json.loads(read("server.json"))
        expected["version"] = "9.8.7"
        expected["packages"][0]["identifier"] = "ghcr.io/developerz-ai/db-mcp-gateway:9.8.7"
        self.assertEqual(stamped, expected)

    def test_it_publishes_the_stamped_file_once_logged_in(self):
        self.write("mcp-publisher", PUBLISHER)
        self.assertNotEqual(self.run_step("publish to the MCP registry", LOGIN_RC="1").returncode, 0)
        self.assertEqual(self.called(), ["login github-oidc"])
        self.assertEqual(self.run_step("publish to the MCP registry").returncode, 0)
        self.assertEqual(self.called()[1:], ["login github-oidc", f"publish --skip-existing {self.dir}/server.json"])


if __name__ == "__main__":
    unittest.main()
