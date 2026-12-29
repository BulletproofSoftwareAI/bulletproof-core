"""CI's job for the tests that need another repository: a missing checkout is red, never a skip."""

import ast
import fnmatch
import glob
import os
import re
import subprocess
import sys
import tempfile
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_CI = os.path.join(_ROOT, ".github", "workflows", "ci.yml")
# The ten tests, and the commit of each checkout. A change here is a decision, not a side effect.
_TESTS = [
    "tests.test_approval_gate.Parity.test_baseline_self_check",
    "tests.test_approval_gate.Parity.test_monitor_is_the_one_stricter_shell",
    "tests.test_approval_gate.Parity.test_surface_fallback_is_governance_text",
    "tests.test_bench.LiveBudgetTest.test_core_within_a_generous_ceiling_of_the_old_guard",
    "tests.test_golden_done_check.Replay.test_baseline_gate_replays_identically",
    "tests.test_golden_parity.BaselineSelfCheckTest.test_replay_old_vs_old_is_clean",
    "tests.test_outbound_surface.Parity.test_baseline_self_check",
    "tests.test_policy_engine.GovernanceReplayTest.test_core_replay_is_identical",
    "tests.test_policy_engine.GovernanceReplayTest.test_the_observing_runner_changes_nothing",
    "tests.test_secret_output_guard.ReleasedGuard.test_not_weaker_than_the_released_guard_apart_from_its_fixed_names",
    "tests.test_session_collision_guard.Parity.test_baseline_self_check",
]
_PINS = {
    ".baselines/governance": "4806b26ee708d6a6b9fcfb39515c27cd3203913f",
    ".baselines/governance-main": "bd47bdfe8ebb6fd0897208da094e4b169addd88f",
    ".baselines/validation-gate": "e72c02c9de25767106b86145c8a04b1905323245",
}
_FRAMEWORKS = os.path.join(_ROOT, ".github", "workflows", "frameworks.yml")
_VARS = ("BULLETPROOF_GOVERNANCE_GUARDS", "BULLETPROOF_GOVERNANCE_ROOT", "BULLETPROOF_VALIDATION_GATE")


def _job():
    """The text of ci.yml's job ``baselines``."""
    with open(_CI, encoding="utf-8") as fh:
        return re.search(r"(?ms)^  baselines:\n(.*?)(?=^  \w|\Z)", fh.read()).group(1)


def _runs(job):
    """[(environment, test names)] of each step that calls the runner."""
    out = []
    for step in re.split(r"(?m)^      - ", job):
        if "tools/run_no_skip.py" in step:
            out.append((dict(re.findall(r"(?m)^ +(BULLETPROOF_\w+): (.+)$", step)),
                        re.findall(r"tests\.[\w.]+", step)))
    return out


def imported(root, starts):
    """Repository files that `starts` import, directly or not (imports inside functions included)."""
    def find(module):
        for base in ("src", ""):
            path = os.path.join(base, *module.split("."))
            for cand in (path + ".py", os.path.join(path, "__init__.py")):
                if os.path.isfile(os.path.join(root, cand)):
                    yield cand
    todo, seen = list(starts), set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        with open(os.path.join(root, path), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        package = path[len("src/"):] if path.startswith("src/") else path
        package = os.path.dirname(package).replace(os.sep, ".")
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    up = package.split(".")[:len(package.split(".")) - node.level + 1]
                    base = ".".join(up + ([node.module] if node.module else []))
                names = [base] + [base + "." + a.name for a in node.names]
            for name in names:
                parts = name.split(".")
                for i in range(1, len(parts) + 1):
                    todo += find(".".join(parts[:i]))
    return seen


class RunNoSkipTest(unittest.TestCase):
    def run_tool(self, names, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("BULLETPROOF_")}
        clean.update(env)
        return subprocess.run([sys.executable, os.path.join(_ROOT, "tools", "run_no_skip.py")] + names,
                              cwd=_ROOT, env=clean, capture_output=True, text=True, timeout=300)

    def test_every_test_of_the_job_is_red_without_its_checkout(self):
        runs = _runs(_job())
        self.assertGreaterEqual(len(runs), 2)
        for env, names in runs:
            for name in names:
                with self.subTest(test=name), tempfile.TemporaryDirectory() as tmp:
                    out = self.run_tool([name])
                    self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                    self.assertIn("REFUSED: %s" % name, out.stdout)
                    absent = {k: os.path.join(tmp, "absent", os.path.basename(v)) for k, v in env.items()}
                    out = self.run_tool([name], **absent)
                    self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                    for var in env:
                        self.assertIn("REFUSED: %s names a path" % var, out.stdout)

    def test_a_passing_test_is_green_and_nothing_is_red(self):
        out = self.run_tool(["tests.test_run_no_skip.Sample.test_passes"])
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for names in ([], ["tests.test_run_no_skip.Sample.test_absent"]):
            self.assertEqual(self.run_tool(names).returncode, 1, names)

    def test_the_job_runs_the_eleven_tests_and_cannot_be_green_without_them(self):
        self.assertEqual(sorted(n for _, names in _runs(_job()) for n in names), _TESTS)
        self.assertNotRegex(_job(), r"(?m)^\s*(?:- )?(?:continue-on-error|if):")
        for command in re.findall(r"(?s)run: (.*?)(?=\n      - |\Z)", _job()):
            self.assertNotRegex(command, r"[|;&]")  # `|| true` would make it green

    def test_each_step_reads_its_own_checkout(self):
        (main_env, _), (session_env, _) = _runs(_job())
        base = "${{ github.workspace }}/.baselines/"
        self.assertEqual(main_env, {
            "BULLETPROOF_GOVERNANCE_GUARDS": base + "governance/guards",
            "BULLETPROOF_GOVERNANCE_ROOT": base + "governance",
            "BULLETPROOF_VALIDATION_GATE": base + "validation-gate/completion_claim_gate.py"})
        self.assertEqual(session_env, {"BULLETPROOF_GOVERNANCE_GUARDS": base + "governance-main/guards"})

    def test_an_expected_failure_is_red(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "expected_failure.py"), "w", encoding="utf-8") as fh:
                fh.write("import unittest\n\n\nclass T(unittest.TestCase):\n    @unittest.expectedFailure\n"
                         "    def test_fails(self):\n        self.fail()\n")
            out = self.run_tool(["expected_failure.T.test_fails"], PYTHONPATH=tmp)
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn("REFUSED: expected_failure.T.test_fails failed as expected", out.stdout)

    def test_a_variable_of_another_tool_does_not_matter(self):
        out = self.run_tool(["tests.test_run_no_skip.Sample.test_passes"], BULLETPROOF_OTHER="no path")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_every_test_that_needs_a_checkout_is_in_the_job(self):
        """A new test file that asks for one of the checkouts has to be named in the job."""
        named = {n.split(".")[1] for _, names in _runs(_job()) for n in names}
        here = os.path.dirname(os.path.abspath(__file__))
        asking = set()
        for entry in os.listdir(here):
            if entry.startswith("test_") and entry.endswith(".py") and entry != os.path.basename(__file__):
                with open(os.path.join(here, entry), encoding="utf-8") as fh:
                    text = fh.read()
                if any(v in text for v in _VARS):
                    asking.add(entry[:-3])
        self.assertEqual(asking, named)

    def test_the_checkouts_are_the_recorded_baselines(self):
        """Every checkout has its own pin, a full commit that tests/golden/BASELINE.md names, and keeps no token."""
        steps = [s for s in re.split(r"(?m)^      - ", _job()) if s.startswith("uses: actions/checkout@")]
        self.assertEqual(len(steps), 4)
        pins = {}
        for step in steps:
            self.assertRegex(step, r"(?m)^ +persist-credentials: false$")
            if "repository:" in step:
                pins[re.search(r"(?m)^ +path: (\S+)", step).group(1)] = re.search(r"(?m)^ +ref: (\S+)", step).group(1)
        with open(os.path.join(_ROOT, "tests", "golden", "BASELINE.md"), encoding="utf-8") as fh:
            recorded = fh.read()
        self.assertEqual(pins, _PINS)
        for pin in pins.values():
            self.assertIn("`%s`" % pin, recorded)


class FrameworksWorkflowTest(unittest.TestCase):
    """frameworks.yml: without the built environments its tests are red, and its paths exist."""

    run_tool = RunNoSkipTest.run_tool

    def setUp(self):
        with open(_FRAMEWORKS, encoding="utf-8") as fh:
            self.text = fh.read()

    def test_every_named_test_is_red_without_its_environment(self):
        if os.path.exists(os.path.join(_ROOT, ".venvs")):
            self.skipTest("an environment is built here (.venvs), so nothing is missing")
        names = re.findall(r"tests\.(?!yml)[\w.]+", self.text)
        self.assertEqual(names, [
            "tests.test_envs.BuiltEnvTest.test_langgraph",
            "tests.test_envs.BuiltEnvTest.test_openai_agents",
            "tests.integration.test_langgraph_live.LiveDriverTest",
            "tests.integration.test_langgraph_live.LiveMiddlewareTest",
            "tests.integration.test_openai_agents_live.LiveGuardrailTest",
            "tests.integration.test_openai_agents_live.LiveDaemonTest"])
        for name in names:
            with self.subTest(test=name):
                out = self.run_tool([name])
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertIn("REFUSED: %s" % name, out.stdout)

    def test_the_job_cannot_be_green_without_its_tests(self):
        job = self.text.split("\njobs:\n")[1]
        self.assertNotIn("continue-on-error", job)
        self.assertEqual(set(re.findall(r"(?m)^\s*(?:- )?if: (.+)$", job)), {"steps.cache.outputs.cache-hit != 'true'"})
        steps = [s for s in re.split(r"(?m)^      - ", job) if "tests." in s]
        self.assertEqual(len(steps), 3)
        for step, python in zip(steps, ("python", ".venvs/langgraph/bin/python", ".venvs/openai_agents/bin/python")):
            command = " ".join(re.search(r"(?s)\n +run: (?:>-)?(.*)", step).group(1).split())
            self.assertRegex(command, r"\A%s tools/run_no_skip\.py( tests\.[\w.]+)+\Z" % re.escape(python))

    def test_no_test_runs_before_the_cache_is_saved_and_no_token_is_kept(self):
        """A test could change an environment; saved afterwards, the change would come back in the next run."""
        self.assertNotIn("actions/cache@", self.text)  # it saves at the end of the job
        self.assertLess(self.text.index("actions/cache/save@"), self.text.index("python tools/run_no_skip.py"))
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("--require-hashes", self.text)

    def test_a_version_tag_starts_it(self):
        patterns = re.search(r"tags: \[(.+)\]", self.text).group(1).replace("'", "").split(", ")
        for tag, starts in (("v0.1.0", True), ("core--v0.1.0", True), ("nightly", False)):
            self.assertEqual(any(fnmatch.fnmatchcase(tag, p) for p in patterns), starts, tag)

    def paths(self):
        return re.findall(r"(?m)^      - ([\w./*-]+)$", self.text.split("\n  push:")[0])

    def test_every_file_the_live_tests_import_starts_it(self):
        live = os.listdir(os.path.join(_ROOT, "tests", "integration"))
        starts = ["tests/integration/" + n for n in live if n.endswith("_live.py") and "codex" not in n] + [
            "conformance/drive.py", "conformance/drivers/langgraph.py", "conformance/drivers/openai_agents.py"]
        files = imported(_ROOT, starts)
        self.assertIn("tests/hostile_policies.py", files)
        self.assertIn("src/bulletproof_core/adapters/claude_code.py", files)
        for path in sorted(files):
            self.assertTrue(any(path == p or p.endswith("/**") and path.startswith(p[:-2])
                                or p.endswith("/*.py") and os.path.dirname(path) == p[:-5] for p in self.paths()), path)

    def test_every_path_that_starts_the_workflow_exists(self):
        """A renamed file would otherwise leave the workflow asleep without a word."""
        self.assertGreater(len(self.paths()), 10)
        for path in self.paths():
            self.assertTrue(glob.glob(os.path.join(_ROOT, path), recursive=True), path)

    def test_every_live_test_file_of_the_two_frameworks_starts_it(self):
        for path in glob.glob(os.path.join(_ROOT, "tests", "integration", "test_*_live.py")):
            name = os.path.basename(path)
            self.assertEqual("codex" not in name, "tests/integration/" + name in self.text, name)


class Sample(unittest.TestCase):
    def test_passes(self):
        pass


if __name__ == "__main__":
    unittest.main()
