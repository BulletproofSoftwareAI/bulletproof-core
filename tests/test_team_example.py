"""Three people on one repository with Claude Code, Codex and LangGraph (docs/team-example.md).

One real team server on a Unix socket. alice's calls go through the Claude Code hook script and
bob's through the Codex one, each as a process of its own. carol's go through a real LangGraph
agent run when LangChain can be imported, else through the adapter's translation and ``decide``,
as in ``tests/test_langgraph_adapter.py``. ``examples/team_of_three.py`` holds the set-up.
"""

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_EXAMPLE = os.path.join(_ROOT, "examples", "team_of_three.py")
_spec = importlib.util.spec_from_file_location("team_of_three", _EXAMPLE)
example = importlib.util.module_from_spec(_spec)
with mock.patch.dict(os.environ):  # loading the example switches tracing off; not for the tests after these
    _spec.loader.exec_module(example)

PEOPLE = example.PEOPLE
_no_tracing = mock.patch.dict(os.environ, dict.fromkeys(example.TRACING, "false"))


def setUpModule():
    _no_tracing.start()


def tearDownModule():
    _no_tracing.stop()


# Loads the example and prints the tracing variables as they were when LangChain was first looked
# for, and as they are afterwards. Works without LangChain too: the import is seen, then fails.
_LOAD = """
import json, os, runpy, sys
names = ["LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2"]
seen = []
class Watch:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in ("langchain", "langchain_core", "langgraph", "langsmith") and not seen:
            seen.append([os.environ.get(n) for n in names])
sys.meta_path.insert(0, Watch())
runpy.run_path(sys.argv[1], run_name="example")
seen.append([os.environ.get(n) for n in names])
if "langsmith" in sys.modules:
    from langsmith.utils import tracing_is_enabled
    seen.append(tracing_is_enabled())
print(json.dumps(seen))
"""


class SetUpTest(unittest.TestCase):
    """What the example settles before it starts anything."""

    def test_tracing_is_off_before_langchain_is_loaded(self):
        env = dict(os.environ, **dict.fromkeys(example.TRACING, "true"))
        done = subprocess.run([sys.executable, "-c", _LOAD, _EXAMPLE], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        seen = json.loads(done.stdout.decode())
        self.assertEqual(seen[:2], [["false"] * 4] * 2)
        self.assertNotIn(True, seen[2:])  # LangSmith's own answer, when it was loaded

    def test_a_machine_with_a_pinned_server_is_told_at_the_start(self):
        with tempfile.NamedTemporaryFile() as pin, mock.patch.object(example.team, "SERVER_FILE", pin.name), \
                mock.patch.object(example, "Team") as started, \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(example.main(), 2)
        started.assert_not_called()
        self.assertEqual(out.getvalue(), "")
        self.assertIn("cannot run here: %s names the team server" % pin.name, err.getvalue())


class ThreeToolsTest(unittest.TestCase):
    def setUp(self):
        why = example.cannot_run()
        if why:
            self.skipTest(why)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.team = example.Team(folder.name)
        self.team.__enter__()
        self.addCleanup(self.team.__exit__)

    def same_refusal(self, call, policy):
        """All three are refused by ``policy`` with the same words; the three answers."""
        answers = [call(person) for person in PEOPLE]
        self.assertEqual([a[:2] for a in answers], [("deny", policy)] * 3)
        self.assertEqual(len({re.sub(r"\bR[0-9]+\b", "R", a.reason) for a in answers}), 1, answers)
        self.assertEqual(self.team.tools["carol"].ran, [])
        return answers

    def verify_copy(self, name, change):
        """``verify`` on a copy of the trail whose lines ``change`` was given."""
        with open(os.path.join(self.team.store, "chain.jsonl"), encoding="utf-8") as handle:
            lines = handle.readlines()
        change(lines)
        store = os.path.join(self.team.folder, name)
        os.mkdir(store, 0o700)
        with open(os.path.join(store, "chain.jsonl"), "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        return self.team.admin("verify", store=store)

    def test_the_same_action_gets_the_same_verdict(self):
        self.assertIn("force", self.same_refusal(self.team.push, "destructive_action_guard")[0].reason)
        self.assertNotIn(example.PLANTED, self.same_refusal(self.team.plant, "credential_write_guard")[0].reason)
        self.same_refusal(self.team.send, "team_approval_gate")
        for call in (self.team.status, self.team.write):
            self.assertEqual([call(person) for person in PEOPLE], [example.ALLOWED] * 3)
        self.assertEqual(self.team.tools["carol"].ran, ["run", "write_file"])

    def test_one_trail_names_all_three_and_verifies(self):
        answers = self.same_refusal(self.team.send, "team_approval_gate")
        self.team.approve("bob", example.request_of(answers[0]))
        self.assertEqual(self.team.send("alice"), example.ALLOWED)

        rows = self.team.rows()
        self.assertEqual([row["seq"] for row in rows], list(range(1, len(rows) + 1)))
        asked = [row for row in rows if row["type"] == "team.approval_asked"]
        self.assertEqual([row["person"]["id"] for row in asked], list(PEOPLE))
        self.assertEqual(["R%d" % row["seq"] for row in asked], [example.request_of(a) for a in answers])
        self.assertEqual(len({row["attrs"]["action_sha256"] for row in asked}), 1)     # one and the same action
        self.assertEqual([(row["type"], row["person"]["id"]) for row in rows[-2:]],
                         [("team.approval_given", "bob"), ("team.approval_used", "alice")])
        code, out = self.team.admin("verify")
        self.assertEqual((code, out.split(",")[0]), (0, "ok: %d rows" % len(rows)))

        def rename(lines):
            row = json.loads(lines[asked[1]["seq"] - 1])
            row["person"]["id"] = "alice"
            lines[asked[1]["seq"] - 1] = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"

        self.assertEqual(self.verify_copy("same", lambda lines: None)[0], 0)
        self.assertEqual(self.verify_copy("renamed", rename)[0], 1)
        self.assertEqual(self.verify_copy("missing", lambda lines: lines.pop(asked[1]["seq"] - 1))[0], 1)

    def test_a_repeated_request_that_still_waits_adds_no_row(self):
        for person in PEOPLE:
            with self.subTest(person=person):
                first = example.request_of(self.team.send(person))
                rows = self.team.rows()
                self.assertEqual(example.request_of(self.team.send(person)), first)
                self.assertEqual(self.team.rows(), rows)

    def test_carols_calls_are_made_in_the_repository(self):
        """Also when the example is started from another folder: the project file is looked up there."""
        other = os.path.join(self.team.folder, "other")
        os.mkdir(other)
        real, seen, looked = example.lg.tool_call_to_core_event, [], []

        def translate(*args, **kwargs):
            seen.append(os.getcwd())
            return real(*args, **kwargs)

        def load(root):
            looked.append(root)

        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(other)
        with mock.patch.object(example.lg, "tool_call_to_core_event", translate), \
                mock.patch("bulletproof_core.project_file.load", load):
            for call in (self.team.status, self.team.write, self.team.send):
                call("carol")
        self.assertEqual(seen, [self.team.repo] * 3)
        self.assertEqual(looked, [self.team.repo] * 3 if example.LANGCHAIN else [])
        self.assertEqual(os.getcwd(), other)

    def test_a_removed_person_is_no_longer_accepted(self):
        self.team.add("dave")       # approves for all three, and stays
        for person in PEOPLE:
            with self.subTest(person=person):
                # Approved first, so that only the removal can be what stops it.
                self.team.approve("dave", example.request_of(self.team.send(person)))
                self.assertEqual(self.team.admin("remove", person)[0], 0)
                rows = len(self.team.rows())
                answer = self.team.send(person)
                self.assertEqual(answer[:2], ("deny", "team_approval_gate"))
                self.assertIn("this token is not valid", answer.reason)
                self.assertEqual(len(self.team.rows()), rows)
        self.assertEqual(self.team.admin("verify")[0], 0)

    def test_what_stays_on_the_members_machine(self):
        """The limits docs/team-example.md states: local answers leave no row, and need no sign-in."""
        rows = len(self.team.rows())
        self.same_refusal(self.team.push, "destructive_action_guard")
        self.same_refusal(self.team.plant, "credential_write_guard")
        self.assertEqual(self.team.admin("remove", "alice")[0], 0)
        self.assertEqual(self.team.status("alice"), example.ALLOWED)
        self.assertEqual(self.team.push("alice").decision, "deny")
        self.assertEqual(len(self.team.rows()), rows + 1)       # the removal

    def test_the_example_runs(self):
        done = subprocess.run([sys.executable, _EXAMPLE], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout.decode() + done.stderr.decode())
        self.assertNotIn(b"NOT EXPECTED", done.stdout)
        self.assertNotRegex(done.stdout + done.stderr, rb"(?:work|approval)-[A-Za-z0-9_-]{40}")


if __name__ == "__main__":
    unittest.main()
