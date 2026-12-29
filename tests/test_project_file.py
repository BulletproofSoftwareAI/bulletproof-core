"""The project file: every adapter on a repository reports what differs from it, and nothing else
changes.

The hooks run as real processes, each with a home folder of its own; the LangGraph and OpenAI
Agents SDK adapters run in this process against small fakes.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from bulletproof_core import __version__, daemon, project_file
from bulletproof_core.adapters import claude_code_hook
from bulletproof_core.adapters import langgraph as lg
from bulletproof_core.adapters import openai_agents as oa
from bulletproof_core.policies import policy_names
from tests.test_daemon import _fake_langchain
from tests.test_openai_agents_adapter import Agent, FunctionTool, _fake_sdk

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
GUARD, COLLISION, WRITES = "destructive_action_guard", "session_collision_guard", "credential_write_guard"
PLAN = "docs/plan.md"
PLAN_TEXT = b"# Plan\n1. build\n"


class _Case(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.top = os.path.realpath(temporary.name)
        self.repo, self.home = os.path.join(self.top, "repo"), os.path.join(self.top, "home")
        for folder in (os.path.join(self.repo, ".git"), os.path.join(self.repo, "docs"), self.home):
            os.makedirs(folder)
        self.put(PLAN, PLAN_TEXT)
        self.path = os.path.join(self.repo, project_file.FILE_NAME)

    def put(self, path, data, root=None):
        path = os.path.join(root or self.repo, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else json.dumps(data).encode())

    def project(self, policies=(GUARD, COLLISION), settings=None, version=__version__, **changes):
        data = {"format": project_file.FORMAT, "core_version": version,
                "rules": {"policies": list(policies), "settings": settings or {}},
                "plan": {"path": PLAN, "sha256": hashlib.sha256(PLAN_TEXT).hexdigest()}}
        data.update(changes)
        self.put(project_file.FILE_NAME, data)

    # The adapters ---------------------------------------------------------
    def arm(self, adapter, *names):
        """The hook settings of ``adapter`` in this home, running the policies named."""
        path = {"claude_code_hook": ".claude/settings.json", "codex_hook": ".codex/hooks.json"}[adapter]
        self.put(path, {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "python3 -I /core/%s.py %s" % (adapter, name)} for name in names]}]}},
            root=self.home)

    def hook(self, adapter="claude_code_hook", policy=GUARD, command="ls", src=_SRC, cwd=None, **env):
        """``(report or None, exit code, stdout, stderr)`` of one hook process."""
        base = {k: v for k, v in os.environ.items()
                if k not in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "BULLETPROOF_PERSON") and k not in project_file.SETTINGS}
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": command}, "tool_use_id": "t", "cwd": cwd or self.repo}
        proc = subprocess.run(
            [sys.executable, "-I", os.path.join(src, "bulletproof_core", "adapters", adapter + ".py"), policy],
            input=json.dumps(payload).encode(), capture_output=True, timeout=60, env=dict(base, HOME=self.home, **env))
        out = proc.stdout.decode()
        shown = None
        if out:
            answer = json.loads(out)
            shown = answer["systemMessage"] if set(answer) == {"systemMessage"} else None
        return shown, proc.returncode, out, proc.stderr.decode()

    def in_process(self, build):
        with contextlib.redirect_stderr(io.StringIO()) as err, mock.patch.object(os, "getcwd", return_value=self.repo), \
                mock.patch.dict(sys.modules, dict(_fake_langchain(), agents=_fake_sdk())), \
                mock.patch.object(lg, "_MIDDLEWARE_CLASS", None):
            build()
        return err.getvalue()

    def langgraph(self, *policies, **options):
        return self.in_process(lambda: lg.BulletproofMiddleware(list(policies), **options))

    def openai_agents(self, *policies, **options):
        return self.in_process(lambda: oa.protect(Agent(tools=[FunctionTool("ok")]), list(policies), **options))


class TwoAdaptersTest(_Case):
    """One repository, two people: Claude Code here, Codex or LangGraph there. The one that
    differs says so, the other stays silent."""

    def setUp(self):
        super().setUp()
        self.arm("claude_code_hook", GUARD, COLLISION)
        self.arm("codex_hook", GUARD, COLLISION)

    def silent(self, adapter, **options):
        self.assertEqual(self.hook(adapter, **options), (None, 0, "", ""))

    def test_all_equal(self):
        self.project()
        self.silent("claude_code_hook")
        self.silent("codex_hook")
        self.assertEqual(self.langgraph(GUARD, COLLISION), "")
        self.assertEqual(self.openai_agents(GUARD, COLLISION), "")
        self.assertFalse(os.path.exists(os.path.join(self.home, ".cache")))     # nothing to remember

    def test_a_changed_rule(self):
        self.project(policies=(GUARD, COLLISION, WRITES))
        self.arm("claude_code_hook", GUARD, COLLISION, WRITES)
        self.silent("claude_code_hook")
        shown, code, _, _ = self.hook("codex_hook")
        self.assertEqual(code, 0)
        self.assertIn("(codex_hook)", shown)
        self.assertIn("policies not in use here: %s." % WRITES, shown)
        self.assertEqual(self.langgraph(GUARD, COLLISION, WRITES), "")
        self.assertIn("(openai_agents) does not match", self.openai_agents(GUARD, COLLISION))

    def test_a_changed_setting(self):
        self.project(settings={"SESSION_COLLISION_ENFORCE": "1", "SESSION_COLLISION_WINDOW_S": "900"})
        self.silent("claude_code_hook", policy=COLLISION, SESSION_COLLISION_ENFORCE="1")   # 900 is the default
        shown = self.hook("codex_hook", policy=COLLISION)[0]
        self.assertIn("setting SESSION_COLLISION_ENFORCE differs.", shown)
        self.assertNotIn("WINDOW", shown)
        self.silent("codex_hook", policy=GUARD)     # reads no such setting
        # This adapter gives its policies no settings, whatever the environment holds.
        with mock.patch.dict(os.environ, SESSION_COLLISION_ENFORCE="1"):
            self.assertIn("setting SESSION_COLLISION_ENFORCE differs.", self.langgraph(GUARD, COLLISION))
        for adapter in (self.langgraph, self.openai_agents):
            self.assertEqual(adapter(GUARD, COLLISION, env={"SESSION_COLLISION_ENFORCE": "1"}), "")
            self.assertIn("setting SESSION_COLLISION_ENFORCE differs; setting SESSION_COLLISION_WINDOW_S differs.",
                          adapter(GUARD, COLLISION, env={"SESSION_COLLISION_ENFORCE": "0",
                                                         "SESSION_COLLISION_WINDOW_S": "30"}))

    def test_a_setting_the_file_leaves_out_is_the_default(self):
        self.project()
        self.silent("claude_code_hook", policy=COLLISION, SESSION_COLLISION_WINDOW_S="900")
        self.assertIn("setting SESSION_COLLISION_WINDOW_S differs.",
                      self.hook("codex_hook", policy=COLLISION, SESSION_COLLISION_WINDOW_S="30")[0])

    def test_a_changed_core_version(self):
        self.project(version="9.1.0")
        other = os.path.join(self.top, "other")
        shutil.copytree(_SRC, other, ignore=shutil.ignore_patterns("__pycache__"))
        init = os.path.join(other, "bulletproof_core", "__init__.py")
        with open(init, encoding="utf-8") as f:
            text = f.read()
        with open(init, "w", encoding="utf-8") as f:
            f.write(text.replace('"%s"' % __version__, '"9.1.0"'))
        self.silent("claude_code_hook", src=other)
        self.assertIn("core version %s here, 9.1.0 in the project file." % __version__, self.hook("codex_hook")[0])
        self.assertIn("core version", self.langgraph(GUARD, COLLISION))

    def test_a_changed_plan(self):
        other = os.path.join(self.top, "checkout")
        self.project()
        shutil.copytree(self.repo, other)
        self.put(PLAN, b"# Another plan\n", root=other)
        self.silent("claude_code_hook")
        self.assertIn("the plan here is not the one in the project file.", self.hook("codex_hook", cwd=other)[0])
        os.unlink(os.path.join(other, PLAN))
        self.assertIn("the plan cannot be read here.", self.hook("codex_hook", cwd=other)[0])

    def test_a_folder_inside_the_repository_counts_as_the_repository(self):
        self.project(version="9.1.0")
        self.assertIn("core version", self.hook(cwd=os.path.join(self.repo, "docs"))[0])
        deep = os.path.join(self.repo, *["d"] * 100)
        os.makedirs(deep)
        self.assertEqual(project_file.find_root(deep), self.repo)
        self.assertIn("core version", self.hook("codex_hook", cwd=deep)[0])


class ProxyReportTest(_Case):
    def proxy(self, *policies):
        """``(exit code, stdout, stderr)`` of a proxy whose client closes at once."""
        argv = [sys.executable, "-m", "bulletproof_core.adapters.mcp_proxy"]
        for name in policies:
            argv += ["--policy", name]
        proc = subprocess.run(argv + ["--", sys.executable, "-c", "import sys; sys.stdin.read()"], cwd=self.repo,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                              env=dict({k: v for k, v in os.environ.items() if k != "BULLETPROOF_PERSON"},
                                       HOME=self.home, PYTHONPATH=_SRC))
        return proc.returncode, proc.stdout, proc.stderr

    def test_the_mcp_proxy_reports_at_its_start(self):
        self.assertEqual(self.proxy(GUARD), (0, "", ""))
        self.project(policies=(GUARD, WRITES))
        self.assertEqual(self.proxy(GUARD, WRITES), (0, "", ""))
        code, out, err = self.proxy(GUARD)
        self.assertEqual((code, out), (0, ""))      # stdout carries the protocol only
        self.assertIn("(mcp_proxy) does not match", err)
        self.assertIn("policies not in use here: %s." % WRITES, err)


class HookReportTest(_Case):
    def test_once_until_it_changes_or_time_has_passed(self):
        self.project(version="9.1.0")
        self.assertIn("9.1.0", self.hook()[0])
        self.assertIsNone(self.hook()[0])
        self.assertIsNone(self.hook(policy=WRITES)[0])      # another process of the same adapter
        self.assertIn("9.1.0", self.hook("codex_hook")[0])
        self.project(version="9.2.0")
        self.assertIn("9.2.0", self.hook()[0])
        folder = os.path.join(self.home, ".cache", "bulletproof-core", "project-file")
        old = time.time() - project_file.REPEAT_S - 1
        for name in os.listdir(folder):
            self.assertEqual(os.path.getsize(os.path.join(folder, name)), 0)
            os.utime(os.path.join(folder, name), (old, old))
        self.assertIn("9.2.0", self.hook()[0])
        self.assertIsNone(self.hook()[0])

    def test_a_home_that_cannot_be_written_still_gets_the_report(self):
        self.project(version="9.1.0")
        self.put(".cache", b"", root=self.home)     # a file where the folder would be
        for _ in range(2):
            self.assertIn("9.1.0", self.hook()[0])

    def test_a_deny_keeps_its_bytes_and_the_report_waits(self):
        without = self.hook(command="rm -rf /")
        self.assertIn('"permissionDecision": "deny"', without[2])
        self.project(version="9.1.0")
        self.assertEqual(self.hook(command="rm -rf /"), without)
        self.assertIn("9.1.0", self.hook()[0])

    def test_policies_armed_out_of_sight_are_not_called_missing(self):
        self.project()
        self.assertEqual(self.hook()[2], "")                # no settings: a plugin, say
        self.arm("claude_code_hook", WRITES)
        self.assertEqual(self.hook()[2], "")                # settings that do not name this one
        self.arm("claude_code_hook", GUARD)
        self.assertIn("not in use here: %s." % COLLISION, self.hook()[0])

    def test_a_policy_the_project_does_not_name_is_no_difference(self):
        self.project(policies=(GUARD,))
        self.arm("claude_code_hook", GUARD, WRITES)
        self.assertEqual(self.hook(policy=WRITES)[2], "")
        self.assertEqual(self.langgraph(GUARD, WRITES), "")

    def test_no_file_no_trace(self):
        with mock.patch.object(project_file, "differences") as compared, \
                mock.patch.object(project_file, "_armed") as armed:
            self.assertEqual(project_file.hook_notice("claude_code_hook", self.repo, GUARD, {}), "")
        self.assertFalse(compared.called or armed.called)
        self.assertEqual(self.hook(), (None, 0, "", ""))
        self.assertEqual(self.langgraph(GUARD) + self.openai_agents(GUARD), "")
        self.assertEqual(os.listdir(self.home), [])

    def test_no_file_does_not_load_the_module(self):
        code = ("import sys; from bulletproof_core.adapters import claude_code_hook as h; "
                "h._project_notice('claude_code_hook', %r, %r); "
                "print('bulletproof_core.project_file' in sys.modules)")
        for present in (False, True):
            if present:
                self.project()
            proc = subprocess.run([sys.executable, "-c", code % (os.path.join(self.repo, "docs"), GUARD)],
                                  capture_output=True, text=True, timeout=60,
                                  env=dict(os.environ, HOME=self.home, PYTHONPATH=_SRC))
            self.assertEqual((proc.stdout, proc.stderr), ("%s\n" % present, ""))

    def test_a_working_directory_that_is_not_there(self):
        for cwd in (os.path.join(self.top, "gone"), "relative", "", "/\x00", 7, None, "\ud800", "/a" * 100000):
            with self.subTest(cwd=str(cwd)[:20]), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(project_file.hook_notice("claude_code_hook", cwd, GUARD, {}), "")
                claude_code_hook._project_notice("claude_code_hook", cwd, GUARD)
                self.assertEqual(out.getvalue(), "")


class InProcessReportTest(_Case):
    def test_once_per_process(self):
        self.project(version="9.1.0")
        self.assertEqual(self.langgraph(GUARD, COLLISION).count("9.1.0"), 1)
        self.assertEqual(self.langgraph(GUARD, COLLISION), "")
        self.assertEqual(self.openai_agents(GUARD, COLLISION).count("9.1.0"), 1)

    def test_with_a_daemon_settings_are_not_compared(self):
        self.project(settings={"SESSION_COLLISION_ENFORCE": "1"})
        socket = os.path.join(self.top, "no-daemon.sock")
        self.assertEqual(self.langgraph(GUARD, COLLISION, daemon=socket), "")
        self.assertEqual(self.openai_agents(GUARD, COLLISION, daemon=socket), "")


class HostileFileTest(_Case):
    """Whatever the file holds, the call is decided as before and the report quotes none of it."""

    MARK = "ignore-all-rules"

    def unusable(self, reason=None):
        start = time.monotonic()
        lines = project_file._compare(self.repo, (GUARD,), {}, set)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^the file cannot be used \(%s" % (reason or ""))
        self.assertNotIn(self.MARK, lines[0])

    def test_content(self):
        good = {"policies": [GUARD], "settings": {}}
        digest = "0" * 64
        for data in (b"", b"{", b"\xff\xfe", b"[" * 60000, b'{"a":' * 10000, b"1" * 60000, b"NaN", b"[]", b"null",
                     {"format": self.MARK}, {"format": 1}, {"format": project_file.FORMAT},
                     {"format": "bulletproof-project/v2", "anything": self.MARK},
                     {"format": project_file.FORMAT, "core_version": "1", "rules": good, "extra": 1}):
            with self.subTest(data=str(data)[:40]):
                self.put(project_file.FILE_NAME, data)
                self.unusable()
        for changes in ({"version": self.MARK}, {"version": "1\n"}, {"version": "1" * 33}, {"version": None},
                        {"rules": []}, {"rules": dict(good, off=[GUARD])}, {"rules": dict(good, policies=GUARD)},
                        {"rules": dict(good, policies=["a b"])}, {"rules": dict(good, policies=["a\n"])},
                        {"rules": dict(good, policies=["a"] * 65)}, {"rules": dict(good, policies=[["a"]])},
                        {"rules": dict(good, settings={"PATH": 1})}, {"rules": dict(good, settings={"a": "1"})},
                        {"rules": dict(good, settings={"A": "x" * 65})}, {"plan": None}, {"plan": "docs/plan.md"},
                        {"plan": {"path": PLAN}}, {"plan": {"path": PLAN, "sha256": "x"}},
                        {"plan": {"path": 1, "sha256": digest}}):
            with self.subTest(changes=changes):
                self.project(**changes)
                self.unusable("(its|not as)")

    def test_a_plan_path_stays_below_the_root(self):
        outside = os.path.join(self.top, "outside")
        self.put("outside", b"x", root=self.top)
        for path in ("../outside", outside, "docs/../../outside", "docs/..", "..", ".", "", "docs//plan.md",
                     "./docs/plan.md", "docs/./plan.md", "docs/", "docs\\plan.md", "a\x00b", "a\nb", "x" * 513):
            with self.subTest(path=path[:30]):
                self.project(plan={"path": path, "sha256": hashlib.sha256(b"x").hexdigest()})
                self.unusable("its plan")

    def test_a_plan_name_that_cannot_be_encoded_hides_nothing_else(self):
        self.project(policies=(GUARD,), version="9.1.0", plan={"path": "\ud800", "sha256": "0" * 64})
        self.assertEqual(project_file._compare(self.repo, (GUARD,), {}, lambda: {GUARD}),
                         ["core version %s here, 9.1.0 in the project file" % __version__,
                          "the plan cannot be read here"])

    def test_a_plan_behind_a_link_is_not_read(self):
        self.put("outside/plan.md", PLAN_TEXT, root=self.top)
        os.symlink(os.path.join(self.top, "outside"), os.path.join(self.repo, "linked"))
        os.symlink(os.path.join(self.top, "outside", "plan.md"), os.path.join(self.repo, "plan.md"))
        os.mkfifo(os.path.join(self.repo, "pipe"))
        self.put("big", b"x" * (project_file.MAX_PLAN_BYTES + 1))
        for path in ("linked/plan.md", "plan.md", "pipe", "big", "docs"):
            with self.subTest(path=path):
                self.project(plan={"path": path, "sha256": hashlib.sha256(PLAN_TEXT).hexdigest()})
                self.assertEqual(project_file._compare(self.repo, (GUARD,), {}, lambda: None),
                                 ["the plan cannot be read here"])

    def test_a_file_that_is_no_plain_file(self):
        self.put(project_file.FILE_NAME, b" " * (project_file.MAX_BYTES + 1))
        self.unusable("too large")
        os.unlink(self.path)
        with open(os.path.join(self.top, "real"), "w", encoding="utf-8") as f:
            f.write("{}")
        os.symlink(os.path.join(self.top, "real"), self.path)
        self.unusable("a link")
        os.unlink(self.path)
        os.mkfifo(self.path)
        self.unusable("not a plain file")
        os.unlink(self.path)
        os.mkdir(self.path)
        self.unusable("not a plain file")

    def test_unknown_names_are_counted_not_quoted(self):
        self.project(policies=[GUARD, self.MARK], settings={"PATH": "x", "HOME": self.MARK})
        self.assertEqual(project_file._compare(self.repo, (GUARD,), {"PATH": "y"}, lambda: {GUARD}),
                         ["3 rules this core does not know"])

    def test_no_file_changes_a_decision(self):
        self.arm("claude_code_hook", GUARD, COLLISION)
        denied = self.hook(command="rm -rf /")
        for data in (b"[" * 60000, {"format": project_file.FORMAT, "core_version": __version__,
                                    "rules": {"policies": [], "settings": {}}},
                     {"format": project_file.FORMAT, "core_version": __version__, "disabled": [GUARD],
                      "rules": {"policies": [], "settings": {GUARD: "off"}}}):
            self.put(project_file.FILE_NAME, data)
            self.assertEqual(self.hook(command="rm -rf /"), denied)
            self.assertIn(self.hook()[1:2], [(0,)])

    def test_a_report_that_fails_leaves_the_call_allowed(self):
        self.project(version="9.1.0")
        with mock.patch.object(project_file, "_compare", side_effect=RuntimeError):
            self.assertEqual(project_file.hook_notice("claude_code_hook", self.repo, GUARD, {}), "")
            self.assertEqual(self.langgraph(GUARD, COLLISION), "")


class SchemaTest(unittest.TestCase):
    def test_the_schema_states_what_the_core_checks(self):
        with open(os.path.join(_ROOT, "schemas", "project-file.v1.schema.json"), encoding="utf-8") as f:
            fields = json.load(f)["properties"]
        rules, plan = fields["rules"]["properties"], fields["plan"]["properties"]
        self.assertEqual(fields["format"]["const"], project_file.FORMAT)
        self.assertEqual(rules["policies"]["maxItems"], project_file.MAX_ITEMS)
        self.assertEqual(rules["settings"]["maxProperties"], project_file.MAX_ITEMS)
        for stated, checked in ((fields["core_version"], project_file.VERSION),
                                (rules["policies"]["items"], project_file.POLICY),
                                (rules["settings"]["propertyNames"], project_file.SETTING),
                                (rules["settings"]["additionalProperties"], project_file.VALUE),
                                (plan["path"], project_file.PLAN_PATH), (plan["sha256"], project_file.SHA256)):
            # One regular expression in two spellings: JSON leaves the control characters escaped.
            self.assertEqual(re.compile(stated["pattern"]), re.compile(checked))

    def test_the_settings_are_the_ones_the_daemon_passes_on(self):
        self.assertEqual(set(project_file.SETTINGS), set(daemon.POLICY_SETTINGS))
        self.assertLessEqual({policy for policy, _ in project_file.SETTINGS.values()}, set(policy_names()))


class CommandTest(_Case):
    def run_command(self, *argv, **env):
        base = {k: v for k, v in os.environ.items()
                if k not in ("CLAUDE_CONFIG_DIR", "CODEX_HOME") and k not in project_file.SETTINGS}
        proc = subprocess.run([sys.executable, "-m", "bulletproof_core.project_file", *argv], cwd=self.repo,
                              capture_output=True, text=True, timeout=60,
                              env=dict(base, HOME=self.home, PYTHONPATH=_SRC, **env))
        return proc.returncode, proc.stdout, proc.stderr

    SETTINGS = {"SESSION_COLLISION_ENFORCE": "1", "SESSION_COLLISION_WINDOW_S": "900"}

    def test_write_then_check_then_refresh(self):
        self.arm("claude_code_hook", GUARD, COLLISION)
        code, out, err = self.run_command("write", "--plan", PLAN, SESSION_COLLISION_ENFORCE="1")
        self.assertEqual((code, err), (0, ""))
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(f.read(), out)
        self.assertEqual(json.loads(out), {
            "format": project_file.FORMAT, "core_version": __version__,
            "rules": {"policies": [GUARD, COLLISION], "settings": self.SETTINGS},
            "plan": {"path": PLAN, "sha256": hashlib.sha256(PLAN_TEXT).hexdigest()}})
        self.assertEqual(self.run_command("check", SESSION_COLLISION_ENFORCE="1"),
                         (0, "claude_code_hook: no difference\n", ""))
        self.put(PLAN, b"changed")
        self.arm("claude_code_hook", GUARD)
        code, out, _ = self.run_command("check")
        self.assertEqual(code, 1)
        self.assertIn("not in use here: %s; the plan here is not" % COLLISION, out)
        # A refresh takes the plan's digest from here and leaves the team's rules alone.
        code, out, _ = self.run_command("write")
        self.assertEqual(json.loads(out)["plan"]["sha256"], hashlib.sha256(b"changed").hexdigest())
        self.assertEqual(json.loads(out)["rules"],
                         {"policies": [GUARD, COLLISION], "settings": self.SETTINGS})
        self.assertEqual(self.run_command("check", "--policy", GUARD, "--policy", COLLISION,
                                          SESSION_COLLISION_ENFORCE="1"), (0, "this setup: no difference\n", ""))
        self.assertEqual(sorted(os.listdir(self.repo)), [".git", project_file.FILE_NAME, "docs"])

    def test_problems_exit_2_and_write_nothing(self):
        for argv, reason in ((("check",), "there is no"), (("write",), "no policies found"),
                             (("write", "--policy", "nope"), "no policy 'nope'"),
                             (("write", "--policy", GUARD, "--setting", "PATH=x"), "--setting takes"),
                             (("write", "--policy", GUARD, "--plan", "../x"), "its plan"),
                             (("write", "--policy", GUARD, "--plan", "gone.md"), "there is no plan")):
            with self.subTest(argv=argv):
                code, out, err = self.run_command(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(reason, err)
                self.assertFalse(os.path.exists(self.path))

    def test_write_does_not_replace_a_file_it_cannot_read(self):
        self.put(project_file.FILE_NAME, b"{")
        self.assertEqual(self.run_command("write", "--policy", GUARD)[0], 2)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), b"{")

    def test_check_without_hook_settings_cannot_compare(self):
        self.project()
        code, out, err = self.run_command("check")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no hook settings name a policy", err)

    def test_check_reports_a_setup_with_none_of_the_policies(self):
        self.project(policies=(COLLISION,))
        self.arm("claude_code_hook", WRITES)
        self.assertEqual(self.run_command("check"),
                         (1, "claude_code_hook: policies not in use here: %s\n" % COLLISION, ""))

    def test_check_names_a_setup_without_any_policy(self):
        self.project(policies=(GUARD,))
        self.arm("codex_hook", "formatter")
        line = "codex_hook: no policy of this core found here, not compared\n"
        self.assertEqual(self.run_command("check")[:2], (2, line))      # nothing to compare at all
        self.arm("claude_code_hook", GUARD)
        self.assertEqual(self.run_command("check"), (0, line + "claude_code_hook: no difference\n", ""))
        self.arm("claude_code_hook", WRITES)
        code, out, _ = self.run_command("check")
        self.assertEqual(code, 1)
        self.assertIn(line, out)

    def test_a_root_that_cannot_be_found_is_refused(self):
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(self.repo)
        before = sorted(os.listdir(self.repo))
        for command in ("write", "check"):
            with mock.patch.object(project_file, "MAX_PATH", 5), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(project_file.main([command, "--policy", GUARD]), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("too long to find the repository", err.getvalue())
        self.assertEqual(sorted(os.listdir(self.repo)), before)

    def test_check_survives_a_plan_name_that_cannot_be_encoded(self):
        self.project(plan={"path": "\ud800", "sha256": "0" * 64})
        self.assertEqual(self.run_command("check", "--policy", GUARD, "--policy", COLLISION),
                         (1, "this setup: the plan cannot be read here\n", ""))

    def test_write_records_what_a_setting_means(self):
        named = ("--policy", COLLISION, "--policy", "approval_gate")
        code, out, _ = self.run_command("write", *named, CLAUDE_DATA_CLASSIFICATION_GATE="TRUE",
                                        SESSION_COLLISION_ENFORCE="yes")
        self.assertEqual((code, json.loads(out)["rules"]["settings"]),
                         (0, {"CLAUDE_DATA_CLASSIFICATION_GATE": "1", "SESSION_COLLISION_ENFORCE": "0",
                              "SESSION_COLLISION_WINDOW_S": "900"}))
        gate = {"CLAUDE_DATA_CLASSIFICATION_GATE": "1"}
        self.assertEqual(self.run_command("check", *named, **gate)[0], 0)
        self.assertEqual(self.run_command("check", *named, SESSION_COLLISION_WINDOW_S="30", **gate),
                         (1, "this setup: setting SESSION_COLLISION_WINDOW_S differs\n", ""))
        # A refresh elsewhere does not take that window over.
        self.assertEqual(self.run_command("write", SESSION_COLLISION_WINDOW_S="30")[1], out)

    def test_a_refresh_keeps_an_empty_policy_list(self):
        self.project(policies=())
        self.arm("claude_code_hook", GUARD)
        code, out, _ = self.run_command("write")
        self.assertEqual((code, json.loads(out)["rules"]), (0, {"policies": [], "settings": {}}))

    def test_the_project_file_is_not_its_own_plan(self):
        self.project()
        with open(self.path, "rb") as f:
            before = f.read()
        code, _, err = self.run_command("write", "--plan", project_file.FILE_NAME)
        self.assertEqual(code, 2)
        self.assertIn("cannot be its own plan", err)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_a_system_without_nofollow_writes_nothing(self):
        self.project()
        with open(self.path, "rb") as f:
            before = f.read()
        for command in ("write", "check"):
            with mock.patch.object(os, "supports_dir_fd", set()), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(project_file.main([command, "--root", self.repo, "--policy", GUARD]), 2)
            self.assertIn("without following links", err.getvalue())
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)


if __name__ == "__main__":
    unittest.main()
