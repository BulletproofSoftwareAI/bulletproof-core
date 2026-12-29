"""The destructive_action_guard policy: decisions, the plugin-armed rules, and the corpus.

Parity with the governance guard (governance--v0.5.0, as the plugin arms it) is replayed
case by case in ``test_golden_parity.CoreReplayTest``; these tests pin the decisions by
name, the parts the corpus cannot show (no environment override, no side effects, other
frameworks' tool categories) and the full-size hostile inputs.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
_TOOLS = os.path.join(_ROOT, "tools")
for _p in (_SRC, _TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef  # noqa: E402
from bulletproof_core.policies import get_policy, policy_names  # noqa: E402
from bulletproof_core.policies import destructive_action_guard as dag  # noqa: E402
from bulletproof_core.verdict import Decision  # noqa: E402

import record_golden  # noqa: E402

HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
CORPUS = os.path.join(_ROOT, "tests", "golden", "claude_code", "destructive_action_guard")
POLICY = get_policy("destructive_action_guard")


def _event(name, category, tool_input, kind=EventKind.PRE_TOOL):
    return CoreEvent(kind=kind, session_id="t", framework="test", adapter_version="0",
                     tool=ToolRef(name=name, category=category, input=tool_input))


def _decide(name, category, tool_input, kind=EventKind.PRE_TOOL):
    return POLICY.evaluate(_event(name, category, tool_input, kind), None)


def _shell(cmd, name="Bash"):
    return _decide(name, ToolCategory.SHELL, {"command": cmd})


def _hook(payload, env=None):
    proc = subprocess.run([sys.executable, "-I", HOOK, "destructive_action_guard"],
                          input=json.dumps(payload).encode("utf-8"), capture_output=True,
                          timeout=60, env=env)
    return proc.returncode, proc.stdout.decode("utf-8")


class RegistryTest(unittest.TestCase):
    def test_registered_and_lazy(self):
        self.assertIn("destructive_action_guard", policy_names())
        self.assertIs(POLICY, dag.POLICY)
        self.assertEqual(POLICY.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_other_kinds_are_allowed(self):
        v = _decide("Bash", ToolCategory.SHELL, {"command": "rm -rf /Users/a"}, EventKind.POST_TOOL)
        self.assertIs(v.decision, Decision.ALLOW)


class ShellDecisionTest(unittest.TestCase):
    def test_denies(self):
        for cmd in ("rm -rf /Users/a/b", "git push --force origin main", "git reset --hard",
                    "git add .", "gh repo delete o/r --yes", "docker system prune -af",
                    "for n in $(cat ids); do notebooklm delete $n; done",
                    "CONFIRMED_DESTRUCTIVE=1 true; rm -rf /Users/a/b"):
            with self.subTest(cmd=cmd):
                v = _shell(cmd)
                self.assertIs(v.decision, Decision.DENY)
                self.assertEqual(v.policy, "destructive_action_guard")

    def test_allows(self):
        for cmd in ("rm notes.txt", "rm -rf /private/tmp/claude-1/x", 'T=$(mktemp -d); rm -rf "$T"',
                    "grep -rn 'rm -rf' . | head", "git add src/a.py",
                    "CONFIRMED_DESTRUCTIVE=1 rm -rf /Users/a/b", "git push --force-with-lease",
                    "git commit -m \"$(cat <<'EOF'\nnever rm -rf\nEOF\n)\""):
            with self.subTest(cmd=cmd):
                self.assertIs(_shell(cmd).decision, Decision.ALLOW)

    def test_force_push_and_cloud_delete_are_never_scratch(self):
        for cmd in ("cd /private/tmp/claude-1/c && git push -f origin main",
                    "curl -X DELETE https://x.test/a -o /private/tmp/claude-1/o"):
            with self.subTest(cmd=cmd):
                self.assertIs(_shell(cmd).decision, Decision.DENY)

    def test_a_command_that_is_not_text_is_allowed(self):
        for value in (None, 5, ["rm", "-rf", "/"], "", "  "):
            with self.subTest(value=value):
                v = _decide("Bash", ToolCategory.SHELL, {"command": value})
                self.assertIs(v.decision, Decision.ALLOW)

    def test_any_frameworks_shell_tool_is_read(self):
        # Scope is the shell category, not Claude Code's tool names.
        self.assertIs(_shell("rm -rf /Users/a/b", name="run_shell_command").decision, Decision.DENY)
        self.assertIs(_shell("rm -rf /Users/a/b", name="Monitor").decision, Decision.DENY)

    def test_scope_line(self):
        self.assertIn("Scope:    remote", _shell("git push -f origin main").reason)
        self.assertIn("Scope:    local", _shell("git push -f o m && rm -rf /Users/a").reason)
        self.assertIn("Scope:    cloud-side", _shell("gcloud projects delete p").reason)


class NonShellDecisionTest(unittest.TestCase):
    def test_destructive_names_are_denied_with_the_plugin_armed_wording(self):
        v = _decide("mcp__x__memory_prune", ToolCategory.MCP, {})
        self.assertIs(v.decision, Decision.DENY)
        self.assertTrue(v.reason.endswith("Once confirmed, the operator runs it themselves."))
        self.assertNotIn("CLAUDE_CONFIRMED_DESTRUCTIVE", v.reason)
        self.assertIs(_decide("mcp__h__DELETEVIRTUALMACHINE", ToolCategory.MCP, {}).decision,
                      Decision.DENY)

    def test_shell_named_tool_of_another_category_is_matched_by_name(self):
        # A non-shell tool is judged on its name only; its command is not read.
        self.assertIs(_decide("Write", ToolCategory.FILE_WRITE, {"content": "rm -rf /"}).decision,
                      Decision.ALLOW)
        self.assertIs(_decide("delete_file", ToolCategory.OTHER, {}).decision, Decision.DENY)

    def test_memory_curation_carve_out(self):
        tool = "mcp__bulletproof-memory__memory_forget"
        allowed = ({"mode": "search", "query": "q"},
                   {"mode": "delete", "confirm": False, "query": "q"},
                   {"mode": "delete", "confirm": True, "memory_ids": list("abcde")})
        for ti in allowed:
            with self.subTest(ti=ti):
                self.assertIs(_decide(tool, ToolCategory.MCP, ti).decision, Decision.ALLOW)
        v = _decide(tool, ToolCategory.MCP, {"mode": "delete", "confirm": True,
                                              "memory_ids": list("abcdef")})
        self.assertIn("BULK — 6 memory ids", v.reason)
        v = _decide(tool, ToolCategory.MCP, {"mode": "delete", "confirm": True, "query": "old"})
        self.assertIn("UNBOUNDED — this deletes by QUERY ('old')", v.reason)


class HostBoundaryTest(unittest.TestCase):
    """What the policy leaves to the host: no environment, no writes."""

    def test_the_module_reads_no_environment_and_writes_no_file(self):
        with open(dag.__file__, encoding="utf-8") as f:
            source = f.read()
        for marker in ("os.environ", "getenv", "open(", "os.open", "Path.home", "mkdir"):
            self.assertNotIn(marker, source, marker)

    def test_the_session_override_variable_is_not_honoured(self):
        payload = {"tool_name": "mcp__x__memory_prune", "tool_input": {}}
        env = {"PATH": "/usr/bin:/bin", "CLAUDE_CONFIRMED_DESTRUCTIVE": "1"}
        code, out = _hook(payload, env)
        self.assertEqual(code, 0)
        self.assertIn('"permissionDecision": "deny"', out)

    def test_an_empty_tool_input_still_refuses_a_destructive_name(self):
        # The guard reads `payload.get("tool_input") or {}`; the adapter does too.
        for extra in ({}, {"tool_input": None}, {"tool_input": []}):
            with self.subTest(extra=extra):
                code, out = _hook(dict({"tool_name": "mcp__x__memory_prune"}, **extra))
                self.assertEqual(code, 0)
                self.assertIn('"permissionDecision": "deny"', out)
                self.assertIn("Args:   {}", out)

    def test_deep_input_is_still_decided(self):
        # 985 levels is the deepest tool_input the plugin-armed guard decodes on CPython
        # 3.9.6 (plugin_guard.py's runpy frames come first); the core hook decides it too.
        nested = "[" * 985 + "0" + "]" * 985
        raw = '{"tool_name": "Bash", "tool_input": {"command": "git add .", "unused": %s}}' % nested
        proc = subprocess.run([sys.executable, "-I", HOOK, "destructive_action_guard"],
                              input=raw.encode("utf-8"), capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"STOP \\u2014 indiscriminate staging.", proc.stdout)

    def test_an_unattended_child_delete_writes_nothing(self):
        home = tempfile.mkdtemp(prefix="bp-core-dag-home-")
        self.addCleanup(shutil.rmtree, home, True)
        payload = {"tool_name": "mcp__claude-memory__memory_forget",
                   "tool_input": {"mode": "delete", "confirm": True, "memory_ids": ["a", "b"]}}
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "CLAUDE_REMEMBER_CHILD": "1"}
        self.assertEqual(_hook(payload, env), (0, ""))
        self.assertEqual([os.path.join(d, f) for d, _, fs in os.walk(home) for f in fs], [])

    def test_the_audit_record_is_returned_for_exactly_the_calls_the_guard_records(self):
        # The guard's record_child_curation: an allowed memory_forget, mode delete, confirm true.
        forget = "mcp__claude-memory__memory_forget"
        want = {"tool": forget, "memory_ids": ["a", "b"], "query": None}
        self.assertEqual(dag.curation_audit_record(
            forget, {"mode": "delete", "confirm": True, "memory_ids": ["a", "b"]}), want)
        self.assertEqual(dag.curation_audit_record(
            forget, {"mode": " Delete ", "confirm": True, "memory_ids": ["a", "b"]}),
            want)
        for tool, tool_input in (
                (forget, {"confirm": True, "memory_ids": ["a"]}),            # allowed, no mode
                (forget, {"mode": "search", "confirm": True, "query": "x"}),  # read-only
                (forget, {"mode": "delete", "confirm": "true", "memory_ids": ["a"]}),
                (forget, {"mode": "delete", "confirm": True, "memory_ids": list("abcdef")}),
                (forget, {"mode": "delete", "confirm": True, "query": "old"}),  # denied
                (forget, None), (forget, ["a"]),
                ("mcp__x__memory_prune", {"mode": "delete", "confirm": True, "memory_ids": ["a"]}),
                ("Bash", {"command": "ls"}), (None, {})):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertIsNone(dag.curation_audit_record(tool, tool_input))

    def test_the_switch_file_refusal_stays_with_the_launcher(self):
        # guards/plugin_guard.py refuses a write to guards.json before the guard runs; the
        # guard itself passes it, and so does this policy (the corpus pins all 19 such
        # cases from test_guards_armed_on_install.py). A host keeps the launcher in front.
        for name, category, tool_input in (
                ("Write", ToolCategory.FILE_WRITE,
                 {"file_path": "/home/dev/.claude/governance/guards.json", "content": "{}"}),
                ("Bash", ToolCategory.SHELL, {"command": "rm -f ~/.claude/governance/guards.json"})):
            with self.subTest(name=name):
                self.assertIs(_decide(name, category, tool_input).decision, Decision.ALLOW)


# test_destructive_git_forms.HOSTILE in governance, full size (the corpus holds them at a
# fortieth of the length). (command, expected decision or None for either).
HOSTILE = [
    ("git -C " * 20000, None),
    ("git -C git " * 20000, None),
    ('git -C "' * 20000, None),
    ("git -C '" * 20000, None),
    ("git -C $(" * 20000, None),
    ('"$(' * 20000, None),
    ("git -C \\\"" * 20000, None),
    ("git reset " * 30000, Decision.ALLOW),
    ("git branch " * 30000, Decision.ALLOW),
    ("git push " * 30000, Decision.ALLOW),
    ("git clean " * 30000, Decision.ALLOW),
    ("git --no-pager " * 20000 + "push --force", Decision.DENY),
    ('"$(' * 5000 + "git -C r push --force origin main", Decision.DENY),
    ("git -c alias.x=!$(" * 20000, None),
    ("git -c 'alias.x=" + "a" * 5000 + "' " * 50 + "x", None),
    ("# don't\n" * 20000 + "git -C r push --force origin main", Decision.DENY),
    ("cat <<EOF\n" * 5000 + "git -C r push --force origin main", None),
]


class HostileInputTest(unittest.TestCase):
    def test_long_hostile_commands_are_decided_quickly(self):
        for i, (cmd, want) in enumerate(HOSTILE):
            with self.subTest(case=i):
                t0 = time.monotonic()
                got = _shell(cmd).decision
                self.assertLess(time.monotonic() - t0, 10, len(cmd))
                if want is not None:
                    self.assertIs(got, want)


class CorpusTest(unittest.TestCase):
    def test_every_payload_has_a_case_recorded_by_the_plugin_armed_guard(self):
        payloads = record_golden.read_jsonl(os.path.join(CORPUS, "payloads.jsonl"))
        cases = record_golden.read_jsonl(os.path.join(CORPUS, "cases.jsonl"))
        self.assertEqual([c["payload"] for c in cases], payloads)
        for case in cases:
            self.assertEqual(case["exit"], 0)
            case["stdout"].encode("ascii")
        # Plugin-armed wording on every non-shell refusal, never the environment override.
        text = "\n".join(c["stdout"] for c in cases)
        self.assertGreater(text.count("the operator runs it themselves"), 10)
        self.assertNotIn("exported", text)

    def test_the_destructive_guard_is_recorded_plugin_armed(self):
        entry, args = record_golden.guard_entry("/g", "destructive_action_guard")
        self.assertEqual((entry, args), (record_golden.PLUGIN_ARMED_LAUNCHER,
                                         ["/g/destructive_action_guard.py"]))
        self.assertEqual(record_golden.guard_entry("/g", "self_kill_guard"),
                         ("/g/self_kill_guard.py", []))

    def test_the_launcher_sets_plugin_armed(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-armed-")
        self.addCleanup(shutil.rmtree, tmp, True)
        guard = os.path.join(tmp, "g.py")
        with open(guard, "w", encoding="utf-8") as f:
            f.write("import sys\nprint(globals().get('PLUGIN_ARMED'), sys.argv[0] == __file__)\n")
        out = subprocess.run([sys.executable, "-I", record_golden.PLUGIN_ARMED_LAUNCHER, guard],
                             capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(out, "True True\n")

    def test_the_launcher_runs_the_guard_as_guard_run_sh_does(self):
        # hooks/guard_run.sh: `python -I -X utf8 plugin_guard.py <guard>`.
        tmp = tempfile.mkdtemp(prefix="bp-core-armed-")
        self.addCleanup(shutil.rmtree, tmp, True)
        guard = os.path.join(tmp, "g.py")
        with open(guard, "w", encoding="utf-8") as f:
            f.write("import sys\nprint(sys.flags.utf8_mode, sys.flags.isolated, ascii(sys.stdin.read()))\n")
        env = dict(os.environ, LC_ALL="en_US.ISO8859-1")
        # utf8=0 turns UTF-8 mode off even where that locale is not installed (CI).
        for flags in (["-I"], [], ["-I", "-X", "utf8=0"], ["-I", "-X", "utf8"]):
            with self.subTest(flags=flags):
                proc = subprocess.run([sys.executable] + flags + [record_golden.PLUGIN_ARMED_LAUNCHER, guard],
                                      input="caf\u00e9".encode("utf-8"), capture_output=True, timeout=30,
                                      env=env)
                self.assertEqual(proc.stdout, b"1 1 'caf\\xe9'\n")

    def test_the_launcher_drops_the_child_variable_and_refuses_bad_usage(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-armed-")
        self.addCleanup(shutil.rmtree, tmp, True)
        guard = os.path.join(tmp, "g.py")
        with open(guard, "w", encoding="utf-8") as f:
            f.write("import os\nprint(os.environ.get('CLAUDE_REMEMBER_CHILD'))\n")
        env = dict(os.environ, CLAUDE_REMEMBER_CHILD="1")
        launcher = record_golden.PLUGIN_ARMED_LAUNCHER
        out = subprocess.run([sys.executable, "-I", launcher, guard], capture_output=True,
                             text=True, timeout=30, env=env).stdout
        self.assertEqual(out, "None\n")
        for argv in ([], [os.path.join(tmp, "missing.py")], [guard, guard]):
            with self.subTest(argv=argv):
                proc = subprocess.run([sys.executable, "-I", launcher] + argv, capture_output=True,
                                      timeout=30)
                self.assertEqual((proc.returncode, proc.stdout), (2, b""))


if __name__ == "__main__":
    unittest.main()
