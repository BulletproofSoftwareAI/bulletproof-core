"""The Claude Code hook entry point, run as a subprocess under ``python -I``.

Production registers no test policy and never reads the environment to enable
one. These tests register their policies in a wrapper script written to a
temporary directory: the wrapper puts ``src/`` on ``sys.path``, registers
``_test_deny`` (and two failing policies), then runs the real
``claude_code_hook.py`` as ``__main__`` with ``runpy``.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from bulletproof_core.adapters import claude_code_hook
from bulletproof_core.adapters.claude_code import render
from bulletproof_core.verdict import Decision, Verdict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")

_WRAPPER = '''
import runpy
import sys

sys.path.insert(0, {src!r})

from bulletproof_core import policies
from bulletproof_core.events import EventKind, ToolCategory
from bulletproof_core.verdict import ALLOW, Decision, Verdict


class TestDeny:
    """Denies every shell call; allows every other tool."""

    name = "_test_deny"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        if event.tool.category != ToolCategory.SHELL:
            return ALLOW
        return Verdict(
            Decision.DENY,
            reason="_test_deny: %s in session %s" % (event.tool.input.get("command"), event.session_id),
            policy=self.name,
        )


class TestRaise:
    name = "_test_raise"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        raise RuntimeError("policy bug")


class TestExit:
    name = "_test_exit"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        sys.exit(2)


class TestPrintRaise:
    name = "_test_print_raise"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        print("leaked by the policy")
        raise RuntimeError("policy bug")


class TestPrintDeny:
    name = "_test_print_deny"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        print("leaked by the policy")
        return Verdict(Decision.DENY, reason="_test_print_deny", policy=self.name)


class TestFdWriteDeny:
    """Writes to file descriptor 1 directly, below sys.stdout."""

    name = "_test_fd_write_deny"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        import os
        os.write(1, b"leaked by os.write\\n")
        return Verdict(Decision.DENY, reason=self.name, policy=self.name)


class TestDunderStdoutDeny:
    """Writes to sys.__stdout__: one line flushed, one left in the buffer."""

    name = "_test_dunder_stdout_deny"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        sys.__stdout__.write("leaked by sys.__stdout__, flushed\\n")
        sys.__stdout__.flush()
        sys.__stdout__.write("leaked by sys.__stdout__, buffered\\n")
        return Verdict(Decision.DENY, reason=self.name, policy=self.name)


class TestChildDeny:
    """Spawns child processes that inherit file descriptor 1."""

    name = "_test_child_deny"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        import subprocess
        subprocess.run([sys.executable, "-I", "-c", "print('leaked by a child')"], check=True)
        subprocess.run(["/bin/sh", "-c", "echo leaked by a shell"], check=True)
        return Verdict(Decision.DENY, reason=self.name, policy=self.name)


class TestFdWriteRaise:
    name = "_test_fd_write_raise"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        import os
        os.write(1, b"leaked by os.write\\n")
        raise RuntimeError("policy bug")


class TestStopDeny:
    """Refuses every final answer, of the main agent or a subagent."""

    name = "_test_stop_deny"
    kinds = frozenset({{EventKind.STOP, EventKind.SUBAGENT_STOP}})

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason="_test_stop_deny: %s" % event.claim, policy=self.name)


class TestStopContinue:
    """Answers every final answer with continue: keep working."""

    name = "_test_stop_continue"
    kinds = frozenset({{EventKind.STOP, EventKind.SUBAGENT_STOP}})

    def evaluate(self, event, ctx):
        return Verdict(Decision.CONTINUE, reason="_test_stop_continue: %s" % event.claim, policy=self.name)


class TestStopVerdict:
    """Returns the verdict its claim spells out as JSON, on final answers only."""

    name = "_test_stop_verdict"
    kinds = frozenset({{EventKind.STOP, EventKind.SUBAGENT_STOP}})

    def evaluate(self, event, ctx):
        import json
        spec = json.loads(event.claim)
        return Verdict(Decision(spec.pop("decision")), policy=self.name, **spec)


for _p in (TestDeny(), TestRaise(), TestExit(), TestPrintRaise(), TestPrintDeny(),
           TestFdWriteDeny(), TestDunderStdoutDeny(), TestChildDeny(), TestFdWriteRaise(), TestStopDeny(),
           TestStopContinue(), TestStopVerdict()):
    # Direct write, not policies.register(): register() loads inspect, and this process measures the hook path.
    policies._POLICIES[_p.name] = _p

runpy.run_path({hook!r}, run_name="__main__")
'''


# Runs the test-policy wrapper with ``to_core_event`` raising, its message quoting the command.
_FORCED = '''
import runpy
import sys

sys.path.insert(0, {src!r})

from bulletproof_core.adapters import claude_code


def _raise(payload, hook_event):
    raise RecursionError("kill $PPID")


claude_code.to_core_event = _raise
runpy.run_path({wrapper!r}, run_name="__main__")
'''

_NOTE_PREFIX = b"bulletproof-core claude_code_hook: "
_TRANSLATE_NOTE = _NOTE_PREFIX + b"could not translate the event (%s) (passing)\n"


def _nested(depth):
    value = "x"
    for _ in range(depth):
        value = [value]
    return value


def _bash(command, **extra):
    payload = {
        "session_id": "sess-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "toolu-1",
    }
    payload.update(extra)
    return payload


class HookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp(prefix="bp-core-hook-")
        cls._wrapper = os.path.join(cls._tmp, "hook_with_test_policies.py")
        with open(cls._wrapper, "w", encoding="utf-8") as f:
            f.write(_WRAPPER.format(src=_SRC, hook=_HOOK))
        cls._forced = os.path.join(cls._tmp, "hook_with_failing_translation.py")
        with open(cls._forced, "w", encoding="utf-8") as f:
            f.write(_FORCED.format(src=_SRC, wrapper=cls._wrapper))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def _run(self, script, args, stdin, env=None):
        if isinstance(stdin, str):
            stdin = stdin.encode("utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", script] + list(args),
            input=stdin,
            capture_output=True,
            cwd=self._tmp,
            env=env,
            timeout=60,
        )
        return proc.stdout, proc.returncode, proc.stderr

    def _hook(self, stdin, policy="_test_deny", extra=()):
        return self._run(self._wrapper, [policy] + list(extra), stdin)

    def assertSilentPass(self, result, stderr_empty=True):
        stdout, code, stderr = result
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        if stderr_empty:
            self.assertEqual(stderr, b"")

    # Review Focus 1: malformed stdin.
    def assertNotedPass(self, result, note):
        stdout, code, stderr = result
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertEqual(stderr, _NOTE_PREFIX + note + b" (passing)\n")

    def test_empty_stdin_noted(self):
        self.assertNotedPass(self._hook(b""), b"could not parse the hook input (JSONDecodeError)")

    def test_non_json_noted(self):
        self.assertNotedPass(self._hook(b"kill $PPID"), b"could not parse the hook input (JSONDecodeError)")

    def test_invalid_utf8_noted(self):
        self.assertNotedPass(self._hook(b"\xff\xfe{not utf-8"),
                             b"could not parse the hook input (UnicodeDecodeError)")

    def test_deep_parse_failure_noted(self):
        # Past json.loads's own depth limit (about 987 inside the hook on 3.9).
        depth = 5000 if sys.version_info < (3, 12) else 1000000
        self.assertNotedPass(self._hook("[" * depth + "]" * depth),
                             b"could not parse the hook input (RecursionError)")

    def test_json_non_objects_noted(self):
        for stdin in (
            "[]",
            json.dumps([_bash("kill $PPID")]),
            json.dumps("kill $PPID"),
            "null",
            "1",
            "true",
        ):
            with self.subTest(stdin=stdin[:40]):
                self.assertNotedPass(self._hook(stdin), b"hook input is not a JSON object")

    def test_unclosed_brackets_noted(self):
        stdout, code, stderr = self._hook("[" * 100000)
        self.assertEqual((stdout, code), (b"", 0))
        self.assertRegex(stderr, rb"^bulletproof-core claude_code_hook: could not parse the hook input "
                                 rb"\((JSONDecodeError|RecursionError)\) \(passing\)\n$")

    def test_untranslatable_object_notes_and_passes(self):
        # A JSON object the adapter cannot translate fails open, never silently.
        for stdin in (
            "{}",
            json.dumps({"tool_name": "Bash", "tool_input": ["ls"]}),
            json.dumps(dict(_bash("kill $PPID"), tool_input="kill $PPID")),
        ):
            with self.subTest(stdin=stdin[:40]):
                stdout, code, stderr = self._hook(stdin)
                self.assertEqual(stdout, b"")
                self.assertEqual(code, 0)
                self.assertEqual(stderr, _TRANSLATE_NOTE % b"SchemaError")

    def test_a_missing_tool_input_reaches_the_policy(self):
        # Read as {} (as the governance guards read it), so a refusal by tool name holds.
        for stdin in (json.dumps({"tool_name": "Bash"}),
                      json.dumps({"tool_name": "Bash", "tool_input": None})):
            with self.subTest(stdin=stdin):
                stdout, code, stderr = self._hook(stdin)
                self.assertEqual(code, 0)
                self.assertIn(b'"permissionDecision": "deny"', stdout)
                self.assertEqual(stderr, b"")

    def test_forced_translation_error_notes_and_passes(self):
        stdout, code, stderr = self._run(self._forced, ["_test_deny"], json.dumps(_bash("kill $PPID")))
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertEqual(stderr, _TRANSLATE_NOTE % b"RecursionError")
        self.assertNotIn(b"kill", stderr)

    # Review Focus 2: unknown and MCP tool names.
    def test_mcp_tool_ignored_by_shell_policy(self):
        payload = dict(_bash("kill $PPID"), tool_name="mcp__srv__tool")
        self.assertSilentPass(self._hook(json.dumps(payload)))

    def test_future_tool_ignored_by_shell_policy(self):
        payload = dict(_bash("kill $PPID"), tool_name="FutureTool")
        self.assertSilentPass(self._hook(json.dumps(payload)))

    def test_kind_not_in_policy_kinds_silent(self):
        payload = {"session_id": "s", "last_assistant_message": "Done."}
        self.assertSilentPass(self._hook(json.dumps(payload), extra=["--hook-event", "Stop"]))
        self.assertSilentPass(
            self._hook(json.dumps(_bash("kill $PPID")), extra=["--hook-event", "PostToolUse"])
        )

    def test_stop_deny_blocks_the_stop(self):
        payload = {"session_id": "s", "hook_event_name": "Stop", "last_assistant_message": "Done."}
        stdout, code, stderr = self._hook(json.dumps(payload), policy="_test_stop_deny",
                                          extra=["--hook-event", "Stop"])
        self.assertEqual(stdout, b'{"decision": "block", "reason": "_test_stop_deny: Done."}\n')
        self.assertEqual((code, stderr), (0, b""))

    def test_subagent_stop_deny_blocks_the_stop(self):
        payload = {"session_id": "s", "hook_event_name": "SubagentStop", "last_assistant_message": "Done."}
        stdout, code, stderr = self._hook(json.dumps(payload), policy="_test_stop_deny",
                                          extra=["--hook-event", "SubagentStop"])
        self.assertEqual(stdout, b'{"decision": "block", "reason": "_test_stop_deny: Done."}\n')
        self.assertEqual((code, stderr), (0, b""))

    def test_every_stop_verdict_but_allow_blocks_with_a_reason(self):
        from bulletproof_core.adapters.claude_code import STOP_BLOCK_REASON

        generic = ('{"decision": "block", "reason": "%s"}\n' % STOP_BLOCK_REASON).encode("ascii")
        for hook_event in ("Stop", "SubagentStop"):
            for decision in Decision:
                specs = [({"reason": "r"}, b'{"decision": "block", "reason": "r"}\n'),
                         ({"reason": ""}, generic), ({"reason": None}, generic)]
                if decision is Decision.MODIFY:
                    specs += [({"updated_input": {"a": 1}, "notice": "n"}, generic)]
                for spec, blocked in specs:
                    with self.subTest(hook_event=hook_event, decision=decision.value, spec=spec):
                        claim = json.dumps(dict(spec, decision=decision.value))
                        payload = {"session_id": "s", "hook_event_name": hook_event, "last_assistant_message": claim}
                        stdout, code, stderr = self._hook(json.dumps(payload), policy="_test_stop_verdict",
                                                          extra=["--hook-event", hook_event])
                        self.assertEqual(stdout, b"" if decision is Decision.ALLOW else blocked)
                        self.assertEqual((code, stderr), (0, b""))

    def test_stop_continue_blocks_the_stop(self):
        for hook_event in ("Stop", "SubagentStop"):
            with self.subTest(hook_event=hook_event):
                payload = {"session_id": "s", "hook_event_name": hook_event, "last_assistant_message": "Done."}
                stdout, code, stderr = self._hook(json.dumps(payload), policy="_test_stop_continue",
                                                  extra=["--hook-event", hook_event])
                self.assertEqual(stdout, b'{"decision": "block", "reason": "_test_stop_continue: Done."}\n')
                self.assertEqual((code, stderr), (0, b""))

    def test_policy_exception_fails_open(self):
        for policy in ("_test_raise", "_test_exit"):
            with self.subTest(policy=policy):
                stdout, code, stderr = self._hook(json.dumps(_bash("ls")), policy=policy)
                self.assertEqual(stdout, b"")
                self.assertEqual(code, 0)
                self.assertIn(b"(passing)", stderr)
                self.assertNotIn(b"policy bug", stderr)

    def test_policy_print_then_raise_leaks_nothing(self):
        stdout, code, stderr = self._hook(json.dumps(_bash("ls")), policy="_test_print_raise")
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertIn(b"(passing)", stderr)

    def test_policy_print_is_not_part_of_the_verdict(self):
        stdout, code, _ = self._hook(json.dumps(_bash("ls")), policy="_test_print_deny")
        expected, expected_code = render(
            Verdict(Decision.DENY, reason="_test_print_deny"), "PreToolUse"
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, expected_code)

    def test_policy_output_below_sys_stdout_leaks_nothing(self):
        # os.write(1, ...), sys.__stdout__ and child processes all write to
        # file descriptor 1; only the rendered verdict may reach it.
        for policy in ("_test_fd_write_deny", "_test_dunder_stdout_deny", "_test_child_deny"):
            with self.subTest(policy=policy):
                stdout, code, stderr = self._hook(json.dumps(_bash("ls")), policy=policy)
                expected, expected_code = render(Verdict(Decision.DENY, reason=policy), "PreToolUse")
                self.assertEqual(stdout, expected.encode("ascii"))
                self.assertEqual(code, expected_code)
                self.assertEqual(stderr, b"")

    def test_policy_fd_write_then_raise_leaks_nothing(self):
        stdout, code, stderr = self._hook(json.dumps(_bash("ls")), policy="_test_fd_write_raise")
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertIn(b"(passing)", stderr)

    def test_deny_round_trip(self):
        stdout, code, stderr = self._hook(json.dumps(_bash("kill $PPID")))
        expected, expected_code = render(
            Verdict(Decision.DENY, reason="_test_deny: kill $PPID in session sess-1"), "PreToolUse"
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, expected_code)
        self.assertEqual(stderr, b"")

    def test_deny_non_ascii_round_trip(self):
        stdout, code, _ = self._hook(json.dumps(_bash("echo é—🙂 漢字"), ensure_ascii=False))
        expected, _ = render(
            Verdict(Decision.DENY, reason="_test_deny: echo é—🙂 漢字 in session sess-1"),
            "PreToolUse",
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, 0)

    def test_int_session_id_still_denied(self):
        # Task 3 review risk 1: a non-string id must not turn a deny into a silent allow.
        stdout, code, _ = self._hook(json.dumps(_bash("kill $PPID", session_id=1, tool_use_id=2)))
        expected, _ = render(
            Verdict(Decision.DENY, reason="_test_deny: kill $PPID in session 1"), "PreToolUse"
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, 0)

    def test_deep_extra_input_still_denied(self):
        # W8-4: a value nested 600 lists deep in tool_input used to fail the
        # copy and pass silently; the old guard denies it.
        stdout, code, stderr = self._hook(json.dumps(_bash("kill $PPID", tool_input={
            "command": "kill $PPID", "extra": _nested(600)})))
        expected, _ = render(
            Verdict(Decision.DENY, reason="_test_deny: kill $PPID in session sess-1"), "PreToolUse"
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, 0)
        self.assertEqual(stderr, b"")

    def test_depth_5000_denied_wherever_json_loads_parses_it(self):
        # Depth 5000, written by hand: json.dumps cannot encode it on 3.9.
        # Whatever this interpreter's json.loads accepts must be denied; what
        # it rejects is stdin that is not JSON, a noted pass.
        depth = 5000
        stdin = ('{"session_id": "sess-1", "hook_event_name": "PreToolUse", "tool_name": "Bash", '
                 '"tool_input": {"command": "kill $PPID", "extra": %s"x"%s}}' % ("[" * depth, "]" * depth))
        probe = subprocess.run([sys.executable, "-I", "-c", "import json, sys; json.loads(sys.stdin.read())"],
                               input=stdin.encode("ascii"), capture_output=True, timeout=60)
        result = self._hook(stdin)
        if probe.returncode != 0:
            self.assertIn(b"RecursionError", probe.stderr)
            self.assertNotedPass(result, b"could not parse the hook input (RecursionError)")
            return
        stdout, code, stderr = result
        expected, _ = render(
            Verdict(Decision.DENY, reason="_test_deny: kill $PPID in session sess-1"), "PreToolUse"
        )
        self.assertEqual(stdout, expected.encode("ascii"))
        self.assertEqual(code, 0)
        self.assertEqual(stderr, b"")

    def test_bad_arguments_fail_open(self):
        stdin = json.dumps(_bash("kill $PPID"))
        for args in (
            [],
            ["_test_deny", "extra"],
            ["_test_deny", "--hook-event"],
            ["_test_deny", "--hook-event", "Notification"],
            ["_test_deny", "--bogus", "x"],
        ):
            with self.subTest(args=args):
                stdout, code, stderr = self._run(self._wrapper, args, stdin)
                self.assertEqual(stdout, b"")
                self.assertEqual(code, 0)
                self.assertIn(b"(passing)", stderr)

    def test_a_relative_redactor_is_passed_to_the_policy(self):
        # Not a usage error that passes: a policy that runs the redactor fails closed on it.
        stdout, code, stderr = self._run(self._wrapper, ["_test_deny", "--redactor", "relative/redact.py"],
                                         json.dumps(_bash("kill $PPID")))
        self.assertIn(b'"permissionDecision": "deny"', stdout)
        self.assertEqual(code, 0)
        self.assertNotIn(b"(passing)", stderr)

    def test_options_accepted(self):
        stdout, _, _ = self._hook(
            json.dumps(_bash("kill $PPID")),
            extra=["--hook-event", "PreToolUse", "--redactor", os.path.join(self._tmp, "r.py")],
        )
        self.assertIn(b'"permissionDecision": "deny"', stdout)

    def test_real_script_runs_isolated_and_registers_no_test_policy(self):
        # Run the entry point itself, from a foreign cwd, with the plan's
        # env-var idea set: it must find its own src/ and know no _test_deny.
        env = dict(os.environ, BULLETPROOF_CORE_TEST_POLICIES="1")
        stdout, code, stderr = self._run(_HOOK, ["_test_deny"], json.dumps(_bash("kill $PPID")), env=env)
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertIn(b"unknown policy '_test_deny' (passing)", stderr)
        self.assertNotIn(b"Traceback", stderr)

    def test_symlinked_script_finds_its_src(self):
        # A symlinked copy must resolve its own src/ through the link.
        link_dir = os.path.join(self._tmp, "linked")
        os.makedirs(link_dir, exist_ok=True)
        link = os.path.join(link_dir, "claude_code_hook.py")
        if not os.path.lexists(link):
            os.symlink(_HOOK, link)
        stdout, code, stderr = self._run(link, ["no_such_policy"], json.dumps(_bash("ls")))
        self.assertEqual(stdout, b"")
        self.assertEqual(code, 0)
        self.assertIn(b"unknown policy 'no_such_policy' (passing)", stderr)
        self.assertNotIn(b"Traceback", stderr)


class AncestryTest(unittest.TestCase):
    def test_ancestry_starts_at_this_process(self):
        chain = claude_code_hook.ancestry()
        self.assertGreaterEqual(len(chain), 1)
        self.assertEqual(chain[0][0], os.getpid())
        self.assertIn("python", chain[0][1].lower())
        self.assertEqual(chain[1][0], os.getppid())


class SysStdoutDiscardedTest(unittest.TestCase):
    """``_sys_stdout_discarded`` does what ``contextlib.redirect_stdout(io.StringIO())`` did."""

    def test_swaps_and_restores(self):
        before = sys.stdout
        with claude_code_hook._sys_stdout_discarded() as sink:
            self.assertIs(sys.stdout, sink)
            self.assertIsNot(sink, before)
            print("swallowed")
        self.assertIs(sys.stdout, before)
        self.assertEqual(sink.getvalue(), "swallowed\n")

    def test_restores_after_a_raise_and_after_the_block_rebinds_stdout(self):
        before = sys.stdout
        with self.assertRaises(RuntimeError):
            with claude_code_hook._sys_stdout_discarded():
                raise RuntimeError("x")
        self.assertIs(sys.stdout, before)
        with claude_code_hook._sys_stdout_discarded():
            sys.stdout = None
        self.assertIs(sys.stdout, before)


if __name__ == "__main__":
    unittest.main()
