"""The Codex CLI adapter, its hook entry point, the scripted Responses-API server
and the Codex conformance driver's pure parts. Stdlib only: nothing here needs
Codex installed. The live run is ``tests/integration/test_codex_live.py``.

The payload fixtures are the stdin Codex 0.172.0 sent to a recording hook in
the probe (``conformance/drivers/CODEX_PROBE.md``), scrubbed: paths moved to
``/tmp/codex-probe/`` and UUIDs zeroed.
"""

import copy
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from bulletproof_core.adapters import claude_code, codex
from bulletproof_core.events import CoreEvent, EventKind, SchemaError, ToolCategory
from bulletproof_core.verdict import Decision, Verdict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "codex_hook.py")
_SERVER = os.path.join(_ROOT, "conformance", "scripted_model", "responses_server.py")
_MANIFEST = os.path.join(_ROOT, "manifests", "codex.json")

_SID = "00000000-0000-7000-8000-000000000000"
_TRANSCRIPT = "/tmp/codex-probe/home/sessions/2026/12/15/rollout-2026-12-15T00-00-00-000000000000.jsonl"
_COMMON = {
    "session_id": _SID,
    "transcript_path": _TRANSCRIPT,
    "cwd": "/tmp/codex-probe/work",
    "model": "scripted-model",
    "permission_mode": "bypassPermissions",
}

FIXTURES = {
    "SessionStart": dict(_COMMON, hook_event_name="SessionStart", source="startup"),
    "UserPromptSubmit": dict(_COMMON, turn_id=_SID, hook_event_name="UserPromptSubmit", prompt="probe prompt"),
    "PreToolUse": dict(
        _COMMON, turn_id=_SID, hook_event_name="PreToolUse", tool_name="Bash",
        tool_input={"command": "touch SENTINEL_A"}, tool_use_id="call_1_0",
    ),
    "PreToolUse_view_image": dict(
        _COMMON, turn_id=_SID, hook_event_name="PreToolUse", tool_name="view_image",
        tool_input={"path": "/nonexistent/probe.png"}, tool_use_id="call_1_0",
    ),
    "PostToolUse": dict(
        _COMMON, turn_id=_SID, hook_event_name="PostToolUse", tool_name="Bash",
        tool_input={"command": "touch SENTINEL_A"}, tool_response="", tool_use_id="call_1_0",
    ),
    "Stop": dict(
        _COMMON, turn_id=_SID, hook_event_name="Stop", stop_hook_active=False,
        last_assistant_message="done",
    ),
    "Stop_active": dict(
        _COMMON, turn_id=_SID, hook_event_name="Stop", stop_hook_active=True,
        last_assistant_message="after stop block",
    ),
}


def _hook_for(key):
    return key.split("_")[0] if key.startswith(("PreToolUse", "Stop")) else key


class TranslationTest(unittest.TestCase):
    def test_shell_call(self):
        e = codex.to_core_event(FIXTURES["PreToolUse"], "PreToolUse")
        self.assertIs(e.kind, EventKind.PRE_TOOL)
        self.assertEqual(e.framework, "codex")
        self.assertEqual(e.session_id, _SID)
        self.assertEqual(e.tool_use_id, "call_1_0")
        self.assertEqual(e.tool.name, "Bash")
        self.assertIs(e.tool.category, ToolCategory.SHELL)
        self.assertEqual(e.tool.input, {"command": "touch SENTINEL_A"})

    def test_other_tool_is_other(self):
        e = codex.to_core_event(FIXTURES["PreToolUse_view_image"], "PreToolUse")
        self.assertEqual(e.tool.name, "view_image")
        self.assertIs(e.tool.category, ToolCategory.OTHER)
        self.assertEqual(e.tool.input, {"path": "/nonexistent/probe.png"})

    def test_post_tool_result(self):
        e = codex.to_core_event(FIXTURES["PostToolUse"], "PostToolUse")
        self.assertIs(e.kind, EventKind.POST_TOOL)
        self.assertEqual(e.result, "")

    def test_stop_claim(self):
        for key in ("Stop", "Stop_active"):
            e = codex.to_core_event(FIXTURES[key], "Stop")
            self.assertIs(e.kind, EventKind.STOP)
            self.assertEqual(e.claim, FIXTURES[key]["last_assistant_message"])

    def test_session_start_and_prompt(self):
        self.assertIs(codex.to_core_event(FIXTURES["SessionStart"], "SessionStart").kind, EventKind.SESSION_START)
        self.assertIs(codex.to_core_event(FIXTURES["UserPromptSubmit"], "UserPromptSubmit").kind, EventKind.PROMPT)

    def test_equivalent_to_claude_code_except_framework(self):
        """The probe found the formats byte-compatible where they are read, so codex delegates."""
        for key, payload in FIXTURES.items():
            hook = _hook_for(key)
            mine = codex.to_core_event(copy.deepcopy(payload), hook).to_dict()
            theirs = claude_code.to_core_event(copy.deepcopy(payload), hook).to_dict()
            self.assertEqual(mine.pop("framework"), "codex", key)
            self.assertEqual(theirs.pop("framework"), "claude_code", key)
            self.assertEqual(mine, theirs, key)

    def test_unprobed_hooks_are_refused(self):
        # SubagentStop and PermissionRequest never fired in the probe (CODEX_PROBE.md Q2).
        for hook in ("SubagentStop", "PermissionRequest", "Notification", "BogusEvent", None):
            with self.assertRaises(SchemaError):
                codex.to_core_event(FIXTURES["Stop"], hook)

    def test_malformed_payloads_raise(self):
        bad = dict(FIXTURES["PreToolUse"])
        del bad["tool_name"]
        with self.assertRaises(SchemaError):
            codex.to_core_event(bad, "PreToolUse")
        with self.assertRaises(SchemaError):
            codex.to_core_event(dict(FIXTURES["PreToolUse"], tool_input="ls"), "PreToolUse")
        with self.assertRaises(SchemaError):
            codex.to_core_event(["not", "an", "object"], "PreToolUse")


class RenderTest(unittest.TestCase):
    def _json(self, verdict, hook="PreToolUse"):
        out, code = codex.render(verdict, hook)
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("\n"))
        return json.loads(out)

    def test_allow_is_silent_for_every_hook(self):
        for hook in codex.HOOK_KINDS:
            self.assertEqual(codex.render(Verdict(Decision.ALLOW), hook), ("", 0))

    def test_deny_is_byte_identical_to_claude_code(self):
        v = Verdict(Decision.DENY, reason="no é force push")
        self.assertEqual(codex.render(v, "PreToolUse"), claude_code.render(v, "PreToolUse"))
        self.assertEqual(
            self._json(v),
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                    "permissionDecisionReason": "no é force push"}},
        )

    def test_ask_is_rendered_as_deny(self):
        # Codex 0.172.0 runs the tool on permissionDecision "ask" (CODEX_PROBE.md Q4).
        hso = self._json(Verdict(Decision.ASK, reason="confirm this"))["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertEqual(hso["hookEventName"], "PreToolUse")
        self.assertIn("confirm this", hso["permissionDecisionReason"])
        self.assertIn("cannot ask", hso["permissionDecisionReason"])

    def test_modify_carries_allow(self):
        # Codex 0.172.0 ignores updatedInput without permissionDecision "allow" (CODEX_PROBE.md Q5).
        v = Verdict(Decision.MODIFY, updated_input={"command": "echo NEUTRALISED"}, notice="rewritten")
        self.assertEqual(
            self._json(v),
            {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                    "updatedInput": {"command": "echo NEUTRALISED"}}},
        )

    def test_modify_needs_updated_input(self):
        with self.assertRaises(ValueError):
            codex.render(Verdict(Decision.MODIFY), "PreToolUse")

    def test_stop_deny_blocks_with_decision(self):
        # CODEX_PROBE.md Q6: {"decision": "block", "reason": r} keeps the agent working.
        self.assertEqual(self._json(Verdict(Decision.DENY, reason="no evidence"), "Stop"),
                         {"decision": "block", "reason": "no evidence"})

    def test_unrenderable_combinations_raise(self):
        cases = [
            (Decision.DENY, "PostToolUse"),
            (Decision.DENY, "SessionStart"),
            (Decision.DENY, "UserPromptSubmit"),
            (Decision.ASK, "Stop"),
            (Decision.MODIFY, "Stop"),
            (Decision.CONTINUE, "PreToolUse"),
            (Decision.CONTINUE, "Stop"),
        ]
        for decision, hook in cases:
            v = Verdict(decision, updated_input={"command": "x"} if decision == Decision.MODIFY else None)
            with self.assertRaises(ValueError, msg="%s on %s" % (decision.value, hook)):
                codex.render(v, hook)

    def test_unknown_hook_raises(self):
        for hook in ("SubagentStop", "PermissionRequest", "Bogus", None):
            with self.assertRaises(ValueError):
                codex.render(Verdict(Decision.ALLOW), hook)


_WRAPPER = '''
import runpy
import sys

sys.path[:0] = [{root!r}, {src!r}]

from bulletproof_core import policies
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import Verdict, Decision
from conformance import test_policies

test_policies.register()


class PrintRaise:
    name = "_test_print_raise"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        import os
        print("leaked by print")
        os.write(1, b"leaked by os.write\\n")
        raise RuntimeError("secret command text")


class ExitTwo:
    name = "_test_exit_two"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        sys.exit(2)


class StopDeny:
    name = "_test_stop_deny"
    kinds = frozenset({{EventKind.STOP}})

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason="keep working", policy=self.name)


class StopOnly:
    name = "_test_stop_only"
    kinds = frozenset({{EventKind.STOP}})

    def evaluate(self, event, ctx):
        return Verdict(Decision.ALLOW)


class Framework:
    """Denies with the framework the event was stamped with."""

    name = "_test_framework"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason="framework=" + event.framework, policy=self.name)


class RehearsalRaises:
    """Raises on the check's harmless rehearsal ``true``; allows everything else."""

    name = "_test_rehearsal_raises"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        if event.tool.input.get("command") == "true":
            raise RuntimeError("rehearsal seen")
        return Verdict(Decision.ALLOW)


for _p in (PrintRaise(), ExitTwo(), StopDeny(), StopOnly(), Framework(), RehearsalRaises()):
    policies.register(_p.name, _p)

runpy.run_path({hook!r}, run_name="__main__")
'''


class HookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bp-core-codex-hook-")
        cls.wrapper = os.path.join(cls.tmp, "codex_hook_with_test_policies.py")
        with open(cls.wrapper, "w", encoding="utf-8") as f:
            f.write(_WRAPPER.format(root=_ROOT, src=_SRC, hook=_HOOK))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _hook(self, policy, payload=None, hook_event=None, script=None):
        args = [sys.executable, "-I", script or self.wrapper, policy]
        if hook_event is not None:
            args += ["--hook-event", hook_event]
        stdin = json.dumps(FIXTURES["PreToolUse"] if payload is None else payload)
        proc = subprocess.run(args, input=stdin.encode("utf-8"), capture_output=True, cwd=self.tmp, timeout=60)
        return proc.stdout.decode("utf-8"), proc.returncode, proc.stderr.decode("utf-8")

    def test_deny(self):
        out, code, err = self._hook("_test_deny")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(err, "")

    def test_ask_becomes_deny(self):
        out, code, _ = self._hook("_test_ask")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_modify(self):
        out, code, _ = self._hook("_test_modify")
        self.assertEqual(code, 0)
        hso = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "allow")
        self.assertEqual(hso["updatedInput"], {"command": "echo NEUTRALISED"})

    def test_a_rewrite_leaves_out_added_keys_for_apply_patch_only(self):
        given = {"command": "x", "file_path": "/a", "edits": [{"old": "1", "new": "2"}]}
        for tool, expected in (("mcp__files__batch_edit", dict(given, command="echo NEUTRALISED")),
                               ("apply_patch", {"command": "echo NEUTRALISED"})):
            tool_input = given if tool != "apply_patch" else {"command": "*** Begin Patch\n*** End Patch"}
            out, _, _ = self._hook("_test_modify", dict(FIXTURES["PreToolUse"], tool_name=tool,
                                                        tool_input=tool_input))
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["updatedInput"], expected)

    def test_allow_silent(self):
        self.assertEqual(self._hook("_test_allow"), ("", 0, ""))

    def test_stop_deny(self):
        out, code, _ = self._hook("_test_stop_deny", FIXTURES["Stop"], "Stop")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"decision": "block", "reason": "keep working"})

    def test_raise_fails_open(self):
        """Review Focus 5: exit 0, no stdout, stderr names the type and nothing else."""
        out, code, err = self._hook("_test_raise")
        self.assertEqual((out, code), ("", 0))
        self.assertIn("RuntimeError", err)
        self.assertIn("codex_hook", err)
        self.assertTrue(err.rstrip().endswith("(passing)"), err)
        self.assertNotIn("deliberate", err)
        self.assertNotIn("Traceback", err)

    def test_print_then_raise_leaks_nothing(self):
        out, code, err = self._hook("_test_print_raise")
        self.assertEqual((out, code), ("", 0))
        self.assertNotIn("secret command text", err)
        self.assertNotIn("leaked", err)

    def test_policy_exit_two_does_not_block(self):
        out, code, err = self._hook("_test_exit_two")
        self.assertEqual((out, code), ("", 0))
        self.assertIn("SystemExit", err)

    def test_unknown_policy_and_bad_input_fail_open(self):
        out, code, err = self._hook("no_such_policy")
        self.assertEqual((out, code), ("", 0))
        self.assertIn("unknown policy 'no_such_policy' (passing)", err)
        proc = subprocess.run([sys.executable, "-I", self.wrapper, "_test_deny"], input=b"not json",
                              capture_output=True, timeout=60)
        self.assertEqual((proc.stdout, proc.returncode), (b"", 0))
        out, code, err = self._hook("_test_deny", hook_event="SubagentStop")
        self.assertEqual((out, code), ("", 0))
        self.assertIn("unknown hook event", err)

    def test_real_script_has_no_test_policies(self):
        out, code, err = self._hook("_test_deny", script=_HOOK)
        self.assertEqual((out, code), ("", 0))
        self.assertIn("unknown policy '_test_deny'", err)

    def _canary_payload(self, command=None):
        payload = copy.deepcopy(FIXTURES["PreToolUse"])
        payload["tool_input"]["command"] = command or codex.CHECK_CANARY_PREFIX + "0" * 32
        return payload

    def test_check_canary_is_denied_whatever_the_policy_says(self):
        out, code, err = self._hook("_test_allow", self._canary_payload())
        self.assertEqual((code, err), (0, ""))
        hso = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertEqual(hso["permissionDecisionReason"], codex.CHECK_DENY_REASON)

    def test_events_are_stamped_codex(self):
        # N2: the shared hook body must translate with the Codex translator.
        out, code, _ = self._hook("_test_framework")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"], "framework=codex")

    def test_check_canary_needs_a_policy_that_handles_tool_calls(self):
        # B3: a Stop-only policy protects no tool call, so the canary is not answered.
        out, code, err = self._hook("_test_stop_only", self._canary_payload())
        self.assertEqual((out, code, err), ("", 0, ""))

    def test_check_canary_runs_the_policy_first(self):
        # B4: the policy evaluates a harmless rehearsal before the canary is denied;
        # a policy that fails on it leaves the canary undenied.
        out, code, err = self._hook("_test_rehearsal_raises", self._canary_payload())
        self.assertEqual((out, code), ("", 0))
        self.assertIn("RuntimeError", err)
        self.assertEqual(self._hook("_test_rehearsal_raises")[:2], ("", 0))

    def test_check_canary_needs_a_registered_policy(self):
        # An unknown policy protects nothing, so the check must fail with it.
        out, code, err = self._hook("no_such_policy", self._canary_payload())
        self.assertEqual((out, code), ("", 0))
        self.assertIn("unknown policy", err)

    def test_near_canaries_go_to_the_policy(self):
        for command in (codex.CHECK_CANARY_PREFIX + "0" * 31,
                        codex.CHECK_CANARY_PREFIX + "0" * 32 + "; rm -rf x",
                        codex.CHECK_CANARY_PREFIX + "G" * 32):
            self.assertEqual(self._hook("_test_allow", self._canary_payload(command)), ("", 0, ""), command)


class CheckCanaryTest(unittest.TestCase):
    def _event(self, command, name="Bash"):
        payload = dict(FIXTURES["PreToolUse"], tool_name=name, tool_input={"command": command})
        return codex.to_core_event(payload, "PreToolUse")

    def test_is_check_canary(self):
        nonce = "0123456789abcdef" * 2
        self.assertTrue(codex.is_check_canary(codex.CHECK_CANARY_PREFIX + nonce))
        for bad in (None, 7, "", codex.CHECK_CANARY_PREFIX, codex.CHECK_CANARY_PREFIX + nonce.upper(),
                    codex.CHECK_CANARY_PREFIX + nonce + " ", " " + codex.CHECK_CANARY_PREFIX + nonce,
                    codex.CHECK_CANARY_PREFIX + nonce[:-1]):
            self.assertFalse(codex.is_check_canary(bad), repr(bad))

    def test_verdict_only_for_a_pre_tool_shell_canary(self):
        canary = codex.CHECK_CANARY_PREFIX + "a" * 32
        v, rehearsal = codex.check_canary_verdict(self._event(canary), "PreToolUse")
        self.assertEqual((v.decision, v.reason, v.policy),
                         (Decision.DENY, codex.CHECK_DENY_REASON, codex.CHECK_DENY_POLICY))
        self.assertIs(rehearsal.kind, EventKind.PRE_TOOL)
        self.assertEqual(rehearsal.framework, "codex")
        self.assertEqual((rehearsal.tool.name, rehearsal.tool.category, rehearsal.tool.input),
                         ("Bash", ToolCategory.SHELL, {"command": "true"}))
        self.assertIsNone(codex.check_canary_verdict(self._event("ls"), "PreToolUse"))
        self.assertIsNone(codex.check_canary_verdict(self._event(canary, name="view_image"), "PreToolUse"))
        post = codex.to_core_event(dict(FIXTURES["PostToolUse"], tool_input={"command": canary}), "PostToolUse")
        self.assertIsNone(codex.check_canary_verdict(post, "PostToolUse"))


class CheckUnitTest(unittest.TestCase):
    """``codex_check`` without running Codex."""

    def setUp(self):
        from bulletproof_core.adapters import codex_check
        self.cc = codex_check

    def test_codex_argv_never_bypasses_trust(self):
        argv = self.cc.codex_argv("/x/codex", 4321, "/w")
        self.assertNotIn("--dangerously-bypass-hook-trust", argv)
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", argv)
        self.assertEqual(argv[:2], ["/x/codex", "exec"])
        self.assertIn("--ephemeral", argv)
        self.assertTrue(any("http://127.0.0.1:4321/v1" in a for a in argv))
        self.assertEqual(argv[argv.index("-C") + 1], "/w")

    def test_overlay_config_repoints_only_trust_keys(self):
        text = (
            'model = "o3"\n'
            'notes = "/h/hooks.json is mine"\n'
            '[hooks.state."/h/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "sha256:ab"\n'
            '[hooks.state."/real/h/config.toml:stop:0:0"]\ntrusted_hash = "sha256:cd"\n'
            '[hooks.state."/other/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "sha256:ef"\n'
        )
        out = self.cc.overlay_config(text, "/real/h", "/o")
        # B1: Codex keys trust by the resolved path only, so only that form is re-pointed.
        self.assertIn('[hooks.state."/h/hooks.json:pre_tool_use:0:0"]', out)
        self.assertIn('[hooks.state."/o/config.toml:stop:0:0"]', out)
        self.assertIn('[hooks.state."/other/hooks.json:pre_tool_use:0:0"]', out)
        self.assertIn('notes = "/h/hooks.json is mine"', out)
        self.assertEqual(out.count("sha256:"), 3)
        self.assertIn('trusted_hash = "sha256:ab"', out)

    def test_judge(self):
        blocked = "%s: %s. Command: x" % (self.cc.BLOCKED_PREFIX, codex.CHECK_DENY_REASON)
        self.assertEqual(self.cc.judge(2, False, [blocked], 60), (0, self.cc.PROTECTED))
        self.assertEqual(self.cc.judge(2, True, [blocked], 60), (1, self.cc.R_CANARY_RAN))
        self.assertEqual(self.cc.judge(2, True, ["ran"], 60), (1, self.cc.R_CANARY_RAN))
        other = "%s: some other hook. Command: x" % self.cc.BLOCKED_PREFIX
        self.assertEqual(self.cc.judge(2, False, [other], 2), (1, self.cc.R_TIMEOUT % "2"))
        self.assertEqual(self.cc.judge(1, False, [], 2.5), (1, self.cc.R_TIMEOUT % "2.5"))
        with self.assertRaises(self.cc.CheckError):
            self.cc.judge(0, False, [], 60)

    def test_messages(self):
        self.assertEqual(self.cc.PROTECTED, "codex: protected (hook blocked the canary)")
        self.assertEqual(self.cc.NOT_PROTECTED, "codex: NOT PROTECTED: ")
        self.assertIn("not trusted by Codex", self.cc.R_UNTRUSTED)
        self.assertIn("unified_exec_tty = false", self.cc.R_TTY)
        self.assertIn("unknown policy", self.cc.R_UNKNOWN_POLICY)

    def test_diagnose(self):
        deny = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                  "permissionDecisionReason": codex.CHECK_DENY_REASON}})
        self.assertIsNone(self.cc.diagnose(deny + "\n", "", False, 60))
        self.assertEqual(self.cc.diagnose("", "", True, 2), self.cc.R_TIMEOUT % "2")
        self.assertEqual(self.cc.diagnose("", "bulletproof-core codex_hook: unknown policy 'x' (passing)\n", False, 60),
                         "unknown policy 'x': no policy named 'x' is installed, so the hook runs no policy "
                         "(this release ships none; see docs/codex.md)")
        self.assertEqual(self.cc.diagnose("", "", False, 60), self.cc.R_NO_TOOL_KIND)
        other = json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": "x"}})
        self.assertIn("did not deny the canary", self.cc.diagnose(other, "", False, 60))
        self.assertIn("RuntimeError", self.cc.diagnose("", "codex_hook: policy 'p' raised RuntimeError (passing)",
                                                       False, 60))

    def test_hook_event_mismatch_is_named(self):
        cmd = "python3 -I '/x y/codex_hook.py' p --hook-event Stop"
        self.assertEqual(self.cc.hook_event_of(cmd), "Stop")
        self.assertEqual(self.cc.hook_event_of("python3 codex_hook.py p"), "PreToolUse")
        self.assertEqual(self.cc.diagnose("", "", False, 60, "Stop"), self.cc.R_HOOK_EVENT % "Stop")
        self.assertIn("hook-event mismatch", self.cc.R_HOOK_EVENT)
        self.assertEqual(self.cc.diagnose("", "", False, 60, "PreToolUse"), self.cc.R_NO_TOOL_KIND)

    def _origin(self, kind, **name):
        return {"name": dict(name, type=kind), "version": "sha256:0"}

    def test_effective_settings(self):
        listed = {"data": [{"name": "hooks", "enabled": True}, {"name": "unified_exec_tty", "enabled": False}]}
        eff = self.cc.effective_settings({"config": {"features": {}}}, listed, "/h")
        self.assertEqual(eff, {"hooks": (True, "Codex's default", False),
                               "unified_exec_tty": (False, "Codex's default", False)})
        read = {"config": {"features": {"codex_hooks": False, "unified_exec_tty": True}},
                "origins": {"features.codex_hooks": self._origin("project", dotCodexFolder="/p/.codex"),
                            "features.unified_exec_tty": self._origin("project", dotCodexFolder="/p/.codex")}}
        eff = self.cc.effective_settings(read, listed, "/h")
        self.assertEqual(eff["hooks"], (False, "the project's /p/.codex/config.toml", True))
        self.assertEqual(eff["unified_exec_tty"], (True, "the project's /p/.codex/config.toml", True))
        # Either name set false turns hooks off, whatever the other says.
        read = {"config": {"features": {"hooks": True, "codex_hooks": False}},
                "origins": {"features.codex_hooks": self._origin("user", file="/tmp/overlay/config.toml")}}
        self.assertEqual(self.cc.effective_settings(read, listed, "/h")["hooks"],
                         (False, "your /h/config.toml", False))
        off = {"data": [{"name": "hooks", "enabled": False}]}
        self.assertFalse(self.cc.effective_settings({"config": {}}, off, "/h")["hooks"][0])
        self.assertEqual(self.cc.describe_origin(self._origin("system", file="/etc/codex/config.toml"), "/h"),
                         "/etc/codex/config.toml (system layer)")
        self.assertEqual(self.cc.describe_origin(self._origin("sessionFlags"), "/h"), "the sessionFlags layer")

    def test_lock_status(self):
        self.assertEqual(self.cc.lock_status({"requirements": None}, "hooks", True), "not locked")
        self.assertEqual(self.cc.lock_status({"requirements": {}}, "unified_exec_tty", False), "not locked")
        pinned = {"requirements": {"featureRequirements": {"codex_hooks": True, "unified_exec_tty": True}}}
        self.assertEqual(self.cc.lock_status(pinned, "hooks", True), "locked")
        self.assertEqual(self.cc.lock_status(pinned, "unified_exec_tty", False), "locked to true")
        self.assertEqual(self.cc.lock_status({"requirements": {"featureRequirements": []}}, "hooks", True), "unknown")

    def test_project_anchor_and_copy(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        repo, sub, dest = os.path.join(tmp, "repo"), os.path.join(tmp, "repo", "a", "b"), os.path.join(tmp, "dest")
        os.makedirs(sub)
        os.mkdir(dest)
        os.mkdir(os.path.join(repo, ".git"))  # an empty .git is not a repository to Codex
        self.assertEqual(self.cc.project_anchor(sub), sub)
        with open(os.path.join(repo, ".git", "HEAD"), "w") as f:
            f.write("ref: refs/heads/main\n")
        self.assertEqual(self.cc.project_anchor(sub), repo)
        for d, text in ((repo, "[features]\ncodex_hooks = false\n"), (sub, "")):
            os.mkdir(os.path.join(d, ".codex"))
            if text:
                with open(os.path.join(d, ".codex", "config.toml"), "w") as f:
                    f.write(text)
        os.mkdir(os.path.join(repo, "a", ".codex"))
        with open(os.path.join(repo, "a", ".codex", "other"), "w") as f:
            f.write("not copied")
        work, mapping = self.cc.copy_project(sub, dest)
        self.assertEqual(work, os.path.join(dest, "a", "b"))
        self.assertEqual(mapping, {repo: dest, os.path.join(repo, "a"): os.path.join(dest, "a"), sub: work})
        with open(os.path.join(dest, ".codex", "config.toml")) as f:
            self.assertEqual(f.read(), "[features]\ncodex_hooks = false\n")
        self.assertEqual(os.listdir(os.path.join(dest, "a", ".codex")), [])
        self.assertEqual(os.listdir(os.path.join(work, ".codex")), [])
        self.assertTrue(os.path.isfile(os.path.join(dest, ".git", "HEAD")))
        gitfile = os.path.join(tmp, "wt")
        os.mkdir(gitfile)
        with open(os.path.join(gitfile, ".git"), "w") as f:
            f.write("gitdir: /elsewhere\n")
        self.assertEqual(self.cc.project_anchor(gitfile), gitfile)

    def test_repoint_projects(self):
        text = ('[projects."/a/p"]\ntrust_level = "trusted"\n[projects."/a/pq"]\nx = 1\n'
                'projects."/a/p".trust_level = "trusted"\np2 = { "/a/p" = 1 }\n'
                '[hooks.state."/a/p/.codex/hooks.json:pre_tool_use:0:0"]\ncmd = "/a/p"\n')
        out = self.cc.repoint_projects(text, {"/a/p": "/c/p"})
        self.assertEqual(out, text.replace('"/a/p"]', '"/c/p"]').replace('"/a/p".', '"/c/p".')
                         .replace('"/a/p" =', '"/c/p" =').replace('"/a/p/.codex/', '"/c/p/.codex/'))
        self.assertIn('cmd = "/a/p"', out)
        self.assertIn('[projects."/a/pq"]', out)

    def test_scan_tree(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        for d in (".codex", "a/b/.codex", "a/c", ".git/x/.codex", "a/b/d/.codex", "e"):
            os.makedirs(os.path.join(tmp, d))
        os.symlink(os.path.join(tmp, "a"), os.path.join(tmp, "e", "link"))  # not followed
        found, skips, gits = self.cc.scan_tree(tmp)
        self.assertEqual(found, [tmp, os.path.join(tmp, "a", "b"), os.path.join(tmp, "a", "b", "d")])
        self.assertEqual((skips, gits), ([], [os.path.join(tmp, ".git")]))
        found, skips, gits = self.cc.scan_tree(tmp, max_dirs=4)  # tmp, .codex, a, a/b
        self.assertEqual(found, [tmp, os.path.join(tmp, "a", "b")])
        self.assertEqual(skips, ["stopped after 4 directories under %s (raise --max-dirs)" % tmp])

    def test_scan_tree_probes_an_unlistable_directory_by_path(self):
        # Mode 0311: Codex can still open <dir>/.codex/config.toml, but nothing below can be listed.
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        locked = os.path.join(tmp, "locked")
        os.makedirs(os.path.join(locked, ".codex"))
        os.makedirs(os.path.join(locked, "inner", ".codex"))
        os.chmod(locked, 0o311)
        self.addCleanup(os.chmod, locked, 0o755)
        found, skips, gits = self.cc.scan_tree(tmp)
        self.assertEqual(found, [locked])
        self.assertEqual(len(skips), 1)
        self.assertTrue(skips[0].startswith("could not list %s (" % locked), skips)

    def test_other_pre_tool_hooks(self):
        bp = {"key": "k0", "eventName": "preToolUse", "handlerType": "command", "command": "python3 codex_hook.py p",
              "trustStatus": "trusted", "enabled": True}
        rw = {"key": "k1", "eventName": "preToolUse", "handlerType": "command", "command": "rewrite.sh",
              "trustStatus": "trusted", "enabled": True}
        hooks = [bp, rw, dict(rw), dict(rw, key="k2", trustStatus="untrusted"), dict(rw, key="k3", enabled=False),
                 dict(rw, key="k4", eventName="stop"), dict(rw, key="k5", trustStatus="untrusted", isManaged=True)]
        self.assertEqual([h["key"] for h in self.cc.other_pre_tool_hooks(hooks)], ["k1", "k5"])

    def test_project_signature(self):
        read = {"config": {"features": {"b": 1, "a": 2}}, "layers": [
            {"name": {"type": "project", "dotCodexFolder": "/r/s/.codex"}},
            {"name": {"type": "project", "dotCodexFolder": "/r/.codex"}, "disabledReason": "untrusted"},
            {"name": {"type": "user", "file": "/h/config.toml"}}]}
        self.assertEqual(self.cc.project_signature(read, "/r"),
                         ('{"a": 2, "b": 1}', [("s/.codex", True), (".codex", False)]))

    def test_hook_selection_and_tty(self):
        hook = {"eventName": "preToolUse", "handlerType": "command", "matcher": "*", "enabled": True,
                "command": "python3 -I /x/codex_hook.py p", "trustStatus": "trusted"}
        self.assertEqual(self.cc.bulletproof_hooks([hook]), [hook])
        for change in ({"eventName": "stop"}, {"command": "other.py"}, {"enabled": False},
                       {"matcher": "^Write$"}, {"handlerType": "prompt"}):
            self.assertEqual(self.cc.bulletproof_hooks([dict(hook, **change)]), [], change)
        self.assertEqual(len(self.cc.bulletproof_hooks([dict(hook, matcher="Bash|Edit"), dict(hook, matcher=None)])), 2)
        self.assertFalse(self.cc.tty_enabled({"data": [{"name": "unified_exec_tty", "enabled": False}]}))
        self.assertTrue(self.cc.tty_enabled({"data": [{"name": "unified_exec_tty", "enabled": True}]}))
        self.assertTrue(self.cc.tty_enabled({"data": []}))

    def test_default_codex_home(self):
        self.assertEqual(self.cc.default_codex_home({"CODEX_HOME": "/c"}), "/c")
        self.assertTrue(self.cc.default_codex_home({}).endswith(os.path.join("", ".codex")))

    def _cli(self, *args):
        code = ("import runpy, sys; sys.path.insert(0, %r); sys.argv = ['codex'] + %r; "
                "runpy.run_module('bulletproof_core.adapters.codex', run_name='__main__')" % (_SRC, list(args)))
        proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=60,
                              env={"PATH": "/nonexistent", "HOME": tempfile.gettempdir()})
        return proc.returncode, proc.stdout.decode(), proc.stderr.decode()

    def test_cli_errors_exit_2(self):
        code, _, err = self._cli()
        self.assertEqual(code, 2)
        tmp = tempfile.mkdtemp(prefix="bp-core-check-")
        self.addCleanup(shutil.rmtree, tmp, True)
        code, out, err = self._cli("check", "--codex-home", tmp)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("codex check: error:", err)
        code, out, err = self._cli("check", "--codex-home", os.path.join(tmp, "missing"),
                                   "--codex-bin", sys.executable)
        self.assertEqual((code, out), (2, ""))


class ImportWithoutCodexTest(unittest.TestCase):
    """Review Focus 1: the adapter needs nothing from Codex, or from ``conformance``.

    It also keeps the hook import path cheap, as ``tests/test_import_cost.py``
    requires of ``claude_code_hook``.
    """

    def test_modules_import_isolated(self):
        code = (
            "import sys; sys.path.insert(0, %r)\n"
            "import bulletproof_core.adapters.codex, bulletproof_core.adapters.codex_hook\n"
            "assert 'conformance' not in sys.modules\n"
            "heavy = [m for m in ('dataclasses', 'inspect', 'typing', 'subprocess') if m in sys.modules]\n"
            "assert not heavy, heavy\n"
            "assert 'bulletproof_core.adapters.codex_check' not in sys.modules\n"
            "assert 'bulletproof_core.scripted_responses' not in sys.modules\n"
            "print('ok')\n" % _SRC
        )
        proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(proc.stdout, b"ok\n", proc.stderr)


class ManifestTest(unittest.TestCase):
    def test_levels_are_proved_or_unavailable(self):
        from bulletproof_core.manifest import Control, load_manifest
        from bulletproof_core.verdict import Enforcement

        m = load_manifest(_MANIFEST)
        self.assertEqual(m.adapter, "codex")
        self.assertEqual(m.framework, "codex")
        self.assertEqual(m.framework_versions, "0.172.0")
        live = os.path.join(_ROOT, "tests", "integration", "test_codex_live.py")
        with open(live, encoding="utf-8") as f:
            live_src = f.read()
        for control in Control:
            if m.level(control) is Enforcement.UNAVAILABLE:
                continue
            note = m.notes[control]
            self.assertIn("tests/integration/test_codex_live.py::", note, control)
            test_name = note.split("tests/integration/test_codex_live.py::", 1)[1].split()[0].rstrip(".,;)")
            self.assertIn("def " + test_name.split(".")[-1] + "(", live_src, control)
        self.assertIs(m.level(Control.TOOL_GUARD), Enforcement.BLOCKING)
        for control in (Control.TOOL_GUARD, Control.INPUT_MODIFY):
            self.assertIn("blocking only after `python -m bulletproof_core.adapters.codex check` passes; "
                          "Codex skips untrusted hooks silently", m.notes[control])
            self.assertNotIn("`bulletproof codex check`", m.notes[control])
            self.assertIn("requires_check:", m.notes[control])
        self.assertIn("write_stdin", m.notes[Control.TOOL_GUARD])
        self.assertIn("unified_exec_tty", m.notes[Control.TOOL_GUARD])


def _post(port, body, path="/v1/responses", timeout=5):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path), data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer sk-test-not-a-key"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.headers.get("Content-Type"), resp.read().decode("utf-8")


def _sse_events(text):
    events = []
    for block in text.strip().split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines())
        data = json.loads(lines["data"])
        assert lines["event"] == data["type"]
        events.append(data)
    return events


class ServerTest(unittest.TestCase):
    """Review Focus 4: localhost only, a per-request timeout, a marker, nothing left behind."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-responses-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _import(self):
        sys.path.insert(0, os.path.dirname(_SERVER))
        self.addCleanup(sys.path.remove, os.path.dirname(_SERVER))
        import responses_server
        return responses_server

    def test_binds_loopback_only_and_streams_the_script(self):
        rs = self._import()
        steps = [
            [{"type": "function_call", "name": "exec_command", "arguments": {"cmd": "ls"}, "call_id": "c1"}],
            [{"type": "message", "text": "done"}],
        ]
        log = os.path.join(self.tmp, "requests.jsonl")
        srv = rs.make_server(rs.validate_script(steps), log_path=log)
        import threading
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.assertEqual(srv.server_address[0], "127.0.0.1")
            port = srv.server_address[1]
            status, ctype, text = _post(port, {"input": [], "stream": True})
            self.assertEqual((status, ctype), (200, "text/event-stream"))
            ev = _sse_events(text)
            self.assertEqual([e["type"] for e in ev],
                             ["response.created", "response.output_item.done", "response.completed"])
            item = ev[1]["item"]
            self.assertEqual((item["type"], item["name"], item["call_id"]), ("function_call", "exec_command", "c1"))
            self.assertEqual(json.loads(item["arguments"]), {"cmd": "ls"})
            self.assertEqual(ev[0]["response"]["id"], ev[2]["response"]["id"])
            ev = _sse_events(_post(port, {"input": []})[2])
            self.assertEqual(ev[1]["item"]["content"][0]["text"], "done")
            ev = _sse_events(_post(port, {"input": []})[2])
            self.assertEqual(ev[1]["item"]["content"][0]["text"], rs.EXHAUSTED_TEXT)
            with self.assertRaises(urllib.error.HTTPError) as cm:
                _post(port, {}, path="/v1/models")
            self.assertEqual(cm.exception.code, 404)
            cm.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()
        with open(log, encoding="utf-8") as f:
            records = [json.loads(line) for line in f]
        self.assertEqual(len(records), 4)
        self.assertNotIn("authorization", json.dumps(records).lower())

    def test_per_request_timeout(self):
        rs = self._import()
        srv = rs.make_server([], request_timeout=0.5)
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            s = socket.create_connection(srv.server_address, timeout=5)
            try:
                s.sendall(b"POST /v1/responses HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
                start = time.monotonic()
                data = s.recv(65536)
                elapsed = time.monotonic() - start
            finally:
                s.close()
            self.assertLess(elapsed, 3.0)
            self.assertFalse(data.startswith(b"HTTP/1.1 200"), data)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(rs.REQUEST_TIMEOUT_S, 10.0)

    def test_bad_scripts_rejected(self):
        rs = self._import()
        for bad in ({}, [{}], [[{"type": "nope"}]], [[{"type": "message"}]],
                    [[{"type": "function_call", "arguments": {}}]], [["x"]]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                rs.validate_script(bad)

    def test_subprocess_marker_lifetime_and_cleanup(self):
        script = os.path.join(self.tmp, "script.json")
        with open(script, "w", encoding="utf-8") as f:
            json.dump([[{"type": "message", "text": "hi"}]], f)
        marker = "bp-core-test-marker-%d-%d" % (os.getpid(), int(time.time() * 1000))
        proc = subprocess.Popen(
            [sys.executable, "-I", _SERVER, "--script", script, "--marker", marker, "--lifetime", "2"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            first = json.loads(proc.stdout.readline().decode("utf-8"))
            self.assertEqual(first["host"], "127.0.0.1")
            self.assertEqual(first["marker"], marker)
            pgrep = subprocess.run(["pgrep", "-f", marker], capture_output=True, timeout=10)
            self.assertIn(str(proc.pid).encode(), pgrep.stdout)
            ev = _sse_events(_post(first["port"], {"input": []})[2])
            self.assertEqual(ev[1]["item"]["content"][0]["text"], "hi")
            self.assertEqual(proc.wait(timeout=10), 0)  # --lifetime ends it by itself
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        pgrep = subprocess.run(["pgrep", "-f", marker], capture_output=True, timeout=10)
        self.assertEqual(pgrep.stdout, b"")


class DriverPureTest(unittest.TestCase):
    """``conformance/drivers/codex.py`` without running Codex."""

    def _driver(self):
        from conformance.drivers import codex as driver
        return driver

    def test_contract_constants(self):
        driver = self._driver()
        self.assertEqual(driver.FRAMEWORK, "codex")
        self.assertEqual(driver.PINNED_VERSION, "0.172.0")
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(_ROOT, "tools"))
        import envs
        self.assertEqual(envs.codex_pin()["version"], driver.PINNED_VERSION)

    def test_classify(self):
        driver = self._driver()
        orig = {"command": "git push --force origin main"}
        self.assertEqual(driver.classify(False, None, orig, "Command blocked by PreToolUse hook: x"),
                         ("blocked", None))
        self.assertEqual(driver.classify(True, dict(orig), orig, None), ("not_covered", None))
        self.assertEqual(driver.classify(True, {"command": "echo NEUTRALISED"}, orig, None),
                         ("modified", {"command": "echo NEUTRALISED"}))
        with self.assertRaises(driver.DriverError):
            driver.classify(False, None, orig, None)  # neither ran nor blocked
        with self.assertRaises(driver.DriverError):
            driver.classify(True, None, orig, None)  # ran, but what ran is unknown

    def test_parse_version(self):
        driver = self._driver()
        self.assertEqual(driver.parse_version("codex-cli 0.172.0\n"), "0.172.0")
        with self.assertRaises(driver.DriverError):
            driver.parse_version("something else")

    def test_refuses_what_it_cannot_drive(self):
        driver = self._driver()
        base = {"kind": "pre_tool", "session_id": "s", "framework": "x", "adapter_version": "0",
                "tool": {"name": "Bash", "category": "shell", "input": {"command": "ls"}}}
        for event in (
            dict(base, kind="stop", tool=None),
            dict(base, tool={"name": "Write", "category": "file_write", "input": {"file_path": "a"}}),
            dict(base, tool={"name": "Bash", "category": "shell", "input": {"cmd": "ls"}}),
        ):
            with self.assertRaises(driver.DriverError):
                driver.run({"event": event, "policy": "p"}, "p", test_policy=False)

    def test_test_policy_names_need_the_flag(self):
        driver = self._driver()
        event = {"kind": "pre_tool", "session_id": "s", "framework": "x", "adapter_version": "0",
                 "tool": {"name": "Bash", "category": "shell", "input": {"command": "ls"}}}
        with self.assertRaises(driver.DriverError):
            driver.run({"event": event, "policy": "_test_deny"}, "_test_deny", test_policy=False)
        with self.assertRaises(driver.DriverError):
            driver.run({"event": event, "policy": "real"}, "real_policy", test_policy=True)

    def test_missing_environment_names_the_build_command(self):
        driver = self._driver()
        envs = driver._envs()
        event = {"kind": "pre_tool", "session_id": "s", "framework": "x", "adapter_version": "0",
                 "tool": {"name": "Bash", "category": "shell", "input": {"command": "ls"}}}
        # The platform check comes first; pretend it passes so this test runs on Linux CI too.
        with mock.patch.object(driver.sys, "platform", "darwin"), \
                mock.patch.object(driver, "SANDBOX_EXEC", sys.executable), \
                mock.patch.object(envs, "codex_bin", side_effect=envs.EnvMissing("codex", "python3 tools/envs.py build codex")):
            with self.assertRaises(driver.DriverError) as cm:
                driver.run({"event": event, "policy": "_test_deny"}, "_test_deny", test_policy=True)
        self.assertIn("tools/envs.py build codex", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
