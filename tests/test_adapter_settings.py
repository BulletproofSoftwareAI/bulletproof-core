"""What the adapters give the policies beyond the call: settings, field names, patches, levels."""

import contextlib
import io
import json
import os
import tempfile
import types
import unittest

from bulletproof_core import decide as decide_module
from bulletproof_core.adapters import _host, codex, langgraph, openai_agents
from bulletproof_core.events import EventKind, SchemaError, ToolCategory
from bulletproof_core.manifest import CapabilityManifest, Control, load_manifest
from bulletproof_core.policies import PolicyContext, approval_gate_lib, get_policy
from bulletproof_core.verdict import Decision, Enforcement, Verdict

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE_KEY = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
FORCE_PUSH = "git push --force origin main"


def _verdict(event, name):
    ctx = PolicyContext(ancestry=lambda: (), redactor_path="", python_path="python3")
    return decide_module.decide(event, [get_policy(name)], ctx).verdict


class HostSettingsTest(unittest.TestCase):
    def test_nothing_given_gives_the_policies_nothing(self):
        ctx = _host.HostSettings().context()
        self.assertEqual((ctx.redactor_path, ctx.state_dir), ("", ""))
        self.assertIsNone(ctx.env)  # a policy can tell "no settings" from empty ones

    def test_settings_reach_the_context(self):
        with tempfile.TemporaryDirectory() as folder:
            ctx = _host.HostSettings(os.path.abspath(__file__), folder, {"A": "1"}).context()
            self.assertEqual((ctx.redactor_path, ctx.state_dir, ctx.env.get("A")),
                             (os.path.abspath(__file__), folder, "1"))

    def test_unusable_settings_are_refused(self):
        for given in ({"redactor": "r.py"}, {"redactor": "/no/such/redactor.py"}, {"state_dir": "state"}):
            with self.subTest(given=given), self.assertRaises(ValueError):
                _host.HostSettings(**dict({"redactor": None, "state_dir": None, "env": None}, **given))

    def test_a_daemon_has_its_own_settings(self):
        with self.assertRaises(ValueError):
            _host.refuse_with_daemon("/s", state_dir="/x")
        _host.refuse_with_daemon("/s", state_dir=None)
        _host.refuse_with_daemon(None, state_dir="/x")

    def test_map_and_unmap(self):
        fields = {"command": "cmd"}
        self.assertEqual(_host.map_input({"cmd": "ls", "t": 1}, fields), {"command": "ls", "t": 1})
        self.assertEqual(_host.unmap_input({"command": "ls", "t": 1}, fields), {"cmd": "ls", "t": 1})
        with self.assertRaises(ValueError):  # two answers to "what is the command"
            _host.map_input({"cmd": "ls", "command": "true"}, fields)


class InputMapTest(unittest.TestCase):
    """``destructive_action_guard`` reads ``command``; a tool may call it something else."""

    def _event(self, adapter, input_map):
        args = {"cmd": FORCE_PUSH}
        kw = {"session_id": "s", "category_map": {"run": "shell"}, "input_map": input_map}
        if adapter is langgraph:
            return langgraph.tool_call_to_core_event({"name": "run", "args": args, "id": "c"}, **kw)
        return openai_agents.tool_call_to_core_event("run", json.dumps(args), **kw)

    def test_the_policy_reads_the_mapped_argument_only(self):
        for adapter in (langgraph, openai_agents):
            with self.subTest(adapter=adapter.__name__):
                mapped = self._event(adapter, {"run": {"command": "cmd"}})
                self.assertEqual(_verdict(mapped, "destructive_action_guard").decision, Decision.DENY)
                self.assertEqual(_verdict(self._event(adapter, None), "destructive_action_guard").decision,
                                 Decision.ALLOW)


class AfterToolTest(unittest.TestCase):
    def test_the_agents_sdk_adapter_shows_a_call_that_ran_and_blocks_nothing(self):
        seen = []

        class Policy:
            name = "_t_post"
            kinds = frozenset({EventKind.POST_TOOL})

            def evaluate(self, event, ctx):
                seen.append((event.kind, event.tool.input, event.result))
                return Verdict(Decision.DENY, reason="too late", policy=self.name)

        context = types.SimpleNamespace(tool_name="t", tool_arguments='{"a": 1}', tool_call_id="c", context=None)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(openai_agents.after_tool_call(context, "out", [Policy()], {}))
        self.assertEqual(seen, [(EventKind.POST_TOOL, {"a": 1}, "out")])
        self.assertIn("nothing was blocked", err.getvalue())


class CodexPatchTest(unittest.TestCase):
    def _event(self, patch, tool="apply_patch"):
        return codex.to_core_event({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool,
                                    "tool_use_id": "u", "tool_input": {"command": patch}}, "PreToolUse")

    def test_a_patch_is_a_file_edit_with_the_text_it_adds(self):
        patch = "*** Begin Patch\n*** Update File: a.py\n@@\n-old\n+new\n+*** Add File: x\n*** End Patch"
        event = self._event(patch)
        self.assertIs(event.tool.category, ToolCategory.FILE_EDIT)
        self.assertEqual(event.tool.input, {
            "command": patch, "file_path": "a.py", "file_paths": ["a.py"],
            "edits": [{"file_path": "a.py", "new_string": "new\n*** Add File: x"}]})

    def test_a_patch_of_two_files_has_no_single_path(self):
        event = self._event("*** Begin Patch\n*** Add File: a\n+1\n*** Delete File: b\n*** End Patch")
        self.assertNotIn("file_path", event.tool.input)
        self.assertEqual([e["file_path"] for e in event.tool.input["edits"]], ["a", "b"])

    def test_the_credential_guard_reads_a_patch(self):
        patch = "*** Begin Patch\n*** Add File: c.py\n+K = \"%s\"\n*** End Patch"
        self.assertEqual(_verdict(self._event(patch % FAKE_KEY), "credential_write_guard").decision, Decision.DENY)
        self.assertEqual(_verdict(self._event(patch % "hello"), "credential_write_guard").decision, Decision.ALLOW)

    def test_only_a_newline_ends_a_line_as_in_codex(self):
        for sep in ("\x0c", "\r", "\x0b", "\x1c", "\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                event = self._event("*** Begin Patch\n*** Add File: c.py\n+a%sK = \"%s\"\n*** End Patch"
                                    % (sep, FAKE_KEY))
                self.assertEqual(event.tool.input["edits"],
                                 [{"file_path": "c.py", "new_string": "a%sK = \"%s\"" % (sep, FAKE_KEY)}])
                self.assertEqual(_verdict(event, "credential_write_guard").decision, Decision.DENY)
        crlf = self._event("*** Begin Patch\r\n*** Add File: c.py\r\n+a\r\n*** End Patch\r\n").tool.input
        self.assertEqual(crlf["edits"], [{"file_path": "c.py", "new_string": "a"}])

    def test_a_move_touches_source_and_destination(self):
        given = self._event("*** Begin Patch\n*** Update File: a.py\n*** Move to: b.py\n@@\n-1\n+2\n"
                            "*** End Patch").tool.input
        self.assertEqual(given["edits"], [{"file_path": "a.py", "new_string": ""},
                                          {"file_path": "b.py", "new_string": "2"}])
        self.assertEqual(given["file_paths"], ["a.py", "b.py"])
        self.assertEqual(approval_gate_lib.referenced_files(given), ["a.py", "b.py"])
        self.assertNotIn("file_path", given)

    def test_an_indented_header_is_context_in_an_update_and_a_header_elsewhere(self):
        # As Codex 0.172.0 applies these patches (conformance/drivers/CODEX_PROBE.md).
        update = "*** Begin Patch\n*** Update File: g.md\n%s\n *** Add File: x\n-old\n+new\n*** End Patch"
        for chunk in ("@@", "@@\n-1\n+2"):
            given = self._event(update % chunk).tool.input
            self.assertEqual((given["file_path"], [e["file_path"] for e in given["edits"]]), ("g.md", ["g.md"]))
        moved = self._event("*** Begin Patch\n*** Update File: g\n*** Move to: m\n@@\n *** Add File: x\n+new\n"
                            "*** End Patch").tool.input
        self.assertEqual(moved["file_paths"], ["g", "m"])
        for before in ("*** Add File: a\n+1", "*** Delete File: a"):
            for indent in (" ", "  ", "\t"):
                given = self._event("*** Begin Patch\n%s\n%s*** Add File: x\n+new\n*** End Patch"
                                    % (before, indent)).tool.input
                self.assertEqual(given["file_paths"], ["a", "x"])
                self.assertEqual(given["edits"][-1], {"file_path": "x", "new_string": "new"})

    def test_a_patch_with_an_unknown_line_is_judged_in_full(self):
        patch = "*** Begin Patch\n*** Add File: c.py\n+a\nK = \"%s\"\n*** End Patch"
        event = self._event(patch % FAKE_KEY)
        self.assertEqual(event.tool.input["edits"][-1], {"file_path": "", "new_string": patch % FAKE_KEY})
        self.assertEqual(_verdict(event, "credential_write_guard").decision, Decision.DENY)

    def test_a_call_without_a_patch_text_is_judged_in_full(self):
        for value, decision in ((FAKE_KEY, Decision.DENY), ("hello", Decision.ALLOW)):
            event = self._event(["apply_patch", "K = '%s'" % value])
            self.assertEqual(_verdict(event, "credential_write_guard").decision, decision)
        self._event(None)

    def test_a_removed_credential_is_not_a_write(self):
        patch = "*** Begin Patch\n*** Update File: c.py\n@@\n-K = \"%s\"\n+K = 1\n*** End Patch" % FAKE_KEY
        self.assertEqual(_verdict(self._event(patch), "credential_write_guard").decision, Decision.ALLOW)

    def test_a_shell_command_is_left_alone(self):
        event = self._event("ls", tool="Bash")
        self.assertEqual((event.tool.category, event.tool.input), (ToolCategory.SHELL, {"command": "ls"}))

    def test_a_rewrite_does_not_carry_the_added_keys(self):
        given = self._event("*** Begin Patch\n*** Add File: a\n+1\n*** End Patch").tool.input
        for tool, expected in (("apply_patch", {"command": given["command"]}), ("mcp__x__batch", given),
                               (None, {"command": given["command"]})):
            named = () if tool is None else (tool,)
            out, _ = codex.render(Verdict(Decision.MODIFY, updated_input=given), "PreToolUse", *named)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["updatedInput"], expected)


class PolicyLevelsTest(unittest.TestCase):
    def _dict(self, **extra):
        with open(os.path.join(_ROOT, "manifests", "langgraph.json"), encoding="utf-8") as f:
            return dict(json.load(f), **extra)

    def test_a_policy_may_have_its_own_level(self):
        m = CapabilityManifest.from_dict(self._dict(policy_levels={"p": "unavailable"}, policy_notes={"p": "why"}))
        self.assertIs(m.level(Control.TOOL_GUARD, "p"), Enforcement.UNAVAILABLE)
        self.assertIs(m.level(Control.TOOL_GUARD, "other"), m.level(Control.TOOL_GUARD))

    def test_a_level_needs_a_note_and_a_known_value(self):
        for extra in ({"policy_levels": {"p": "unavailable"}}, {"policy_notes": {"p": "x"}},
                      {"policy_levels": {"p": "strong"}, "policy_notes": {"p": "x"}},
                      {"policy_levels": [], "policy_notes": []}):
            with self.subTest(extra=extra), self.assertRaises(SchemaError):
                CapabilityManifest.from_dict(self._dict(**extra))

    def test_codex_declares_the_collision_guard_unavailable(self):
        m = load_manifest(os.path.join(_ROOT, "manifests", "codex.json"))
        self.assertIs(m.level(Control.TOOL_GUARD, "session_collision_guard"), Enforcement.UNAVAILABLE)
        self.assertIs(m.level(Control.TOOL_GUARD, "self_kill_guard"), Enforcement.BLOCKING)


if __name__ == "__main__":
    unittest.main()
