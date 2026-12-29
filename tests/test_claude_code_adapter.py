import contextlib
import io
import json
import random
import unittest

from bulletproof_core import __version__
from bulletproof_core.adapters import claude_code
from bulletproof_core.adapters.claude_code import (
    HOOK_KINDS,
    TOOL_CATEGORIES,
    category_for,
    render,
    to_core_event,
    to_native_payload,
)
from bulletproof_core.events import CoreEvent, EventKind, SchemaError, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.verdict import ALLOW, Decision, Verdict


def _pre_tool_payload():
    return {
        "session_id": "sess-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "tool_use_id": "toolu-1",
    }


def _printed(obj):
    """What a governance guard writes for ``print(json.dumps(obj))``."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        print(json.dumps(obj))
    return buf.getvalue()


class CategoryTest(unittest.TestCase):
    def test_category_map(self):
        self.assertEqual(category_for("Bash"), ToolCategory.SHELL)
        self.assertEqual(category_for("Monitor"), ToolCategory.SHELL)
        self.assertEqual(category_for("Write"), ToolCategory.FILE_WRITE)
        self.assertEqual(category_for("MultiEdit"), ToolCategory.FILE_EDIT)
        self.assertEqual(category_for("mcp__memory__store"), ToolCategory.MCP)
        self.assertEqual(category_for("FutureTool"), ToolCategory.OTHER)

    def test_tool_categories_table(self):
        self.assertEqual(
            TOOL_CATEGORIES,
            {
                "Bash": ToolCategory.SHELL,
                "Monitor": ToolCategory.SHELL,
                "Write": ToolCategory.FILE_WRITE,
                "Edit": ToolCategory.FILE_EDIT,
                "MultiEdit": ToolCategory.FILE_EDIT,
                "NotebookEdit": ToolCategory.FILE_EDIT,
                "Read": ToolCategory.FILE_READ,
                "WebFetch": ToolCategory.WEB,
                "WebSearch": ToolCategory.WEB,
            },
        )

    def test_hook_kinds_table(self):
        self.assertEqual(
            HOOK_KINDS,
            {
                "PreToolUse": EventKind.PRE_TOOL,
                "PostToolUse": EventKind.POST_TOOL,
                "UserPromptSubmit": EventKind.PROMPT,
                "SessionStart": EventKind.SESSION_START,
                "Stop": EventKind.STOP,
                "SubagentStop": EventKind.SUBAGENT_STOP,
            },
        )


class ToCoreEventTest(unittest.TestCase):
    def test_to_core_event_pre_tool(self):
        e = to_core_event(_pre_tool_payload(), "PreToolUse")
        self.assertEqual(e.kind, EventKind.PRE_TOOL)
        self.assertEqual(e.tool.category, ToolCategory.SHELL)
        self.assertEqual(e.tool.name, "Bash")
        self.assertEqual(e.tool.input, {"command": "ls"})
        self.assertEqual(e.tool_use_id, "toolu-1")
        self.assertEqual(e.session_id, "sess-1")
        self.assertEqual(e.framework, "claude_code")
        self.assertEqual(e.adapter_version, __version__)

    def test_tool_input_is_copied(self):
        payload = _pre_tool_payload()
        e = to_core_event(payload, "PreToolUse")
        payload["tool_input"]["command"] = "rm -rf /"
        self.assertEqual(e.tool.input, {"command": "ls"})

    def test_post_tool_result(self):
        payload = dict(_pre_tool_payload(), tool_response={"stdout": "a", "stderr": ""})
        e = to_core_event(payload, "PostToolUse")
        self.assertEqual(e.kind, EventKind.POST_TOOL)
        self.assertEqual(e.result, {"stdout": "a", "stderr": ""})

    def test_stop_claim_and_agent(self):
        payload = {"session_id": "s", "agent_id": "a-1", "last_assistant_message": "Done."}
        e = to_core_event(payload, "SubagentStop")
        self.assertEqual(e.kind, EventKind.SUBAGENT_STOP)
        self.assertEqual(e.claim, "Done.")
        self.assertEqual(e.agent_id, "a-1")
        self.assertIsNone(e.tool)

    def test_round_trip_native(self):
        e = to_core_event(_pre_tool_payload(), "PreToolUse")
        self.assertEqual(to_core_event(to_native_payload(e, "PreToolUse"), "PreToolUse"), e)

        e = CoreEvent(
            kind=EventKind.POST_TOOL,
            session_id="s",
            framework="claude_code",
            adapter_version=__version__,
            tool_use_id="t",
            agent_id="a",
            tool=ToolRef("mcp__srv__tool", ToolCategory.MCP, {"q": [1, "é"]}),
            result={"ok": True},
        )
        self.assertEqual(to_core_event(to_native_payload(e, "PostToolUse"), "PostToolUse"), e)

        e = CoreEvent(
            kind=EventKind.STOP,
            session_id="s",
            framework="claude_code",
            adapter_version=__version__,
            claim="All tests pass.",
        )
        self.assertEqual(to_core_event(to_native_payload(e, "Stop"), "Stop"), e)

    def test_to_native_payload_rejects_mismatched_hook(self):
        e = to_core_event(_pre_tool_payload(), "PreToolUse")
        with self.assertRaises(SchemaError):
            to_native_payload(e, "Stop")

    def test_malformed_payloads_raise_schema_error(self):
        cases = [
            ([], "PreToolUse"),
            ("text", "PreToolUse"),
            (None, "PreToolUse"),
            ({"session_id": "s", "tool_input": {}}, "PreToolUse"),
            ({"session_id": "s", "tool_name": 5, "tool_input": {}}, "PreToolUse"),
            ({"session_id": "s", "tool_name": "Bash", "tool_input": "ls"}, "PreToolUse"),
            ({"session_id": "s", "tool_name": "Bash", "tool_input": ["ls"]}, "PreToolUse"),
            ({"session_id": "s", "tool_name": "Bash", "tool_input": 5}, "PostToolUse"),
            (_pre_tool_payload(), "Notification"),
            (_pre_tool_payload(), ["PreToolUse"]),
            (_pre_tool_payload(), None),
            ({"session_id": "s", "last_assistant_message": ["x"]}, "Stop"),
        ]
        for payload, hook_event in cases:
            with self.subTest(payload=payload, hook_event=hook_event):
                with self.assertRaises(SchemaError):
                    to_core_event(payload, hook_event)

    def test_an_empty_tool_input_is_an_empty_object(self):
        # The guards read `payload.get("tool_input") or {}`; a schema error would pass
        # a call the destructive-action guard refuses by tool name alone.
        for extra in ({}, {"tool_input": None}, {"tool_input": []}, {"tool_input": ""},
                      {"tool_input": 0}, {"tool_input": False}):
            with self.subTest(extra=extra):
                payload = dict({"session_id": "s", "tool_name": "mcp__x__memory_prune"}, **extra)
                for hook in ("PreToolUse", "PostToolUse"):
                    self.assertEqual(to_core_event(payload, hook).tool.input, {})

    def test_non_string_ids_do_not_reject_event(self):
        # The guards never read these ids, so a malformed one must not turn a
        # payload the guards would deny into a schema error (which fails open).
        payload = dict(
            _pre_tool_payload(),
            session_id=1,
            tool_use_id=42,
            agent_id=7,
            tool_input={"command": "kill $PPID"},
        )
        e = to_core_event(payload, "PreToolUse")
        self.assertEqual((e.session_id, e.tool_use_id, e.agent_id), ("1", "42", "7"))
        self.assertEqual(e.tool.input, {"command": "kill $PPID"})

        for bad in (None, 1.5, True, ["x"], {"a": 1}):
            with self.subTest(bad=bad):
                payload = dict(_pre_tool_payload(), session_id=bad, tool_use_id=bad, agent_id=bad)
                e = to_core_event(payload, "PreToolUse")
                self.assertEqual(e.session_id, "")
                self.assertIsNone(e.tool_use_id)
                self.assertIsNone(e.agent_id)
                self.assertEqual(e.tool.name, "Bash")

        e = to_core_event({"session_id": 3, "agent_id": 4, "last_assistant_message": "ok"}, "Stop")
        self.assertEqual((e.session_id, e.agent_id, e.claim), ("3", "4", "ok"))

        # tool_name and tool_input stay strict.
        for payload in (
            dict(_pre_tool_payload(), session_id=1, tool_name=5),
            dict(_pre_tool_payload(), session_id=1, tool_input="ls"),
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(SchemaError):
                    to_core_event(payload, "PreToolUse")

    def test_stop_native_payload_has_no_tool_or_tool_use_id(self):
        for hook_event, kind in (("Stop", EventKind.STOP), ("SubagentStop", EventKind.SUBAGENT_STOP)):
            with self.subTest(hook_event=hook_event):
                e = CoreEvent(
                    kind=kind,
                    session_id="s",
                    framework="claude_code",
                    adapter_version=__version__,
                    tool_use_id="t",
                    tool=ToolRef("Bash", ToolCategory.SHELL, {"command": "ls"}),
                    claim="Done.",
                )
                payload = to_native_payload(e, hook_event)
                for key in ("tool_name", "tool_input", "tool_use_id", "tool_response"):
                    self.assertNotIn(key, payload)
                self.assertIn("no ``tool`` or ``tool_use_id``", to_native_payload.__doc__)

    def test_deeply_nested_input_translates(self):
        # W8-4: deep but valid JSON translates at any depth, on 3.9 and 3.14.
        for depth in (600, 5000, 100000):
            with self.subTest(depth=depth):
                extra = "x"
                for _ in range(depth):
                    extra = [extra]
                payload = dict(_pre_tool_payload(), tool_input={"command": "kill $PPID", "extra": extra})
                event = to_core_event(payload, "PreToolUse")
                self.assertEqual(event.tool.input["command"], "kill $PPID")
                copied, levels = event.tool.input["extra"], 0
                while isinstance(copied, list):
                    copied, levels = copied[0], levels + 1
                self.assertEqual((levels, copied), (depth, "x"))
                self.assertIsNot(event.tool.input["extra"], extra)


def _fuzz_json(rng, depth):
    """A random value of the JSON types and the other values json.dumps takes."""
    kinds = ["str", "int", "float", "bool", "none"] + (["dict", "list", "tuple"] * 2 if depth else [])
    kind = rng.choice(kinds)
    if kind == "str":
        return "".join(rng.choice("ab \u00e9\u6f22\U0001f642\"\\\n\t\x00\x7f") for _ in range(rng.randint(0, 6)))
    if kind == "int":
        return rng.choice([0, -1, 2 ** 70, rng.randint(-10 ** 6, 10 ** 6)])
    if kind == "float":
        return rng.choice([0.0, -0.0, 1.5, 1e300, 1e-7, float("inf"), float("-inf"), float("nan"), rng.random()])
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "dict":
        keys = ["k", "\u00e9", "", 1, -2, 2.5, float("nan"), True, False, None]
        return {rng.choice(keys): _fuzz_json(rng, depth - 1) for _ in range(rng.randint(0, 4))}
    items = [_fuzz_json(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return tuple(items) if kind == "tuple" else items


class IterativeDumpsTest(unittest.TestCase):
    """``render``'s fallback for values past ``json.dumps``'s recursion limit."""

    def test_matches_json_dumps_on_fuzzed_values(self):
        rng = random.Random(4)
        for i in range(1000):
            value = _fuzz_json(rng, 6)
            with self.subTest(case=i):
                self.assertEqual(claude_code._dumps_iterative(value), json.dumps(value))

    def test_same_errors_as_json_dumps(self):
        cyclic = [1]
        cyclic.append(cyclic)
        cyclic_dict = {"a": {}}
        cyclic_dict["a"]["b"] = cyclic_dict
        for bad, error in (({1}, TypeError), ({(1, 2): 1}, TypeError), ([object()], TypeError),
                           (cyclic, ValueError), (cyclic_dict, ValueError)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(error):
                    json.dumps(bad)
                with self.assertRaises(error):
                    claude_code._dumps_iterative(bad)
        shared = [1]
        self.assertEqual(claude_code._dumps_iterative([shared, shared]), "[[1], [1]]")

    def test_render_modify_past_the_recursion_limit(self):
        depth = 200000
        extra = "x"
        for _ in range(depth):
            extra = [extra]
        verdict = Verdict(Decision.MODIFY, updated_input={"command": "ls", "extra": extra})
        with self.assertRaises(RecursionError):  # so render takes the fallback
            json.dumps(verdict.updated_input)
        out, code = render(verdict, "PreToolUse")
        self.assertEqual(code, 0)
        self.assertEqual(
            out,
            '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": '
            '{"command": "ls", "extra": %s"x"%s}}}\n' % ("[" * depth, "]" * depth),
        )


class RenderTest(unittest.TestCase):
    def test_render_allow_is_silent(self):
        self.assertEqual(render(ALLOW, "PreToolUse"), ("", 0))

    def test_render_deny_bytes(self):
        self.assertEqual(
            render(Verdict(Decision.DENY, reason="x"), "PreToolUse")[0],
            '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
            '"permissionDecision": "deny", "permissionDecisionReason": "x"}}\n',
        )
        self.assertEqual(render(Verdict(Decision.DENY, reason="x"), "PreToolUse")[1], 0)

    def test_render_ask_bytes(self):
        self.assertEqual(
            render(Verdict(Decision.ASK, reason="y"), "PreToolUse"),
            (
                '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
                '"permissionDecision": "ask", "permissionDecisionReason": "y"}}\n',
                0,
            ),
        )

    def test_render_modify_bytes(self):
        v = Verdict(Decision.MODIFY, updated_input={"command": "ls | r", "timeout": 5}, notice="n")
        self.assertEqual(
            render(v, "PreToolUse"),
            (
                '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
                '"updatedInput": {"command": "ls | r", "timeout": 5}}, "systemMessage": "n"}\n',
                0,
            ),
        )
        v = Verdict(Decision.MODIFY, updated_input={"command": "ls | r"})
        self.assertEqual(
            render(v, "PreToolUse"),
            (
                '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
                '"updatedInput": {"command": "ls | r"}}}\n',
                0,
            ),
        )

    def test_render_every_non_allow_stop_verdict_blocks_with_a_reason(self):
        # Claude Code's Stop-hook block, the shape governance's change_impact_gate.py:779 emits;
        # validation-gate's SubagentStop gate blocks the same way (subagent_completion_gate.py:549).
        # At a stop event only allow lets the agent stop, and the reason is always a string.
        from bulletproof_core.adapters.claude_code import STOP_BLOCK_REASON

        generic = '{"decision": "block", "reason": "%s"}\n' % STOP_BLOCK_REASON
        for hook_event in ("Stop", "SubagentStop"):
            for decision in Decision:
                cases = [
                    ({"reason": "x"}, '{"decision": "block", "reason": "x"}\n'),
                    ({"reason": ""}, generic),
                    ({"reason": None}, generic),
                ]
                if decision is Decision.MODIFY:
                    cases += [
                        ({"updated_input": {"a": 1}, "notice": "n"}, generic),
                        ({"updated_input": {"a": 1}, "reason": "x"}, '{"decision": "block", "reason": "x"}\n'),
                    ]
                for kwargs, expected in cases:
                    with self.subTest(hook_event=hook_event, decision=decision, kwargs=kwargs):
                        out = render(Verdict(decision, **kwargs), hook_event)
                        self.assertEqual(out, ("", 0) if decision is Decision.ALLOW else (expected, 0))

    def test_render_non_ascii_escaped(self):
        out, code = render(Verdict(Decision.DENY, reason="é—🙂"), "PreToolUse")
        self.assertIn('"permissionDecisionReason": "\\u00e9\\u2014\\ud83d\\ude42"', out)
        self.assertTrue(out.isascii())
        self.assertEqual(code, 0)

    def test_render_rejects_unsupported(self):
        with self.assertRaises(ValueError):
            render(Verdict(Decision.MODIFY), "PreToolUse")
        for hook_event in ("PreToolUse", "PostToolUse"):
            with self.assertRaises(ValueError):
                render(Verdict(Decision.CONTINUE, reason="keep going"), hook_event)
        with self.assertRaises(ValueError):
            render(Verdict(Decision.DENY, reason="x"), "Notification")

    def test_render_matches_governance_bytes(self):
        # Dict literals copied from the governance plugin at tag governance--v0.5.0:
        #   guards/self_kill_guard.py:197-206   (ask, internal failure)
        #   guards/self_kill_guard.py:294-312   (deny, emit_denial)
        #   guards/secret_output_guard.py:210-221 (deny, _deny_unredactable)
        #   guards/secret_output_guard.py:283-289 (modify: updatedInput + systemMessage,
        #                                          no permissionDecision; see 277-282)
        # Each guard writes print(json.dumps(obj)) (secret_output_guard.py:222-223 emit());
        # _printed() reproduces that.
        exc = RuntimeError("boom")
        ask_reason = (
            f"self_kill_guard failed to verify this command ({type(exc).__name__}: {exc}). "
            "It could NOT confirm the signal target is not this session's own "
            "process. Confirm the target PID is foreign before approving."
        )
        ask = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": ask_reason,
            }
        }

        hits = ["kill 123 targets this session's own process", "kill 123 targets this session's own process"]
        chain_str = "123(claude) <- 100(zsh) <- 1(launchd)"
        deny_reason = (
            "BLOCKED — self-directed signal. " + "; ".join(dict.fromkeys(hits)) + ".\n"
            f"Your own ancestry right now: {chain_str}\n"
            "This is how a session ends itself: the 'rogue session' it signals "
            "is its own process. A `claude` process that shares "
            "your ppid is NOT a sibling: every terminal tab gets its own "
            "login->shell chain, so a shared parent means it is YOU. Same trap "
            "for 'MCP children holding the repo cwd' — those are your own.\n"
            "Before signalling any claude PID, prove it is foreign: compare its "
            "full ancestry against yours (`ps -o pid=,ppid=,command= -p <pid>` "
            "walked to init) and confirm it does not share your login shell. "
            "If you meant a different process, name that PID explicitly."
        )
        deny = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": deny_reason,
            }
        }

        cause = "the redactor is missing"
        secret_reason = (
            "BLOCKED: this command can print secret material, and its output cannot be "
            f"redacted: {cause}. Run it in a form that prints only a hash, a length or a "
            "count, or fix the governance install (secret_output_guard.py and "
            "redact-secrets.py side by side, run by an absolute python path)."
        )
        secret_deny = {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": secret_reason,
        }}

        tool_input = {"description": "show env", "command": "cat .env", "timeout": 5}
        wrapped = "set -o pipefail; { cat .env ; } 2>&1 | '/abs/python' '/abs/redact-secrets.py'"
        notice = "Output piped through the secret redactor (command touches secret material)."
        modify = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "updatedInput": {**tool_input, "command": wrapped},
            },
            "systemMessage": notice,
        }

        cases = [
            (ask, Verdict(Decision.ASK, reason=ask_reason)),
            (deny, Verdict(Decision.DENY, reason=deny_reason)),
            (secret_deny, Verdict(Decision.DENY, reason=secret_reason)),
            (
                modify,
                Verdict(
                    Decision.MODIFY,
                    updated_input={**tool_input, "command": wrapped},
                    notice=notice,
                ),
            ),
        ]
        for expected, verdict in cases:
            with self.subTest(decision=verdict.decision):
                self.assertEqual(render(verdict, "PreToolUse"), (_printed(expected), 0))
                self.assertEqual(json.dumps(expected) + "\n", render(verdict, "PreToolUse")[0])


class PolicyRegistryTest(unittest.TestCase):
    def test_only_the_built_in_policies_are_registered(self):
        self.assertEqual(sorted(n for n in policy_names() if not n.startswith("_")),
                         ["approval_gate", "credential_write_guard", "destructive_action_guard",
                          "done_check", "install_gate_guard", "policy_engine", "secret_output_guard",
                          "self_kill_guard", "session_collision_guard",
                          "team_approval_gate"])  # test policies are _-named
        for name in ("self_kill", "secret_output", "", None):
            with self.subTest(name=name):
                with self.assertRaises(KeyError):
                    get_policy(name)

    def test_policy_context_frozen(self):
        ctx = PolicyContext(ancestry=lambda: [(1, "init")], redactor_path="/r", python_path="/p")
        self.assertEqual(ctx.ancestry(), [(1, "init")])
        with self.assertRaises(Exception):
            ctx.redactor_path = "/other"


if __name__ == "__main__":
    unittest.main()
