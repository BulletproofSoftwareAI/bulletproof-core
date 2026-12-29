"""The OpenAI Agents SDK adapter, without the SDK.

Translation, the verdict mapping and the uncovered-tool check are pure and
tested here. ``protect`` is tested against a stand-in ``agents`` module; the
real SDK runs only in ``tests/integration/test_openai_agents_live.py``.
"""

import asyncio
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import types
import unittest
from unittest import mock

from bulletproof_core import __version__, policies
from bulletproof_core.adapters import openai_agents as oa
from bulletproof_core.events import CoreEvent, EventKind, SchemaError, ToolCategory
from bulletproof_core.manifest import Control, load_manifest
from bulletproof_core.verdict import ALLOW, Decision, Enforcement, Verdict
from tests import hostile_policies as hostile

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_MANIFEST = os.path.join(_ROOT, "manifests", "openai_agents.json")
_LIVE = os.path.join(_ROOT, "tests", "integration", "test_openai_agents_live.py")


class TranslationTest(unittest.TestCase):
    def test_tool_call_to_core_event(self):
        event = oa.tool_call_to_core_event(
            "run_shell", '{"command": "ls"}', session_id="s-1",
            category_map={"run_shell": ToolCategory.SHELL},
        )
        self.assertIs(event.kind, EventKind.PRE_TOOL)
        self.assertEqual(event.session_id, "s-1")
        self.assertEqual(event.framework, "openai_agents")
        self.assertEqual(event.adapter_version, __version__)
        self.assertEqual(event.tool.name, "run_shell")
        self.assertIs(event.tool.category, ToolCategory.SHELL)
        self.assertEqual(event.tool.input, {"command": "ls"})

    def test_category_map_accepts_values_and_defaults_to_other(self):
        event = oa.tool_call_to_core_event("w", "{}", session_id="", category_map={"w": "file_write"})
        self.assertIs(event.tool.category, ToolCategory.FILE_WRITE)
        event = oa.tool_call_to_core_event("x", "{}", session_id="", category_map=None)
        self.assertIs(event.tool.category, ToolCategory.OTHER)
        event = oa.tool_call_to_core_event("x", "{}", session_id="", category_map={"y": "shell"})
        self.assertIs(event.tool.category, ToolCategory.OTHER)

    def test_empty_arguments_are_an_empty_object(self):
        event = oa.tool_call_to_core_event("t", "", session_id="", category_map=None)
        self.assertEqual(event.tool.input, {})

    def test_bad_arguments_raise_schema_error(self):
        for bad in ("not json", "[1, 2]", '"text"', "null"):
            with self.subTest(bad=bad), self.assertRaises(SchemaError):
                oa.tool_call_to_core_event("t", bad, session_id="", category_map=None)
        with self.assertRaises(SchemaError):
            oa.tool_call_to_core_event(3, "{}", session_id="", category_map=None)
        with self.assertRaises(SchemaError):
            oa.tool_call_to_core_event("t", "{}", session_id="", category_map={"t": "nope"})

    def test_normalise_category_map(self):
        self.assertEqual(oa.normalise_category_map(None), {})
        self.assertEqual(oa.normalise_category_map({"a": "shell", "b": ToolCategory.WEB}),
                         {"a": ToolCategory.SHELL, "b": ToolCategory.WEB})
        for bad in ({"a": "nope"}, {1: "shell"}, ["shell"]):
            with self.subTest(bad=bad), self.assertRaises(SchemaError):
                oa.normalise_category_map(bad)


class RenderTest(unittest.TestCase):
    def test_allow(self):
        self.assertEqual(oa.render(ALLOW), ("allow", None, "not_covered", None))

    def test_only_a_clean_allow_runs_the_tool(self):
        for verdict in (Verdict(Decision.CONTINUE, policy="c"),
                        types.SimpleNamespace(decision="weird", policy="p", reason="")):
            with self.subTest(decision=verdict.decision):
                behavior, message, observed, note = oa.render(verdict)
                self.assertEqual((behavior, observed), ("reject_content", "blocked"))
                self.assertIn("cannot be applied", message)
                self.assertIn("not run", note)

    def test_deny_rejects_content(self):
        behavior, message, observed, note = oa.render(
            Verdict(Decision.DENY, reason="no self-kill", policy="p"))
        self.assertEqual((behavior, observed, note), ("reject_content", "blocked", None))
        self.assertIn("no self-kill", message)

    def test_ask_rejects_with_approval_required_as_warned(self):
        behavior, message, observed, note = oa.render(
            Verdict(Decision.ASK, reason="confirm", policy="p"))
        self.assertEqual((behavior, observed), ("reject_content", "warned"))
        self.assertTrue(message.startswith("approval required"), message)
        self.assertIn("confirm", message)
        self.assertIn("approval", note)

    def test_modify_is_rejected_with_a_note_never_allowed(self):
        behavior, message, observed, note = oa.render(
            Verdict(Decision.MODIFY, updated_input={"command": "echo NEUTRALISED"}, policy="p"))
        self.assertEqual((behavior, observed), ("reject_content", "blocked"))
        self.assertIn("input_modify", note)
        self.assertIn("rejected", note)
        self.assertNotIn("NEUTRALISED", message)


class _Policy:
    kinds = frozenset({EventKind.PRE_TOOL})

    def __init__(self, name, verdict=None, exc=None, kinds=None):
        self.name = name
        self._verdict = verdict
        self._exc = exc
        if kinds is not None:
            self.kinds = kinds

    def evaluate(self, event, ctx):
        if self._exc is not None:
            raise self._exc
        return self._verdict


# --- stand-ins for the SDK's classes --------------------------------------------------


class FunctionTool:
    def __init__(self, name, agent_tool=False):
        self.name = name
        self.tool_input_guardrails = None
        self._is_agent_tool = agent_tool


class WebSearchTool:
    name = "web_search"


class ShellTool:
    name = "shell"


class Handoff:
    def __init__(self, agent_name):
        self.agent_name = agent_name


class SubAgent:
    def __init__(self, name):
        self.name = name


class MCPServer:
    def __init__(self, name, guardable=True):
        self.name = name
        if guardable:
            self.tool_input_guardrails = None


class Agent:
    def __init__(self, tools=(), handoffs=(), mcp_servers=(), capabilities=None, hooks=None):
        self.name = "agent"
        self.tools = list(tools)
        self.handoffs = list(handoffs)
        self.mcp_servers = list(mcp_servers)
        self.hooks = hooks
        if capabilities is not None:
            self.capabilities = capabilities


class HidingAgent(Agent):
    """An agent whose ``get_all_tools`` adds a tool that is not in ``tools``."""

    def __init__(self, hidden, **kw):
        Agent.__init__(self, **kw)
        self.hidden = hidden

    async def get_all_tools(self, run_context):
        return [*self.tools, self.hidden]


class SandboxAgent(Agent):
    pass


class _Output:
    def __init__(self, behavior, output_info):
        self.behavior = behavior
        self.output_info = output_info

    @classmethod
    def allow(cls, output_info=None):
        return cls({"type": "allow"}, output_info)

    @classmethod
    def reject_content(cls, message, output_info=None):
        return cls({"type": "reject_content", "message": message}, output_info)


class _Guardrail:
    def __init__(self, guardrail_function, name=None):
        self.guardrail_function = guardrail_function
        self.name = name


class AgentHooks:
    """Stand-in for ``agents.AgentHooks``: async no-op callbacks."""

    async def on_start(self, context, agent):
        pass

    async def on_end(self, context, agent, output):
        pass

    async def on_handoff(self, context, agent, source):
        pass

    async def on_tool_start(self, context, agent, tool):
        pass

    async def on_tool_end(self, context, agent, tool, result):
        pass

    async def on_llm_start(self, context, agent, system_prompt, input_items):
        pass

    async def on_llm_end(self, context, agent, response):
        pass


class RecordingHooks(AgentHooks):
    def __init__(self):
        self.calls = []

    async def on_start(self, context, agent):
        self.calls.append("on_start")

    async def on_end(self, context, agent, output):
        self.calls.append(("on_end", output))


def _fake_sdk():
    mod = types.ModuleType("agents")
    mod.AgentHooks = AgentHooks
    mod.FunctionTool = FunctionTool
    mod.ToolGuardrailFunctionOutput = _Output
    mod.ToolInputGuardrail = _Guardrail
    return mod


class _Data:
    def __init__(self, name, arguments, call_id="c1", run_config=None, agent=None):
        self.context = types.SimpleNamespace(tool_name=name, tool_arguments=arguments, tool_call_id=call_id,
                                             run_config=run_config)
        self.agent = agent


def _await(coro):
    return asyncio.run(coro)


@contextlib.contextmanager
def _registered(*pols):
    for p in pols:
        policies.register(p.name, p)
    try:
        yield
    finally:
        for p in pols:
            policies.unregister(p.name)


class FindUncoveredTest(unittest.TestCase):
    def test_lists_every_uncovered_kind(self):
        agent = Agent(
            tools=[FunctionTool("ok"), WebSearchTool(), ShellTool(), FunctionTool("sub", agent_tool=True)],
            handoffs=[Handoff("billing"), SubAgent("triage")],
            mcp_servers=[MCPServer("guardable"), MCPServer("old", guardable=False)],
            capabilities=[types.SimpleNamespace()],
        )
        names = oa.find_uncovered(agent, FunctionTool)
        self.assertEqual(names, [
            "WebSearchTool:web_search",
            "ShellTool:shell",
            "as_tool:sub",
            "handoff:billing",
            "handoff:triage",
            "mcp_server:old",
            "sandbox_capability:SimpleNamespace",
        ])

    def test_only_function_tools_and_mcp_servers_are_covered(self):
        agent = Agent(tools=[FunctionTool("a")], mcp_servers=[MCPServer("m")], capabilities=[])
        self.assertEqual(oa.find_uncovered(agent, FunctionTool), [])

    def test_probe_list_is_recorded(self):
        self.assertEqual(oa.UNCOVERED_TOOL_CLASSES, (
            "FileSearchTool", "WebSearchTool", "ComputerTool", "HostedMCPTool", "CustomTool",
            "ShellTool", "ApplyPatchTool", "LocalShellTool", "ImageGenerationTool",
            "CodeInterpreterTool", "ToolSearchTool", "ProgrammaticToolCallingTool",
        ))


class ProtectTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(sys.modules, {"agents": _fake_sdk()})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_uncovered_tools_raised_for_a_hosted_tool_stand_in(self):
        agent = Agent(tools=[FunctionTool("ok"), WebSearchTool()])
        with _registered(_Policy("p", ALLOW)):
            with self.assertRaises(oa.UncoveredTools) as cm:
                oa.protect(agent, ["p"])
        self.assertEqual(cm.exception.names, ["WebSearchTool:web_search"])
        self.assertIn("WebSearchTool:web_search", str(cm.exception))
        self.assertIsNone(agent.tools[0].tool_input_guardrails)  # nothing attached on refusal

    def test_allow_uncovered_logs_the_names_once(self):
        agent = Agent(tools=[FunctionTool("ok"), ShellTool()], handoffs=[Handoff("x")])
        with _registered(_Policy("p", ALLOW)), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIs(oa.protect(agent, ["p"], allow_uncovered=True), agent)
        lines = err.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("allow_uncovered", lines[0])
        self.assertIn("ShellTool:shell", lines[0])
        self.assertIn("handoff:x", lines[0])
        self.assertEqual(len(agent.tools[0].tool_input_guardrails), 1)

    def test_attaches_one_guardrail_to_function_tools_and_mcp_servers(self):
        keep = object()
        tool = FunctionTool("ok")
        tool.tool_input_guardrails = [keep]
        server = MCPServer("m")
        agent = Agent(tools=[tool], mcp_servers=[server])
        with _registered(_Policy("p", ALLOW)):
            oa.protect(agent, ["p"])
            oa.protect(agent, ["p"])  # a second protect replaces, never stacks
        self.assertEqual(len(tool.tool_input_guardrails), 2)
        self.assertIs(tool.tool_input_guardrails[0], keep)
        self.assertEqual(tool.tool_input_guardrails[1].name, oa.GUARDRAIL_NAME)
        self.assertEqual([g.name for g in server.tool_input_guardrails], [oa.GUARDRAIL_NAME])

    def _guard(self, policy, category_map=None):
        """The installed guardrail, as a sync call on ``(name, arguments, call_id)``."""
        tool = FunctionTool("run_shell")
        agent = Agent(tools=[tool])
        with _registered(policy):
            oa.protect(agent, [policy.name], category_map=category_map)
        fn = tool.tool_input_guardrails[-1].guardrail_function
        return lambda name, arguments, call_id="c1": _await(fn(_Data(name, arguments, call_id, agent=agent)))

    def test_guardrail_maps_verdicts(self):
        cases = [
            (Decision.DENY, "reject_content", "blocked"),
            (Decision.ASK, "reject_content", "warned"),
            (Decision.MODIFY, "reject_content", "blocked"),
            (Decision.ALLOW, "allow", "not_covered"),
        ]
        for decision, behavior, observed in cases:
            with self.subTest(decision=decision):
                upd = {"command": "echo NEUTRALISED"} if decision is Decision.MODIFY else None
                pol = _Policy("p", Verdict(decision, reason="r", updated_input=upd, policy="p"))
                guard = self._guard(pol)
                with _registered(pol):
                    out = guard("run_shell", '{"command": "kill $PPID"}')
                self.assertEqual(out.behavior["type"], behavior)
                self.assertEqual(out.output_info["observed"], observed)
                self.assertEqual(out.output_info["decision"], decision.value)

    def test_guardrail_sees_the_category_and_call_id(self):
        seen = []

        class Spy(_Policy):
            def evaluate(self, event, ctx):
                seen.append((event.tool.category, event.tool_use_id, ctx.python_path))
                return ALLOW

        spy = Spy("spy")
        guard = self._guard(spy, category_map={"run_shell": "shell"})
        with _registered(spy):
            guard("run_shell", "{}", call_id="call-9")
        self.assertEqual(seen, [(ToolCategory.SHELL, "call-9", sys.executable)])

    def test_untranslatable_call_fails_closed_with_one_stderr_line(self):
        pol = _Policy("p", ALLOW)
        guard = self._guard(pol)
        with _registered(pol), contextlib.redirect_stderr(io.StringIO()) as err:
            out = guard("run_shell", "{not json")  # translation raises SchemaError
        self.assertEqual(out.behavior, {"type": "reject_content",
                                        "message": "bulletproof: tool call could not be checked (SchemaError)"})
        lines = err.getvalue().splitlines()
        self.assertEqual(lines, ["bulletproof-core openai_agents: tool call could not be checked: SchemaError (refused)"])
        self.assertNotIn("Traceback", err.getvalue())

    def test_bad_arguments_to_protect_raise(self):
        agent = Agent(tools=[FunctionTool("ok")])
        with self.assertRaises(KeyError):
            oa.protect(agent, ["no_such_policy_registered"])
        with self.assertRaises(TypeError):
            oa.protect(agent, "p")
        for empty in ([], ()):
            with self.subTest(policies=empty), self.assertRaises(ValueError):
                oa.protect(agent, empty)
        self.assertIsNone(agent.hooks)  # refused before anything was changed
        with _registered(_Policy("p", ALLOW)), self.assertRaises(SchemaError):
            oa.protect(agent, ["p"], category_map={"ok": "nope"})


class SessionIdTest(unittest.TestCase):
    def test_group_id_is_the_session_id_when_set(self):
        ctx = types.SimpleNamespace(run_config=types.SimpleNamespace(group_id="grp-1"))
        self.assertEqual(oa.session_id_from(ctx), "grp-1")

    def test_session_id_is_empty_otherwise(self):
        for ctx in (types.SimpleNamespace(), types.SimpleNamespace(run_config=None),
                    types.SimpleNamespace(run_config=types.SimpleNamespace(group_id=None)),
                    types.SimpleNamespace(run_config=types.SimpleNamespace(group_id=7))):
            with self.subTest(ctx=ctx):
                self.assertEqual(oa.session_id_from(ctx), "")


class ProtectionProblemsTest(unittest.TestCase):
    def setUp(self):
        self.guard = _Guardrail(lambda d: None, name=oa.GUARDRAIL_NAME)
        self.tool = FunctionTool("ok")
        self.tool.tool_input_guardrails = [self.guard]
        self.server = MCPServer("m")
        self.server.tool_input_guardrails = [self.guard]

    def _problems(self, agent, allowed=()):
        return oa.protection_problems(agent, self.guard, FunctionTool, allowed)

    def test_guarded_agent_has_no_problems(self):
        self.assertEqual(self._problems(Agent(tools=[self.tool], mcp_servers=[self.server])), [])

    def test_late_tool_handoff_and_server_are_named(self):
        agent = Agent(tools=[self.tool, FunctionTool("late"), FunctionTool("sub", agent_tool=True)],
                      handoffs=[Handoff("b")], mcp_servers=[self.server, MCPServer("late_m")])
        self.assertEqual(self._problems(agent), [
            "as_tool:sub", "handoff:b", "unguarded:late", "unguarded_mcp_server:late_m"])

    def test_guardrail_is_matched_by_identity_not_name(self):
        impostor = FunctionTool("other")
        impostor.tool_input_guardrails = [_Guardrail(lambda d: None, name=oa.GUARDRAIL_NAME)]
        self.assertEqual(self._problems(Agent(tools=[self.tool, impostor])), ["unguarded:other"])

    def test_guardrail_function_and_hooks_are_matched_by_identity(self):
        fn = self.guard.guardrail_function
        agent = Agent(tools=[self.tool], hooks="ours")
        self.assertEqual(oa.protection_problems(agent, self.guard, FunctionTool, guardrail_function=fn,
                                                hooks="ours"), [])
        self.guard.guardrail_function = lambda d: None
        agent.hooks = "other"
        self.assertEqual(oa.protection_problems(agent, self.guard, FunctionTool, guardrail_function=fn,
                                                hooks="ours"), ["unguarded:ok", "hooks_replaced"])

    def test_allowed_uncovered_objects_are_matched_by_identity(self):
        known = WebSearchTool()
        agent = Agent(tools=[self.tool, known])
        self.assertEqual(self._problems(agent, allowed=[known]), [])
        agent.tools.append(WebSearchTool())
        self.assertEqual(self._problems(agent, allowed=[known]), ["WebSearchTool:web_search"])


class ProtectHooksTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(sys.modules, {"agents": _fake_sdk()})
        patcher.start()
        self.addCleanup(patcher.stop)
        registered = _registered(_Policy("p", ALLOW))
        registered.__enter__()
        self.addCleanup(registered.__exit__, None, None, None)

    def test_on_start_and_on_llm_start_refuse_a_late_tool_fail_closed(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        _await(agent.hooks.on_start(None, agent))  # protected as set up: passes
        agent.tools.append(FunctionTool("late"))
        for call in (lambda: agent.hooks.on_start(None, agent),
                     lambda: agent.hooks.on_llm_start(None, agent, None, [])):
            with self.assertRaises(oa.UnprotectedChange) as cm:
                _await(call())
            self.assertEqual(cm.exception.names, ["unguarded:late"])
            self.assertIn("fail closed", str(cm.exception))

    def test_late_handoff_is_refused(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        agent.handoffs.append(Handoff("b"))
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_start(None, agent))
        self.assertEqual(cm.exception.names, ["handoff:b"])

    def test_existing_hooks_are_chained(self):
        inner = RecordingHooks()
        agent = oa.protect(Agent(tools=[FunctionTool("ok")], hooks=inner), ["p"])
        self.assertIsNot(agent.hooks, inner)
        _await(agent.hooks.on_start(None, agent))
        _await(agent.hooks.on_end(None, agent, "out"))
        _await(agent.hooks.on_tool_start(None, agent, None))  # not overridden by inner: no error
        self.assertEqual(inner.calls, ["on_start", ("on_end", "out")])

    def test_protect_is_idempotent_and_re_callable_after_a_change(self):
        inner = RecordingHooks()
        agent = oa.protect(Agent(tools=[FunctionTool("ok")], hooks=inner), ["p"])
        agent.tools.append(FunctionTool("late"))
        oa.protect(agent, ["p"])  # re-protect the changed agent
        self.assertIs(agent.hooks.inner, inner)  # wrapped once, never nested
        _await(agent.hooks.on_start(None, agent))
        self.assertEqual([len(t.tool_input_guardrails) for t in agent.tools], [1, 1])
        self.assertIs(agent.tools[0].tool_input_guardrails[0], agent.tools[1].tool_input_guardrails[0])

    def test_allow_uncovered_accepts_only_what_was_there(self):
        with contextlib.redirect_stderr(io.StringIO()):
            agent = oa.protect(Agent(tools=[FunctionTool("ok"), ShellTool()]), ["p"], allow_uncovered=True)
        _await(agent.hooks.on_start(None, agent))
        agent.tools.append(ShellTool())
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_start(None, agent))
        self.assertEqual(cm.exception.names, ["ShellTool:shell"])

    def test_guardrail_uses_group_id_as_session_id(self):
        seen = []

        class Spy(_Policy):
            def evaluate(self, event, ctx):
                seen.append(event.session_id)
                return ALLOW

        tool = FunctionTool("t")
        agent = Agent(tools=[tool])
        with _registered(Spy("spy")):
            oa.protect(agent, ["spy"])
        guard = tool.tool_input_guardrails[-1].guardrail_function
        _await(guard(_Data("t", "{}", run_config=types.SimpleNamespace(group_id="grp-7"), agent=agent)))
        _await(guard(_Data("t", "{}", agent=agent)))
        self.assertEqual(seen, ["grp-7", ""])


class GlueRegressionTest(unittest.TestCase):
    """The adapter's own path, end to end without the SDK: a glue bug must not turn deny into allow."""

    def test_decide_tool_call_builds_a_real_event_and_deny_reaches_reject_content(self):
        seen = []

        class Deny(_Policy):
            def evaluate(self, event, ctx):
                seen.append(event)
                return Verdict(Decision.DENY, reason="no", policy="d")

        ctx = types.SimpleNamespace(tool_name="run_shell", tool_arguments='{"command": "kill $PPID"}',
                                    tool_call_id="call-1", run_config=types.SimpleNamespace(group_id="g"))
        behavior, message, info = oa.decide_tool_call(ctx, [Deny("d")], {"run_shell": "shell"})
        self.assertEqual((info["decision"], behavior, info["observed"]), ("deny", "reject_content", "blocked"))
        event = seen[0]
        self.assertIsInstance(event, CoreEvent)
        self.assertEqual((event.tool_use_id, event.session_id, event.tool.input),
                         ("call-1", "g", {"command": "kill $PPID"}))

    def test_well_formed_call_never_hits_the_adapter_error_path(self):
        with mock.patch.dict(sys.modules, {"agents": _fake_sdk()}):
            tool = FunctionTool("run_shell")
            agent = Agent(tools=[tool])
            with _registered(_Policy("d", Verdict(Decision.DENY, reason="no", policy="d"))):
                oa.protect(agent, ["d"])
                fn = tool.tool_input_guardrails[-1].guardrail_function
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    out = _await(fn(_Data("run_shell", '{"command": "kill $PPID"}', agent=agent)))
        self.assertEqual(err.getvalue(), "")  # no "adapter error" line: the glue ran clean
        self.assertEqual(out.behavior["type"], "reject_content")
        self.assertEqual(out.output_info["observed"], "blocked")

    def test_adapter_source_does_not_use_dataclasses(self):
        with open(oa.__file__, encoding="utf-8") as f:
            self.assertNotIn("dataclasses", f.read())


class ChangeDetectionTest(unittest.TestCase):
    """Per-call re-check, swaps, hidden tools and SandboxAgent, against the SDK stand-in."""

    def setUp(self):
        patcher = mock.patch.dict(sys.modules, {"agents": _fake_sdk()})
        patcher.start()
        self.addCleanup(patcher.stop)
        registered = _registered(_Policy("p", ALLOW))
        registered.__enter__()
        self.addCleanup(registered.__exit__, None, None, None)

    def _call(self, agent):
        fn = agent.tools[0].tool_input_guardrails[-1].guardrail_function
        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = _await(fn(_Data(agent.tools[0].name, "{}", agent=agent)))
        return out, err.getvalue()

    def test_guarded_call_is_refused_when_a_tool_was_added(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        agent.tools.append(FunctionTool("late"))
        out, err = self._call(agent)
        self.assertEqual(out.behavior, {"type": "reject_content", "message": oa.CHANGED_MESSAGE})
        self.assertIn("unguarded:late", err)

    def test_guarded_call_is_refused_when_hooks_were_replaced(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        agent.hooks = RecordingHooks()
        out, err = self._call(agent)
        self.assertEqual(out.behavior["message"], oa.CHANGED_MESSAGE)
        self.assertIn("hooks_replaced", err)

    def test_agents_for_two_people_need_their_own_tool_objects(self):
        # The guardrail, and the person in it, sits on the tool object (docs/person.md).
        shared = FunctionTool("ok")
        first = oa.protect(Agent(tools=[shared]), ["p"], person="alice")
        second = oa.protect(Agent(tools=[shared]), ["p"], person="bob")
        with self.assertRaises(oa.UnprotectedChange):
            _await(first.hooks.on_start(None, first))
        _await(second.hooks.on_start(None, second))
        own = [oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"], person=who) for who in ("alice", "bob")]
        for agent in own:
            _await(agent.hooks.on_start(None, agent))
            self.assertEqual(self._call(agent)[0].behavior, {"type": "allow"})

    def test_swapped_guardrail_function_is_caught(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok"), FunctionTool("b")]), ["p"])
        ours = agent.tools[1].tool_input_guardrails[0]
        ours.guardrail_function = lambda data: None  # in place: same object, new function
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_start(None, agent))
        self.assertEqual(cm.exception.names, ["unguarded:ok", "unguarded:b"])

    def test_on_tool_start_checks_too(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        _await(agent.hooks.on_tool_start(None, agent, agent.tools[0]))
        agent.tools.append(FunctionTool("late"))
        with self.assertRaises(oa.UnprotectedChange):
            _await(agent.hooks.on_tool_start(None, agent, agent.tools[0]))

    def test_on_tool_start_checks_the_exact_tool(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        unlisted = FunctionTool("gone")  # handed to on_tool_start, but in no listing
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_tool_start(None, agent, unlisted))
        self.assertEqual(cm.exception.names, ["unguarded_tool:gone"])
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_tool_start(None, agent, WebSearchTool()))
        self.assertEqual(cm.exception.names, ["uncovered_tool:web_search"])

    def test_our_tool_check_runs_before_the_callers_hook(self):
        unguarded = FunctionTool("late")

        class Attaching(AgentHooks):
            async def on_tool_start(self, context, agent, tool):
                ours = agent.tools[0].tool_input_guardrails[-1]
                tool.tool_input_guardrails = [ours]  # too late: the SDK already ran the guardrails

        agent = Agent(tools=[FunctionTool("ok")], hooks=Attaching())
        oa.protect(agent, ["p"])
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_tool_start(None, agent, unguarded))
        self.assertEqual(cm.exception.names, ["unguarded_tool:late"])
        self.assertFalse(unguarded.tool_input_guardrails)  # the caller's hook never ran

    def test_tool_problems(self):
        agent = oa.protect(Agent(tools=[FunctionTool("ok")]), ["p"])
        ours = agent.tools[0].tool_input_guardrails[-1]
        fn = ours.guardrail_function
        self.assertEqual(oa.tool_problems(agent.tools[0], ours, FunctionTool, guardrail_function=fn), [])
        self.assertEqual(oa.tool_problems(agent.tools[0], ours, FunctionTool, guardrail_function=lambda d: None),
                         ["unguarded_tool:ok"])
        hosted = WebSearchTool()
        self.assertEqual(oa.tool_problems(hosted, ours, FunctionTool, [hosted], guardrail_function=fn), [])

    def test_get_all_tools_hidden_tool_is_refused(self):
        agent = oa.protect(HidingAgent(FunctionTool("hidden"), tools=[FunctionTool("ok")]), ["p"])
        _await(agent.hooks.on_start(None, agent))  # no context: agent.tools only, as at protect()
        with self.assertRaises(oa.UnprotectedChange) as cm:
            _await(agent.hooks.on_start(object(), agent))  # with a context: get_all_tools
        self.assertEqual(cm.exception.names, ["unguarded:hidden"])

    def test_sandbox_agent_is_refused_outright(self):
        for allow_uncovered in (False, True):
            with self.subTest(allow_uncovered=allow_uncovered), self.assertRaises(oa.UncoveredTools) as cm:
                oa.protect(SandboxAgent(tools=[FunctionTool("ok")]), ["p"], allow_uncovered=allow_uncovered)
            self.assertEqual(cm.exception.names, ["sandbox_agent:agent"])


class SharedTableTest(unittest.TestCase):
    """The adapter honours the core's ``decide`` Outcome for every case in ``tests/hostile_policies``."""

    def _ctx(self):
        return types.SimpleNamespace(tool_name="run_shell", tool_arguments='{"command": "kill $PPID"}',
                                     tool_call_id="c1", run_config=None)

    def _decide(self, names):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = oa.decide_tool_call(self._ctx(), [hostile.make(n) for n in names], None)
        return out, err.getvalue()

    def test_only_an_allow_outcome_runs_the_tool(self):
        for names, expected in hostile.CASES:
            with self.subTest(policies=names):
                (behavior, message, info), _ = self._decide(names)
                self.assertEqual(behavior, "allow" if expected == "allow" else "reject_content")
                if expected == "refused":
                    self.assertTrue(message.startswith("bulletproof: "), message)
                elif expected in ("deny", "ask", "allow"):
                    self.assertEqual(info["decision"], expected)

    def test_a_refusal_is_worded_from_the_outcome_with_one_stderr_line(self):
        (behavior, message, info), err = self._decide(("_hostile_deny", "_hostile_unknown"))
        self.assertEqual(message, "bulletproof: verdict could not be applied (TypeError)")
        self.assertEqual(err.splitlines(),
                         ["bulletproof-core openai_agents: verdict could not be applied (TypeError) (refused)"])
        (_, message, _), err = self._decide(("_hostile_none_kinds",))
        self.assertEqual(message, "bulletproof: policy is malformed (kinds is NoneType, not a set, tuple or list)")

    def test_a_reason_without_text_still_words_a_deny(self):
        (behavior, message, info), err = self._decide(("_hostile_badstr_deny", "_hostile_deny"))
        self.assertEqual(message, "blocked by _hostile_badstr_deny: deny")
        self.assertEqual((info["decision"], err), ("deny", ""))
        (behavior, message, info), err = self._decide(("_hostile_badpolicy_deny",))
        self.assertEqual(message, "blocked by a policy: r")

    def test_a_raising_policy_note_goes_to_stderr(self):
        (behavior, _, _), err = self._decide(("_hostile_raises", "_hostile_allow"))
        self.assertEqual(behavior, "allow")
        self.assertEqual(err.splitlines(),
                         ["bulletproof-core openai_agents: policy '_hostile_raises' raised RuntimeError (passing)"])

    def test_a_render_failure_refuses(self):
        for exc in (KeyError("text"), hostile.Custom("text")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(oa, "render", side_effect=exc):
                    (behavior, message, _), err = self._decide(("_hostile_allow",))
                self.assertEqual((behavior, message), (
                    "reject_content", "bulletproof: verdict could not be applied (%s)" % type(exc).__name__))
                self.assertNotIn("text", err)

    def test_text_that_raises_a_custom_base_exception_falls_back(self):
        (behavior, message, info), err = self._decide(("_hostile_custom_text_deny",))
        self.assertEqual((behavior, message, info["decision"], info["policy"], err),
                         ("reject_content", "blocked by a policy: deny", "deny", "", ""))

    def test_through_the_installed_guardrail(self):
        names_all = hostile.register()
        self.addCleanup(hostile.unregister, names_all)
        # Rows register() rejects reach protect() through its policy lookup, never the registry.
        with mock.patch.dict(sys.modules, {"agents": _fake_sdk()}), \
                mock.patch.object(policies, "get_policy", hostile.get_policy):
            for names, expected in hostile.CASES:
                with self.subTest(policies=names):
                    tool = FunctionTool("run_shell")
                    agent = Agent(tools=[tool])
                    oa.protect(agent, list(names))
                    fn = tool.tool_input_guardrails[-1].guardrail_function
                    with contextlib.redirect_stderr(io.StringIO()):
                        out = _await(fn(_Data("run_shell", '{"command": "kill $PPID"}', agent=agent)))
                    self.assertEqual(out.behavior["type"], "allow" if expected == "allow" else "reject_content")

    def test_stage_failure_before_policies_fails_closed(self):
        with mock.patch.object(oa, "_policy_context", side_effect=ValueError("ctx text")):
            (behavior, message, info), err = self._decide(("_hostile_allow",))
        self.assertEqual((behavior, message),
                         ("reject_content", "bulletproof: tool call could not be checked (ValueError)"))
        self.assertNotIn("ctx text", err + message)


class NoSdkTest(unittest.TestCase):
    def test_module_imports_without_the_sdk(self):
        code = (
            "import sys\n"
            "sys.modules['agents'] = None\n"  # makes 'import agents' raise ImportError
            "sys.path.insert(0, %r)\n"
            "import bulletproof_core.adapters.openai_agents as oa\n"
            "assert sys.modules['agents'] is None\n"
            "try:\n"
            "    oa.protect(object(), [])\n"
            "except ImportError as e:\n"
            "    print('ImportError', e)\n" % _SRC
        )
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("ImportError", out.stdout)
        self.assertIn("tools/envs.py build openai_agents", out.stdout)

    def test_module_source_has_no_top_level_sdk_import(self):
        with open(oa.__file__, encoding="utf-8") as f:
            source = f.read()
        self.assertIsNone(re.search(r"^(from|import)\s+agents\b", source, re.M))


class ManifestTest(unittest.TestCase):
    def test_manifest_loads_and_declares_only_proven_levels(self):
        manifest = load_manifest(_MANIFEST)
        self.assertEqual(manifest.adapter, "openai_agents")
        self.assertEqual(manifest.framework_versions, "==" + oa.PINNED_VERSION)
        self.assertIs(manifest.level(Control.INPUT_MODIFY), Enforcement.UNAVAILABLE)
        with open(_LIVE, encoding="utf-8") as f:
            live = f.read()
        for control, level in manifest.levels.items():
            note = manifest.notes[control]
            if level is Enforcement.UNAVAILABLE:
                continue
            tests = re.findall(r"\btest_\w+", note)
            with self.subTest(control=control.value):
                self.assertTrue(tests, "note names no proving test: %s" % note)
                for name in tests:
                    self.assertTrue("def %s(" % name in live, "no live test %s" % name)

    def test_input_modify_note_says_modify_is_rejected(self):
        manifest = load_manifest(_MANIFEST)
        note = manifest.notes[Control.INPUT_MODIFY]
        self.assertIn("rejected", note)
        self.assertIn("test_modify_is_rejected_never_allowed", note)

    def test_the_fail_open_boundary_is_worded_exactly(self):
        from bulletproof_core import decide as core

        boundary = "Only an exception raised by calling a validated policy's evaluate fails open (that policy counts as allow); everything else refuses."
        note = json.loads(open(_MANIFEST).read())["notes"]["tool_guard"]
        for text in (note, oa.__doc__.replace("\n  ", " "), core.__doc__):
            self.assertIn(boundary, text)

    def test_threat_model_is_stated_in_protect_and_the_manifest(self):
        sentence = ("Guards the model's tool calls and catches setup changes made after protect(). It does not "
                    "defend against code in the same process that deliberately tampers with the guardrail or hooks.")
        self.assertEqual(oa.THREAT_MODEL, sentence)
        self.assertIn(sentence, load_manifest(_MANIFEST).notes[Control.TOOL_GUARD])
        self.assertIn("does not defend against code in the same process", " ".join(oa.protect.__doc__.split()))

    def test_tool_guard_note_lists_the_uncovered_classes(self):
        note = load_manifest(_MANIFEST).notes[Control.TOOL_GUARD]
        for name in oa.UNCOVERED_TOOL_CLASSES + ("handoffs", "as_tool"):
            self.assertIn(name, note)


if __name__ == "__main__":
    unittest.main()
