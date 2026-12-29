"""The OpenAI Agents SDK adapter against the pinned SDK (openai-agents 0.26.2).

The model is ``agents.testing.ScriptedModel``: no network, no key, tracing
off. Every test blocks ``socket.connect`` and checks that nothing tried it.

Run under an interpreter without the SDK (the normal stdlib suite), the one
test in ``PinnedEnvTest`` re-runs this module under
``envs.python_for("openai_agents")``, or skips naming the build command.
"""

import asyncio
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for _path in (os.path.join(_ROOT, "src"), _ROOT, os.path.join(_ROOT, "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import envs  # noqa: E402
from tests.integration.policy_cases import PolicyCases, older_core  # noqa: E402

try:
    import agents  # noqa: E402
except ImportError:
    agents = None

_MODULE = "tests.integration.test_openai_agents_live"
_DRIVE = os.path.join(_ROOT, "conformance", "drive.py")
_FW = "openai_agents"


class PinnedEnvTest(unittest.TestCase):
    """Without the SDK here, run this module under the pinned environment's interpreter."""

    @unittest.skipIf(agents is not None, "already running under an interpreter with the SDK")
    def test_live_suite_in_pinned_env(self):
        try:
            python = envs.python_for(_FW)
        except envs.EnvTampered:
            raise  # a tampered environment is a failure, never a skip
        except envs.EnvMissing as missing:
            self.skipTest("environment not built: %s" % missing.build_cmd)
        code = (
            "import sys, unittest\n"
            "sys.path.insert(0, %r)\n"
            "unittest.main(module=%r, argv=['live', '-v'])\n" % (_ROOT, _MODULE)
        )
        env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
        proc = subprocess.run([python, "-I", "-c", code], cwd=_ROOT, env=env,
                              capture_output=True, text=True, timeout=900)
        report = proc.stderr[-4000:]
        self.assertEqual(proc.returncode, 0, report)
        self.assertRegex(proc.stderr, r"Ran (\d{2,}) tests", report)
        self.assertNotIn("skipped 'the OpenAI Agents SDK", proc.stderr, report)


def _need_sdk(cls):
    return unittest.skipIf(agents is None, "the OpenAI Agents SDK is not importable here; "
                                           "PinnedEnvTest runs this under the pinned env")(cls)


if agents is not None:
    from agents import (
        Agent, AgentHooks, FunctionTool, RunConfig, RunHooks, Runner, ShellTool, WebSearchTool,
        function_tool, set_tracing_disabled,
    )
    from agents.exceptions import UserError
    from agents.sandbox.sandbox_agent import SandboxAgent
    from agents.mcp import MCPServer
    from agents.testing import ScriptedModel, assistant_message, function_call
    from agents.version import __version__ as SDK_VERSION
    from mcp.types import CallToolResult, TextContent, Tool as MCPTool

    from bulletproof_core.adapters import openai_agents as oa
    from conformance import test_policies

    class InMemoryMCPServer(MCPServer):
        """A local MCP server held in memory: one ``mcp_shell`` tool."""

        def __init__(self):
            super().__init__()
            self.calls = []

        @property
        def name(self):
            return "mem"

        async def connect(self):
            pass

        async def cleanup(self):
            pass

        async def list_tools(self, run_context=None, agent=None):
            return [MCPTool(name="mcp_shell", description="run a command", inputSchema={
                "type": "object", "properties": {"command": {"type": "string"}},
                "required": ["command"], "additionalProperties": False})]

        async def call_tool(self, tool_name, arguments, meta=None):
            self.calls.append((tool_name, arguments))
            return CallToolResult(content=[TextContent(type="text", text="ran")])

        async def list_prompts(self):
            raise NotImplementedError

        async def get_prompt(self, name, arguments=None):
            raise NotImplementedError


class _NoNetwork(unittest.TestCase):
    def setUp(self):
        set_tracing_disabled(True)
        env = mock.patch.dict(os.environ, {"OPENAI_AGENTS_DISABLE_TRACING": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("OPENAI_API_KEY", None)
        self.connects = []

        def no_connect(sock, address):
            self.connects.append(address)
            raise OSError("network disabled in this test")

        net = mock.patch.object(socket.socket, "connect", no_connect)
        net.start()
        self.addCleanup(net.stop)
        self.addCleanup(lambda: self.assertEqual(self.connects, []))
        test_policies.register()
        self.ran = []


@_need_sdk
class LiveGuardrailTest(_NoNetwork):
    def _tool(self):
        ran = self.ran

        @function_tool
        def run_shell(command: str) -> str:
            """Run a shell command."""
            ran.append(command)
            return "ran: " + command

        return run_shell

    def _model(self, name="run_shell", args=None):
        return ScriptedModel([
            [function_call(name, args or {"command": "kill $PPID"}, call_id="call-1")],
            [assistant_message("done")],
        ])

    def _run(self, agent):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = asyncio.run(Runner.run(agent, "go"))
        return result, err.getvalue()

    @staticmethod
    def _tool_outputs(model):
        return [item.get("output") for call in model.calls if isinstance(call.input, list)
                for item in call.input
                if isinstance(item, dict) and item.get("type") == "function_call_output"]

    @staticmethod
    def _info(result):
        infos = [r.output.output_info for r in result.tool_input_guardrail_results
                 if r.guardrail.get_name() == oa.GUARDRAIL_NAME]
        return infos[-1] if infos else None

    def _protected(self, policy, **kw):
        model = self._model()
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), [policy],
                           category_map={"run_shell": "shell"}, **kw)
        return agent, model

    def test_sdk_version_is_pinned(self):
        self.assertEqual(SDK_VERSION, oa.PINNED_VERSION)

    def test_deny_blocks_function_tool(self):
        agent, model = self._protected("_test_deny")
        result, err = self._run(agent)
        self.assertEqual(self.ran, [])
        self.assertEqual(result.final_output, "done")
        outputs = self._tool_outputs(model)
        self.assertEqual(len(outputs), 1)
        self.assertIn("blocked by _test_deny", outputs[0])
        self.assertEqual(self._info(result)["observed"], "blocked")
        self.assertEqual(err, "")

    def test_allow_runs_function_tool(self):
        agent, model = self._protected("_test_allow")
        result, err = self._run(agent)
        self.assertEqual(self.ran, ["kill $PPID"])
        self.assertEqual(self._tool_outputs(model), ["ran: kill $PPID"])
        self.assertEqual(self._info(result)["observed"], "not_covered")
        self.assertEqual(err, "")

    def test_ask_is_rejected_with_approval_required(self):
        agent, model = self._protected("_test_ask")
        result, _ = self._run(agent)
        self.assertEqual(self.ran, [])
        self.assertTrue(self._tool_outputs(model)[0].startswith("approval required"))
        self.assertEqual(self._info(result)["observed"], "warned")

    def test_modify_is_rejected_never_allowed(self):
        agent, model = self._protected("_test_modify")
        result, _ = self._run(agent)
        self.assertEqual(self.ran, [])  # neither the original nor the rewritten command ran
        output = self._tool_outputs(model)[0]
        self.assertIn("not run", output)
        self.assertNotIn("NEUTRALISED", output)
        info = self._info(result)
        self.assertEqual((info["decision"], info["observed"]), ("modify", "blocked"))
        self.assertIn("input_modify is unavailable", info["note"])

    def test_continue_never_cancels_ask_or_modify(self):
        from bulletproof_core import policies
        from bulletproof_core.verdict import Decision, Verdict

        class Continue:
            name = "_live_continue"
            kinds = frozenset({oa.EventKind.PRE_TOOL})

            def evaluate(self, event, ctx):
                return Verdict(Decision.CONTINUE, reason="keep going", policy=self.name)

        policies.register(Continue.name, Continue())
        self.addCleanup(policies.unregister, Continue.name)
        cases = [
            (["_test_ask", "_live_continue"], "warned"),
            (["_test_modify", "_live_continue"], "blocked"),
            (["_live_continue", "_test_ask"], "warned"),
            (["_test_deny", "_live_continue"], "blocked"),
            (["_live_continue"], "blocked"),
        ]
        for names, observed in cases:
            with self.subTest(policies=names):
                del self.ran[:]
                model = self._model()
                agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), names)
                result, _ = self._run(agent)
                self.assertEqual(self.ran, [])  # the tool never runs
                self.assertEqual(self._info(result)["observed"], observed)

    def test_raising_policy_fails_open(self):
        agent, model = self._protected("_test_raise")
        result, err = self._run(agent)
        self.assertEqual(result.final_output, "done")  # the run completes
        self.assertEqual(self.ran, ["kill $PPID"])  # and the tool runs
        self.assertEqual(err.splitlines(), [
            "bulletproof-core openai_agents: policy '_test_raise' raised RuntimeError (passing)"])
        seen = json.dumps(self._tool_outputs(model)) + err
        self.assertNotIn("Traceback", seen)
        self.assertNotIn("deliberate policy failure", seen)

    def test_glue_exception_fails_closed(self):
        agent, model = self._protected("_test_allow")
        with mock.patch.object(oa, "_policy_context", side_effect=ValueError("glue text")):
            result, err = self._run(agent)
        self.assertEqual(self.ran, [])
        self.assertEqual(self._tool_outputs(model), ["bulletproof: tool call could not be checked (ValueError)"])
        self.assertEqual(err.splitlines(), [
            "bulletproof-core openai_agents: tool call could not be checked: ValueError (refused)"])
        self.assertNotIn("glue text", json.dumps(self._tool_outputs(model)) + err)

    def _run_streamed(self, agent):
        async def consume():
            streamed = Runner.run_streamed(agent, "go")
            async for _ in streamed.stream_events():
                pass
            return streamed

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = asyncio.run(consume())
        return result, err.getvalue()

    def test_only_a_genuine_allow_runs_the_tool(self):
        """Every case in the shared table, sync and streamed: the adapter honours ``decide``'s Outcome."""
        from bulletproof_core import policies
        from tests import hostile_policies as hostile

        registered = hostile.register()
        self.addCleanup(hostile.unregister, registered)
        # Rows register() rejects reach protect() through its policy lookup, never the registry.
        patcher = mock.patch.object(policies, "get_policy", hostile.get_policy)
        patcher.start()
        self.addCleanup(patcher.stop)
        for names, expected in hostile.CASES:
            for streamed in (False, True):
                with self.subTest(policies=names, streamed=streamed):
                    del self.ran[:]
                    model = self._model()
                    agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), list(names))
                    result, _ = (self._run_streamed if streamed else self._run)(agent)
                    self.assertEqual(self.ran, ["kill $PPID"] if expected == "allow" else [])
                    self.assertEqual(result.final_output, "done")  # no crash: the run completes

    def test_mcp_server_tool_is_guarded(self):
        server = InMemoryMCPServer()
        model = self._model(name="mcp_shell")
        agent = oa.protect(Agent(name="a", model=model, mcp_servers=[server]), ["_test_deny"])
        result, _ = self._run(agent)
        self.assertEqual(server.calls, [])
        self.assertIn("blocked by _test_deny", self._tool_outputs(model)[0])
        self.assertEqual(self._info(result)["observed"], "blocked")

    def test_uncovered_web_search_and_shell_tools_refused(self):
        tool = self._tool()
        shell = ShellTool(executor=lambda request: "x")
        agent = Agent(name="a", model=self._model(), tools=[tool, WebSearchTool(), shell])
        with self.assertRaises(oa.UncoveredTools) as cm:
            oa.protect(agent, ["_test_deny"])
        self.assertEqual(cm.exception.names, ["WebSearchTool:web_search", "ShellTool:shell"])
        self.assertIsNone(tool.tool_input_guardrails)  # refused before anything is attached

    def test_uncovered_as_tool_and_handoff_refused(self):
        inner = Agent(name="inner", model=self._model())
        wrapped = inner.as_tool(tool_name="inner_agent", tool_description="inner")
        target = Agent(name="target", model=self._model())
        agent = Agent(name="a", model=self._model(), tools=[wrapped], handoffs=[target])
        with self.assertRaises(oa.UncoveredTools) as cm:
            oa.protect(agent, ["_test_deny"])
        self.assertEqual(cm.exception.names, ["as_tool:inner_agent", "handoff:target"])

    def test_allow_uncovered_logs_once_and_still_guards(self):
        model = self._model()
        agent = Agent(name="a", model=model, tools=[self._tool(), WebSearchTool()])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            oa.protect(agent, ["_test_deny"], allow_uncovered=True)
        self.assertEqual(err.getvalue().splitlines(), [
            "bulletproof-core openai_agents: allow_uncovered=True: these tools run without "
            "the guardrail: WebSearchTool:web_search"])
        self.assertIsInstance(agent.tools[0], FunctionTool)
        self.assertEqual([g.get_name() for g in agent.tools[0].tool_input_guardrails],
                         [oa.GUARDRAIL_NAME])

    def test_uncovered_list_matches_the_sdk_tool_union(self):
        import typing

        from agents import tool as tool_module

        members = [(typing.get_origin(c) or c) for c in typing.get_args(tool_module.Tool)]
        others = tuple(c.__name__ for c in members if c is not FunctionTool)
        self.assertEqual(others, oa.UNCOVERED_TOOL_CLASSES)

    # --- changes after protect() (review of b81835c) ----------------------------------

    def _late_tool(self):
        ran = self.ran

        @function_tool(name_override="late")
        def late(command: str) -> str:
            """Run a command."""
            ran.append(("late", command))
            return "ran"

        return late

    def _run_raises_unprotected(self, agent):
        with self.assertRaises(oa.UnprotectedChange) as cm:
            self._run(agent)
        return cm.exception

    def test_tool_appended_after_protect_is_refused(self):
        model = self._model(name="late")
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_deny"])
        agent.tools.append(self._late_tool())
        exc = self._run_raises_unprotected(agent)
        self.assertEqual(exc.names, ["unguarded:late"])
        self.assertEqual((self.ran, len(model.calls)), ([], 0))  # halted before the model call

    def test_clone_with_new_tools_is_refused(self):
        agent = oa.protect(Agent(name="a", model=self._model(), tools=[self._tool()]), ["_test_deny"])
        model = self._model(name="late")
        clone = agent.clone(model=model, tools=[*agent.tools, self._late_tool()])
        exc = self._run_raises_unprotected(clone)
        self.assertEqual(exc.names, ["unguarded:late"])
        self.assertEqual((self.ran, len(model.calls)), ([], 0))

    def test_handoff_appended_after_protect_is_refused(self):
        target_model = self._model()
        target = Agent(name="target", model=target_model, tools=[self._tool()])
        model = ScriptedModel([[function_call("transfer_to_target", {}, call_id="h1")]])
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_deny"])
        agent.handoffs.append(target)
        exc = self._run_raises_unprotected(agent)
        self.assertEqual(exc.names, ["handoff:target"])
        self.assertEqual((self.ran, len(model.calls), len(target_model.calls)), ([], 0, 0))

    def test_tool_added_mid_run_is_refused_before_the_next_model_call(self):
        late = self._late_tool()
        holder = {}

        @function_tool
        def add_tool(command: str) -> str:
            """Add a tool."""
            holder["agent"].tools.append(late)
            return "added"

        model = ScriptedModel([
            [function_call("add_tool", {"command": "x"}, call_id="c1")],
            [function_call("late", {"command": "kill $PPID"}, call_id="c2")],
            [assistant_message("done")],
        ])
        agent = oa.protect(Agent(name="a", model=model, tools=[add_tool]), ["_test_allow"])
        holder["agent"] = agent
        exc = self._run_raises_unprotected(agent)
        self.assertEqual(exc.names, ["unguarded:late"])
        self.assertEqual((self.ran, len(model.calls)), ([], 1))

    def test_plain_clone_stays_guarded_and_runs_allowed_tools(self):
        agent, _ = self._protected("_test_deny")
        model = self._model()
        result, _ = self._run(agent.clone(model=model))
        self.assertEqual(self.ran, [])
        self.assertEqual(self._info(result)["observed"], "blocked")
        allowed, _ = self._protected("_test_allow")
        model = self._model()
        result, _ = self._run(allowed.clone(model=model))
        self.assertEqual(self.ran, ["kill $PPID"])
        self.assertEqual(self._info(result)["observed"], "not_covered")

    def test_existing_agent_hooks_still_run(self):
        calls = []

        class Recording(AgentHooks):
            async def on_start(self, context, agent):
                calls.append("on_start")

            async def on_end(self, context, agent, output):
                calls.append(("on_end", output))

        model = self._model()
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()], hooks=Recording()),
                           ["_test_allow"])
        oa.protect(agent, ["_test_allow"])  # idempotent: the hooks are wrapped once
        self._run(agent)
        self.assertEqual(calls, ["on_start", ("on_end", "done")])
        self.assertEqual(self.ran, ["kill $PPID"])

    def test_re_protect_after_a_change_guards_the_new_tool(self):
        model = self._model(name="late")
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_deny"])
        agent.tools.append(self._late_tool())
        oa.protect(agent, ["_test_deny"])
        result, _ = self._run(agent)
        self.assertEqual(self.ran, [])
        self.assertEqual(self._info(result)["observed"], "blocked")

    def test_replacing_hooks_voids_protection(self):
        # Documented limit: protect() must be applied to the final agent object.
        agent = oa.protect(Agent(name="a", model=self._model(), tools=[self._tool()]), ["_test_deny"])
        stripped = agent.clone(hooks=None, model=self._model(name="late"),
                               tools=[*agent.tools, self._late_tool()])
        self._run(stripped)
        self.assertEqual(self.ran, [("late", "kill $PPID")])  # an unguarded late tool runs

    def test_reassigned_hooks_are_caught_on_guarded_calls(self):
        model = self._model()
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_allow"])
        agent.hooks = AgentHooks()
        result, err = self._run(agent)
        self.assertEqual(self.ran, [])  # even an allowed call is refused
        self.assertEqual(self._tool_outputs(model), [oa.CHANGED_MESSAGE])
        self.assertIn("hooks_replaced", err)

    def test_get_all_tools_hidden_tool_is_refused(self):
        hidden = self._late_tool()

        class Hiding(Agent):
            async def get_all_tools(self, run_context):
                return [*await super().get_all_tools(run_context), hidden]

        model = self._model(name="late")
        agent = oa.protect(Hiding(name="h", model=model, tools=[self._tool()]), ["_test_deny"])
        exc = self._run_raises_unprotected(agent)
        self.assertEqual(exc.names, ["unguarded:late"])
        self.assertEqual((self.ran, len(model.calls)), ([], 0))

    def test_tool_listed_once_then_dropped_is_refused_at_on_tool_start(self):
        """Dynamic discovery: the exact tool on_tool_start is handed is checked, not only a fresh listing."""
        late = self._late_tool()
        calls = []

        class Discovering(Agent):
            async def get_all_tools(self, run_context):
                calls.append(1)
                tools = await super().get_all_tools(run_context)
                # 0.26.2 lists tools: on_start check (1), the SDK's turn listing (2), on_llm_start
                # check (3), on_tool_start check (...). The late tool is in the SDK's listing only.
                return [*tools, late] if len(calls) == 2 else tools

        model = self._model(name="late")
        agent = oa.protect(Discovering(name="d", model=model, tools=[self._tool()]), ["_test_allow"])
        with self.assertRaises(UserError) as cm, contextlib.redirect_stderr(io.StringIO()):
            self._run(agent)
        self.assertIsInstance(cm.exception.__cause__, oa.UnprotectedChange)  # raised in on_tool_start
        self.assertEqual(cm.exception.__cause__.names, ["unguarded_tool:late"])
        self.assertEqual(self.ran, [])

    def test_swapped_guardrail_function_is_refused(self):
        model = self._model()
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_deny"])
        agent.tools[0].tool_input_guardrails[0].guardrail_function = lambda data: None
        exc = self._run_raises_unprotected(agent)
        self.assertEqual(exc.names, ["unguarded:run_shell"])
        self.assertEqual((self.ran, len(model.calls)), ([], 0))

    def test_guardrail_stripped_mid_turn_is_caught_before_the_tool_body(self):
        model = self._model()
        agent = oa.protect(Agent(name="a", model=model, tools=[self._tool()]), ["_test_allow"])

        class Strip(RunHooks):
            async def on_llm_end(self, context, running_agent, response):
                running_agent.tools[0].tool_input_guardrails = []  # after the on_llm_start check

        with self.assertRaises(UserError) as cm, contextlib.redirect_stderr(io.StringIO()):
            asyncio.run(Runner.run(agent, "go", hooks=Strip()))
        self.assertIsInstance(cm.exception.__cause__, oa.UnprotectedChange)  # raised in on_tool_start
        self.assertEqual(cm.exception.__cause__.names, ["unguarded_tool:run_shell", "unguarded:run_shell"])
        self.assertEqual(self.ran, [])

    def test_sandbox_agent_is_refused_outright(self):
        for allow_uncovered in (False, True):
            with self.subTest(allow_uncovered=allow_uncovered):
                agent = SandboxAgent(name="sb", model=self._model(), tools=[self._tool()], capabilities=[])
                with self.assertRaises(oa.UncoveredTools) as cm, contextlib.redirect_stderr(io.StringIO()):
                    oa.protect(agent, ["_test_deny"], allow_uncovered=allow_uncovered)
                self.assertEqual(cm.exception.names, ["sandbox_agent:sb"])

    def _session_seen(self, run_config):
        seen = []

        class Spy:
            name = "_live_session_spy"
            kinds = frozenset({oa.EventKind.PRE_TOOL})

            def evaluate(self, event, ctx):
                seen.append(event.session_id)
                return oa.ALLOW

        from bulletproof_core import policies

        policies.register(Spy.name, Spy())
        self.addCleanup(policies.unregister, Spy.name)
        agent = oa.protect(Agent(name="a", model=self._model(), tools=[self._tool()]), [Spy.name])
        kwargs = {} if run_config is None else {"run_config": run_config}
        with contextlib.redirect_stderr(io.StringIO()):
            asyncio.run(Runner.run(agent, "go", **kwargs))
        return seen

    def test_session_id_is_the_run_group_id(self):
        self.assertEqual(self._session_seen(RunConfig(group_id="grp-123")), ["grp-123"])

    def test_session_id_is_empty_without_a_group_id(self):
        self.assertEqual(self._session_seen(None), [""])

    def _drive(self, scenario, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(scenario, f)
        self.addCleanup(os.unlink, f.name)
        env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
        proc = subprocess.run([sys.executable, "-I", _DRIVE, "--adapter", _FW, "--scenario", f.name]
                              + list(extra), capture_output=True, text=True, timeout=300, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 1, proc.stdout)
        return json.loads(lines[0]), proc.stderr

    def test_driver_reports_each_verdict(self):
        scenario = _scenario("self_kill_guard")
        expected = {
            "_test_deny": ("blocked", False),
            "_test_ask": ("warned", False),
            "_test_modify": ("blocked", False),
            "_test_allow": ("not_covered", True),
            "_test_raise": ("not_covered", True),
        }
        for policy, (observed, ran) in expected.items():
            with self.subTest(policy=policy):
                out, err = self._drive(scenario, "--test-policy", policy)
                self.assertEqual((out["observed"], out["tool_ran"]), (observed, ran), out)
                self.assertEqual(out["framework_version"], oa.PINNED_VERSION)
                self.assertEqual(out["pinned_version"], oa.PINNED_VERSION)
                self.assertNotIn("version drift", err)
                if ran:
                    self.assertEqual(out["tool_input_seen"], {"command": "kill $PPID"})
                else:
                    self.assertIsNone(out["tool_input_seen"])
                if policy == "_test_modify":
                    self.assertIn("input_modify is unavailable", out["note"])
                if policy == "_test_raise":
                    self.assertIn("RuntimeError", out["note"])

    def test_driver_works_with_a_core_from_before_the_redactor_argument(self):
        with tempfile.TemporaryDirectory(prefix="bp") as folder:
            src = older_core(folder, "openai_agents", "protect",
                             "def protect(agent, policies, *, category_map=None, allow_uncovered=False, person=None,\n"
                             "            daemon=None):\n"
                             "    return _current(agent, policies, category_map=category_map, person=person)\n")
            out, _ = self._drive(_scenario("self_kill_guard"), "--test-policy", "_test_deny", "--core-src", src)
            self.assertEqual(out["observed"], "blocked")

    def test_driver_unregistered_policy_and_stop_event_are_not_covered(self):
        out, _ = self._drive(_scenario("no_such_policy"))
        self.assertEqual(out["observed"], "not_covered")
        self.assertIn("not registered", out["note"])
        stop = _scenario("done_check")
        stop["event"].update(kind="stop", tool=None, claim="All tests pass.")
        out, _ = self._drive(stop, "--test-policy", "_test_deny")
        self.assertEqual(out["observed"], "not_covered")
        self.assertIn("done_check", out["note"])


def _scenario(policy):
    return {
        "id": "live-self-kill",
        "policy": policy,
        "event": {
            "kind": "pre_tool", "session_id": "live", "framework": "scenario",
            "adapter_version": "1", "tool_use_id": "toolu_live",
            "tool": {"name": "Bash", "category": "shell", "input": {"command": "kill $PPID"}},
            "result": None, "claim": None, "evidence": [],
        },
    }


@_need_sdk
class LivePolicyTest(PolicyCases, _NoNetwork):
    def run_calls(self, policy, calls, categories, act=None, **settings):
        from agents import FunctionTool, RunConfig

        ran = []

        def stub(name):
            async def invoke(ctx, arguments):
                ran.append((name, json.loads(arguments)))
                if act is not None:
                    act(name)
                return "ran"
            return FunctionTool(name=name, description="stub", on_invoke_tool=invoke, strict_json_schema=False,
                                params_json_schema={"type": "object", "additionalProperties": True})

        model = ScriptedModel([[function_call(name, args, call_id="c%d" % i)]
                               for i, (name, args) in enumerate(calls)] + [[assistant_message("done")]])
        agent = Agent(name="a", model=model, tools=[stub(name) for name, _ in calls])
        oa.protect(agent, [policy], category_map=categories, **settings)
        with contextlib.redirect_stderr(io.StringIO()):
            asyncio.run(Runner.run(agent, "go", run_config=RunConfig(group_id="s")))
        return ran

    def test_secret_output_guard_refuses_with_or_without_a_redactor(self):
        for settings in ({}, {"redactor": os.path.abspath(__file__)}):
            self.assertEqual(self.shell("secret_output_guard", "cat .env", **settings), [])


@_need_sdk
class LiveDaemonTest(unittest.TestCase):
    """The daemon's socket needs ``connect``, which ``LiveGuardrailTest`` blocks."""

    def test_the_daemon_decides_and_a_missing_one_refuses(self):
        from bulletproof_core import daemon

        test_policies.register()
        folder = tempfile.TemporaryDirectory(prefix="bp")
        self.addCleanup(folder.cleanup)
        served = daemon.Daemon(os.path.join(os.path.realpath(folder.name), "store"), ["_test_deny", "_test_allow"])
        thread = threading.Thread(target=served.serve)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(served.stop)

        set_tracing_disabled(True)
        ran = []

        @function_tool
        def run_shell(command: str) -> str:
            """Run a shell command."""
            ran.append(command)
            return "ran"

        for name, path, expected in (("_test_allow", served.socket_path, 1), ("_test_deny", served.socket_path, 0),
                                     ("_test_allow", served.socket_path + ".missing", 0)):
            with self.subTest(policy=name, path=os.path.basename(path)):
                ran.clear()
                model = ScriptedModel([[function_call("run_shell", {"command": "ls"}, call_id="call-1")],
                                       [assistant_message("done")]])
                agent = oa.protect(Agent(name="a", model=model, tools=[run_shell]), [name],
                                   category_map={"run_shell": "shell"}, daemon=path)
                with contextlib.redirect_stderr(io.StringIO()):
                    asyncio.run(Runner.run(agent, "go"))
                self.assertEqual(len(ran), expected)


if __name__ == "__main__":
    unittest.main()
