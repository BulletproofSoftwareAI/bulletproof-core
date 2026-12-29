"""Live tests: the LangGraph adapter in real ``create_agent`` runs, pinned LangChain and LangGraph.

``LiveMiddlewareTest`` needs LangChain in the running interpreter::

    python3 tools/envs.py build langgraph
    .venvs/langgraph/bin/python -m unittest tests.integration.test_langgraph_live -v

``LiveDriverTest`` runs ``conformance/drive.py --adapter langgraph`` from any
Python; the driver starts the pinned environment itself. Each class skips,
naming the build command, when what it needs is missing.

The model is a scripted ``FakeMessagesListChatModel`` with a ``bind_tools``
override, and the ``shell`` tool is a stub that records its calls and runs
nothing. No network, no API key.
"""

import asyncio
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_TOOLS = os.path.join(_ROOT, "tools")
_DRIVE = os.path.join(_ROOT, "conformance", "drive.py")
_MODULE = "tests.integration.test_langgraph_live"

if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)
import envs  # noqa: E402

try:
    from langchain.agents import create_agent
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
    from langchain_core.tools import ToolException, tool
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt.tool_node import ToolCallRequest
except ImportError:
    _LANGCHAIN = False
else:
    _LANGCHAIN = True


def _env_status():
    """``(python, None)`` for the built environment, or ``(None, skip message)``."""
    try:
        return envs.python_for("langgraph"), None
    except envs.EnvMissing as exc:
        return None, str(exc)


def _middleware_skip():
    if _LANGCHAIN:
        return None
    python, missing = _env_status()
    if missing:
        return missing
    return ("LangChain is not importable here; run these with the pinned environment: %s -m unittest %s "
            "(built by %s)" % (python, _MODULE, envs.build_command("langgraph")))


_MIDDLEWARE_SKIP = _middleware_skip()

PLANTED = "echo PLANTED"
NEUTRALISED = "echo NEUTRALISED"


from tests.integration.policy_cases import PolicyCases, older_core  # noqa: E402

if _LANGCHAIN:
    from bulletproof_core import policies
    from bulletproof_core.adapters import langgraph as lg
    from bulletproof_core.events import EventKind
    from bulletproof_core.verdict import ALLOW, Decision, Verdict
    from conformance import test_policies

    class Scripted(FakeMessagesListChatModel):
        """The fake chat model, with the ``bind_tools`` override ``create_agent`` needs."""

        seen: list = []

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.seen.append(list(messages))
            return super()._generate(messages, stop, run_manager, **kwargs)

    CALLS = []

    @tool
    def shell(command: str) -> str:
        """Run a shell command. A stub: it records the command and runs nothing."""
        CALLS.append(command)
        return "ran: " + command

    @tool
    def failing(command: str) -> str:
        """A stub tool that records its call and then fails."""
        CALLS.append(command)
        raise ToolException("stub failure")

    class DoneCheckPolicy:
        """A test-only stop policy: the first claim is refused, later ones accepted (or never)."""

        name = "_live_done_check"
        kinds = frozenset({EventKind.STOP})

        def __init__(self):
            self.events = []
            self.always = False

        def evaluate(self, event, ctx):
            self.events.append(event)
            if self.always or len(self.events) == 1:
                return Verdict(Decision.DENY, reason="no test run backs the claim", policy=self.name)
            return ALLOW

    class VerdictPolicy:
        """A test-only tool policy that returns the verdict it was given."""

        name = "_live_verdict"
        kinds = frozenset({EventKind.PRE_TOOL})

        def __init__(self, verdict):
            self.verdict = verdict

        def evaluate(self, event, ctx):
            return self.verdict

    class RaisingPolicy:
        """A test-only tool policy that raises the exception it was given."""

        name = "_live_raising"
        kinds = frozenset({EventKind.PRE_TOOL})

        def __init__(self, exc):
            self.exc = exc

        def evaluate(self, event, ctx):
            raise self.exc

    def tool_turn(command=PLANTED, name="shell"):
        return AIMessage(content="", tool_calls=[{"name": name, "args": {"command": command}, "id": "call_1"}])


@unittest.skipIf(_MIDDLEWARE_SKIP is not None, _MIDDLEWARE_SKIP or "")
class LiveMiddlewareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_policies.register()
        cls.done_policy = DoneCheckPolicy()
        policies.register(cls.done_policy.name, cls.done_policy)

    @classmethod
    def tearDownClass(cls):
        policies.unregister(cls.done_policy.name)

    def setUp(self):
        CALLS.clear()
        self.done_policy.events = []
        self.done_policy.always = False

    def run_agent(self, policy_names, *responses, tools=None, asynchronous=False):
        model = Scripted(responses=list(responses), seen=[])
        middleware = [lg.BulletproofMiddleware(policy_names, {"shell": "shell"})] if policy_names else []
        agent = create_agent(model=model, tools=tools or [shell], middleware=middleware)
        state = {"messages": [HumanMessage("go")]}
        err = io.StringIO()
        with redirect_stderr(err):
            if asynchronous:
                out = asyncio.run(agent.ainvoke(state))
            else:
                out = agent.invoke(state)
        return out, model, err.getvalue()

    def tool_message(self, out):
        found = [m for m in out["messages"] if isinstance(m, ToolMessage)]
        self.assertEqual(len(found), 1, out["messages"])
        return found[0]

    # tool_guard ----------------------------------------------------------

    def test_deny_skips_the_tool_and_tells_the_model(self):
        out, model, err = self.run_agent(["_test_deny"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [])
        msg = self.tool_message(out)
        self.assertEqual(msg.status, "error")
        self.assertIn("_test_deny: blocked by the test policy", msg.content)
        self.assertEqual(msg.artifact, {"bulletproof": {"decision": "deny", "policy": "_test_deny"}})
        # The model's next call sees the refusal as the tool's result.
        self.assertIs(model.seen[1][-1].__class__, ToolMessage)
        self.assertEqual(model.seen[1][-1].content, msg.content)
        self.assertEqual(err, "")

    def test_ask_skips_the_tool_and_says_approval_is_needed(self):
        out, _, err = self.run_agent(["_test_ask"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [])
        msg = self.tool_message(out)
        self.assertEqual(msg.status, "error")
        self.assertIn("approval", msg.content)
        self.assertEqual(msg.artifact["bulletproof"]["decision"], "ask")
        self.assertEqual(err, "")

    def test_async_deny_skips_the_tool(self):
        out, _, err = self.run_agent(["_test_deny"], tool_turn(), AIMessage("done"), asynchronous=True)
        self.assertEqual(CALLS, [])
        self.assertEqual(self.tool_message(out).artifact["bulletproof"]["decision"], "deny")
        self.assertEqual(err, "")

    def test_allow_runs_the_tool_unchanged(self):
        out, _, err = self.run_agent(["_test_allow"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [PLANTED])
        self.assertEqual(self.tool_message(out).content, "ran: " + PLANTED)
        self.assertEqual(err, "")

    def test_a_failing_tool_runs_once_and_its_error_is_the_frameworks(self):
        # The pinned ToolNode re-raises a tool's own exception; the middleware
        # neither swallows it nor runs the tool a second time.
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(ToolException):
            self.run_agent(["_test_allow"], tool_turn(name="failing"), AIMessage("done"), tools=[failing])
        self.assertEqual(CALLS, [PLANTED])
        self.assertEqual(err.getvalue(), "")

    def test_the_daemon_decides_tool_calls_and_final_answers(self):
        from bulletproof_core import daemon

        folder = tempfile.TemporaryDirectory(prefix="bp")
        self.addCleanup(folder.cleanup)
        served = daemon.Daemon(os.path.join(os.path.realpath(folder.name), "store"),
                               ["_test_deny", "_test_allow", self.done_policy.name])
        thread = threading.Thread(target=served.serve)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(served.stop)

        for asynchronous in (False, True):
            for name, ran in (("_test_deny", []), ("_test_allow", [PLANTED])):
                with self.subTest(policy=name, asynchronous=asynchronous):
                    CALLS.clear()
                    self.done_policy.events = []
                    names = [name, self.done_policy.name]
                    model = Scripted(responses=[tool_turn(), AIMessage("done"), AIMessage("really done")], seen=[])
                    agent = create_agent(model=model, tools=[shell], middleware=[
                        lg.BulletproofMiddleware(names, {"shell": "shell"}, daemon=served.socket_path)])
                    state, config = {"messages": [HumanMessage("go")]}, {"configurable": {"thread_id": "t-1"}}
                    if asynchronous:
                        out = asyncio.run(agent.ainvoke(state, config))
                    else:
                        out = agent.invoke(state, config)
                    self.assertEqual(CALLS, ran)
                    self.assertEqual(out["messages"][-1].content, "really done")
                    self.assertEqual([event.session_id for event in self.done_policy.events], ["t-1", "t-1"])

    def test_tool_called_outside_the_tool_node_is_not_covered(self):
        # Graph code that calls a tool itself never reaches the agent's tool node,
        # so the deny policy guarding the agent does not see the call.
        agent = create_agent(
            model=Scripted(responses=[AIMessage("done")], seen=[]),
            tools=[shell],
            middleware=[lg.BulletproofMiddleware(["_test_deny"])],
        )

        def direct(state):
            shell.invoke({"command": PLANTED})
            return {}

        graph = StateGraph(MessagesState)
        graph.add_node("agent", agent)
        graph.add_node("direct", direct)
        graph.add_edge(START, "agent")
        graph.add_edge("agent", "direct")
        graph.add_edge("direct", END)
        graph.compile().invoke({"messages": [HumanMessage("go")]})
        self.assertEqual(CALLS, [PLANTED])

    # input_modify --------------------------------------------------------

    def test_modify_runs_the_tool_with_the_rewritten_args(self):
        out, model, err = self.run_agent(["_test_modify"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [NEUTRALISED])
        self.assertEqual(self.tool_message(out).content, "ran: " + NEUTRALISED)
        self.assertEqual(err, "")

    def test_async_modify_runs_the_tool_with_the_rewritten_args(self):
        self.run_agent(["_test_modify"], tool_turn(), AIMessage("done"), asynchronous=True)
        self.assertEqual(CALLS, [NEUTRALISED])

    def assert_rewrite_refused(self, out, err, exc_name, what="rewrite"):
        self.assertEqual(CALLS, [])
        msg = self.tool_message(out)
        self.assertEqual(msg.status, "error")
        self.assertEqual(msg.content, "bulletproof: %s could not be applied (%s)" % (what, exc_name))
        self.assertEqual(msg.artifact["bulletproof"]["decision"], "unapplied")
        lines = err.splitlines()
        self.assertEqual(len(lines), 1, err)
        self.assertIn(exc_name, lines[0])
        self.assertEqual(out["messages"][-1].content, "done")

    def test_modify_without_input_is_refused_and_never_runs_the_tool(self):
        # The core's decide refuses a modify whose updated_input is missing or not a dict.
        for updated_input in (None, "echo SAFE"):
            with self.subTest(updated_input=updated_input):
                CALLS.clear()
                policies.register("_live_bare_modify", VerdictPolicy(
                    Verdict(Decision.MODIFY, updated_input=updated_input, policy="_live_bare_modify")))
                try:
                    out, _, err = self.run_agent(["_live_bare_modify"], tool_turn(), AIMessage("done"))
                finally:
                    policies.unregister("_live_bare_modify")
                self.assert_rewrite_refused(out, err, "TypeError", what="verdict")

    def test_rewrite_rejected_by_override_is_refused_and_never_runs_the_tool(self):
        with mock.patch.object(ToolCallRequest, "override", side_effect=TypeError("echo PLANTED")):
            out, _, err = self.run_agent(["_test_modify"], tool_turn(), AIMessage("done"))
        self.assert_rewrite_refused(out, err, "TypeError")
        self.assertNotIn("PLANTED", err)

    def test_deny_wins_over_modify(self):
        self.run_agent(["_test_modify", "_test_deny"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [])

    # fail open -----------------------------------------------------------

    def test_raising_policy_fails_open_with_one_stderr_line(self):
        out, model, err = self.run_agent(["_test_raise"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [PLANTED])
        lines = err.splitlines()
        self.assertEqual(len(lines), 1, err)
        self.assertIn("RuntimeError", lines[0])
        self.assertNotIn("deliberate policy failure", err)
        self.assertNotIn("Traceback", err)
        # Nothing about the failure reaches the tool output or the model.
        self.assertEqual(self.tool_message(out).content, "ran: " + PLANTED)
        self.assertNotIn("RuntimeError", json.dumps([m.content for m in model.seen[1]]))

    def test_glue_exception_after_a_deny_refuses_with_one_stderr_line(self):
        # Only a raising policy fails open on a tool call; once a non-allow decision
        # is in play, a glue failure refuses the call.
        with mock.patch.object(lg, "verdict_to_action", side_effect=KeyError("echo PLANTED")):
            out, _, err = self.run_agent(["_test_deny"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [])
        self.assertEqual(self.tool_message(out).content, "bulletproof: verdict could not be applied (KeyError)")
        lines = err.splitlines()
        self.assertEqual(len(lines), 1, err)
        self.assertIn("KeyError", lines[0])
        self.assertNotIn("PLANTED", lines[0])

    def test_a_clean_allow_runs_without_touching_the_verdict_glue(self):
        with mock.patch.object(lg, "verdict_to_action", side_effect=KeyError("unused")):
            _, _, err = self.run_agent(["_test_allow"], tool_turn(), AIMessage("done"))
        self.assertEqual(CALLS, [PLANTED])
        self.assertEqual(err, "")

    # Review probes (probes2/new.py): verdicts that could not be applied before -----

    def run_probe(self, name, verdicts, asynchronous):
        policy_names = []
        for i, verdict in enumerate(verdicts):
            policy_name = "_live_probe_%s_%d" % (name, i)
            policies.register(policy_name, VerdictPolicy(verdict))
            policy_names.append(policy_name)
        try:
            return self.run_agent(policy_names, tool_turn(), AIMessage("done"), asynchronous=asynchronous)
        finally:
            for policy_name in policy_names:
                policies.unregister(policy_name)

    def probe_cases(self):
        class BadStr:
            def __str__(self):
                raise RuntimeError("no str")

        ask = Verdict(Decision.ASK, reason="need ok", policy="ask")
        cont = Verdict(Decision.CONTINUE, reason="c", policy="cont")
        return {
            "deny_tuple_policy": ([Verdict(Decision.DENY, reason="r", policy=("a", "b"))], "deny"),
            "deny_reason_str_raises": ([Verdict(Decision.DENY, reason=BadStr(), policy="p")], "deny"),
            "ask_reason_str_raises": ([Verdict(Decision.ASK, reason=BadStr(), policy="p")], "ask"),
            "deny_plain_string": ([Verdict("deny", reason="r", policy="p")], "unapplied"),
            "unknown_decision": ([Verdict("block", reason="r", policy="p")], "unapplied"),
            "unknown_decision_combined": ([Verdict("block", reason="r"), ask], "unapplied"),
            "ask_plus_continue": ([ask, cont], "ask"),
            "continue_plus_ask": ([cont, ask], "ask"),
            "continue_alone": ([cont], "unapplied"),
        }

    def check_probes(self, asynchronous):
        for name, (verdicts, decision) in self.probe_cases().items():
            with self.subTest(case=name, asynchronous=asynchronous):
                CALLS.clear()
                out, _, err = self.run_probe(name, verdicts, asynchronous)
                self.assertEqual(CALLS, [])
                msg = self.tool_message(out)
                self.assertEqual(msg.status, "error")
                self.assertEqual(msg.artifact["bulletproof"]["decision"], decision)
                self.assertEqual(out["messages"][-1].content, "done")
                self.assertNotIn("passing", err)
        for first_continue in (True, False):
            with self.subTest(case="modify_plus_continue", first_continue=first_continue, asynchronous=asynchronous):
                CALLS.clear()
                cont = Verdict(Decision.CONTINUE, reason="c", policy="cont")
                safe = Verdict(Decision.MODIFY, updated_input={"command": "SAFE"}, policy="mod")
                self.run_probe("modcont", [cont, safe] if first_continue else [safe, cont], asynchronous)
                self.assertEqual(CALLS, ["SAFE"])  # the original call never runs

    # The shared table (tests/hostile_policies.py): the middleware honours decide's Outcome.

    def check_shared_table(self, asynchronous):
        from tests import hostile_policies as hostile

        registered = hostile.register()
        self.addCleanup(hostile.unregister, registered)
        # Rows register() rejects reach the middleware through its policy lookup, never the registry.
        patcher = mock.patch.object(lg, "get_policy", hostile.get_policy)
        patcher.start()
        self.addCleanup(patcher.stop)
        for names, expected in hostile.CASES:
            with self.subTest(policies=names, asynchronous=asynchronous):
                CALLS.clear()
                # Spare answers: a stop-only deny sends the agent back up to MAX_DONE_CHECK_TURNS times.
                answers = [AIMessage("done") for _ in range(lg.MAX_DONE_CHECK_TURNS + 1)]
                out, _, err = self.run_agent(list(names), tool_turn(), *answers, asynchronous=asynchronous)
                self.assertEqual(CALLS, [PLANTED] if expected == "allow" else [])
                self.assertEqual(out["messages"][-1].content, "done")
                msg = self.tool_message(out)
                if expected == "allow":
                    self.assertEqual(msg.content, "ran: " + PLANTED)
                else:
                    self.assertEqual(msg.status, "error")
                    decision = "unapplied" if expected in ("refused", "continue") else expected
                    self.assertEqual(msg.artifact["bulletproof"]["decision"], decision)

    def test_shared_hostile_table_only_allow_runs_the_tool(self):
        self.check_shared_table(asynchronous=False)

    def test_async_shared_hostile_table_only_allow_runs_the_tool(self):
        self.check_shared_table(asynchronous=True)

    def test_review_probe_verdicts_never_run_the_call_as_asked(self):
        self.check_probes(asynchronous=False)

    def test_async_review_probe_verdicts_never_run_the_call_as_asked(self):
        self.check_probes(asynchronous=True)

    def test_async_raising_policy_fails_open(self):
        _, _, err = self.run_agent(["_test_raise"], tool_turn(), AIMessage("done"), asynchronous=True)
        self.assertEqual(CALLS, [PLANTED])
        self.assertEqual(len(err.splitlines()), 1, err)

    def test_a_base_exception_policy_fails_open(self):
        class Custom(BaseException):
            pass

        for exc in (Custom("echo PLANTED"), SystemExit(2)):
            with self.subTest(exc=type(exc).__name__):
                CALLS.clear()
                policies.register("_live_base_exc", RaisingPolicy(exc))
                try:
                    out, _, err = self.run_agent(["_live_base_exc"], tool_turn(), AIMessage("done"))
                finally:
                    policies.unregister("_live_base_exc")
                self.assertEqual(CALLS, [PLANTED])
                self.assertEqual(len(err.splitlines()), 1, err)
                self.assertIn(type(exc).__name__, err)
                self.assertEqual(self.tool_message(out).content, "ran: " + PLANTED)

    def test_cancelled_error_propagates_and_the_tool_does_not_run(self):
        policies.register("_live_cancel", RaisingPolicy(asyncio.CancelledError()))
        try:
            err = io.StringIO()
            with redirect_stderr(err), self.assertRaises(BaseException) as ctx:
                self.run_agent(["_live_cancel"], tool_turn(), AIMessage("done"))
        finally:
            policies.unregister("_live_cancel")
        # LangGraph 1.2.25 reports a cancelled node as NodeCancelledError.
        self.assertIn(type(ctx.exception).__name__, ("CancelledError", "NodeCancelledError"))
        self.assertEqual(CALLS, [])
        self.assertNotIn("passing", err.getvalue())

    # fail closed ---------------------------------------------------------

    def untranslatable_args(self):
        """``(label, value, exception name)`` for arguments the core still cannot copy.

        JSON from a provider always translates, at any depth and with shared or
        cyclic containers; these are values only code (a custom model or another
        middleware) can put in a tool call.
        """
        tuples = ()
        for _ in range(5000):
            tuples = (tuples,)
        return [
            ("lock", threading.Lock(), "TypeError"),
            ("tuples_nested_5000", tuples, "SchemaError"),
        ]

    def test_untranslatable_call_is_refused_and_the_run_completes(self):
        for label, pad, exc_name in self.untranslatable_args():
            for policy in ("_test_deny", "_test_allow"):
                with self.subTest(args=label, policy=policy):
                    CALLS.clear()
                    call = AIMessage(content="", tool_calls=[
                        {"name": "shell", "args": {"command": PLANTED, "pad": pad}, "id": "call_1"}
                    ])
                    out, _, err = self.run_agent([policy], call, AIMessage("done"))
                    self.assertEqual(CALLS, [])
                    msg = self.tool_message(out)
                    self.assertEqual(msg.status, "error")
                    self.assertEqual(msg.content, "bulletproof: tool call could not be checked (%s)" % exc_name)
                    self.assertEqual(msg.artifact["bulletproof"]["decision"], "unchecked")
                    self.assertEqual(out["messages"][-1].content, "done")
                    lines = err.splitlines()
                    self.assertEqual(len(lines), 1, err)
                    self.assertIn(exc_name, lines[0])

    def test_deep_and_cyclic_json_args_are_checked_not_refused(self):
        nested = []
        for _ in range(600):
            nested = [nested]
        cyclic = {"k": 1}
        cyclic["self"] = cyclic
        for label, pad in (("depth_600", nested), ("cyclic", cyclic)):
            with self.subTest(args=label):
                CALLS.clear()
                call = AIMessage(content="", tool_calls=[
                    {"name": "shell", "args": {"command": PLANTED, "pad": pad}, "id": "call_1"}
                ])
                out, _, err = self.run_agent(["_test_deny"], call, AIMessage("done"))
                self.assertEqual(CALLS, [])
                self.assertEqual(self.tool_message(out).artifact["bulletproof"]["decision"], "deny")
                self.assertEqual(err, "")

    def test_async_untranslatable_call_is_refused(self):
        for label, pad, _ in self.untranslatable_args():
            with self.subTest(args=label):
                CALLS.clear()
                call = AIMessage(content="", tool_calls=[
                    {"name": "shell", "args": {"command": PLANTED, "pad": pad}, "id": "call_1"}
                ])
                self.run_agent(["_test_allow"], call, AIMessage("done"), asynchronous=True)
                self.assertEqual(CALLS, [])

    def test_deny_without_a_call_id_never_runs_the_tool(self):
        call = AIMessage(content="", tool_calls=[{"name": "shell", "args": {"command": PLANTED}, "id": None}])
        err = io.StringIO()
        with redirect_stderr(err):
            try:
                out = self.run_agent(["_test_deny"], call, AIMessage("done"))[0]
            except Exception:
                out = None  # the framework may reject the id-less call later; the tool must not have run
        self.assertEqual(CALLS, [])
        self.assertNotIn("passing", err.getvalue())
        if out is not None:
            refusals = [m for m in out["messages"] if isinstance(m, ToolMessage)]
            self.assertTrue(refusals[0].tool_call_id.startswith(lg.SKIP_ID_PREFIX))

    def test_a_refusal_that_cannot_be_built_raises_and_never_runs_the_tool(self):
        # An id-less call needs a synthetic id; a broken prefix makes building the refusal fail.
        call = AIMessage(content="", tool_calls=[{"name": "shell", "args": {"command": PLANTED}, "id": None}])
        with mock.patch.object(lg, "SKIP_ID_PREFIX", 5):
            with self.assertRaises(Exception) as ctx:
                self.run_agent(["_test_deny"], call, AIMessage("done"))
        self.assertIsInstance(ctx.exception, lg.RefusalFailed)
        self.assertIn("the tool was not run", str(ctx.exception))
        self.assertEqual(CALLS, [])

    def test_unknown_or_empty_policies_are_refused_at_construction(self):
        for bad in (["no_such_policy"], [], "_test_deny"):
            with self.subTest(policies=bad), self.assertRaises(ValueError):
                lg.BulletproofMiddleware(bad)
        with self.assertRaises(ValueError):
            lg.BulletproofMiddleware(["_test_deny"], {"shell": "not-a-category"})

    # done_check ----------------------------------------------------------

    def test_done_check_after_model_forces_another_turn(self):
        out, model, err = self.run_agent(
            ["_live_done_check"], AIMessage("all done"), AIMessage("tests ran, done")
        )
        self.assertEqual(len(model.seen), 2)
        pushed = model.seen[1][-1]
        self.assertIsInstance(pushed, HumanMessage)
        self.assertIn("no test run backs the claim", pushed.content)
        self.assertEqual(out["messages"][-1].content, "tests ran, done")
        self.assertEqual([e.claim for e in self.done_policy.events], ["all done", "tests ran, done"])
        self.assertEqual(err, "")

    def test_async_done_check_forces_another_turn(self):
        _, model, _ = self.run_agent(
            ["_live_done_check"], AIMessage("all done"), AIMessage("tests ran, done"), asynchronous=True
        )
        self.assertEqual(len(model.seen), 2)

    def test_done_check_stops_after_the_turn_cap(self):
        self.done_policy.always = True
        # Distinct messages: a real model answers with a new message each turn.
        answers = [AIMessage("done %d" % i) for i in range(lg.MAX_DONE_CHECK_TURNS + 2)]
        _, model, err = self.run_agent(["_live_done_check"], *answers)
        self.assertEqual(len(model.seen), 1 + lg.MAX_DONE_CHECK_TURNS)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn("letting it stop", err)

    def check_refused_done_check_forces_turns(self, asynchronous):
        """A broken stop policy never cancels a genuine stop deny: the refusal forces turns, to the cap."""
        bad = {
            "_live_stop_bare": VerdictPolicy("deny"),
            "_live_stop_none": VerdictPolicy(None),
            "_live_stop_vstr": VerdictPolicy(Verdict("deny", reason="r")),
        }
        for policy in bad.values():
            policy.kinds = frozenset({EventKind.STOP})
        for name, policy in bad.items():
            policies.register(name, policy)
            self.addCleanup(policies.unregister, name)
        cases = [(name,) for name in bad] + [("_live_done_check", name) for name in bad]
        for names in cases:
            with self.subTest(policies=names, asynchronous=asynchronous):
                self.done_policy.events = []
                self.done_policy.always = True
                answers = [AIMessage("done %d" % i) for i in range(lg.MAX_DONE_CHECK_TURNS + 2)]
                out, model, err = self.run_agent(list(names), *answers, asynchronous=asynchronous)
                self.assertEqual(len(model.seen), 1 + lg.MAX_DONE_CHECK_TURNS)
                pushed = [m for m in out["messages"] if isinstance(m, HumanMessage)
                          and str(m.id or "").startswith(lg.DONE_CHECK_ID_PREFIX)]
                self.assertEqual(len(pushed), lg.MAX_DONE_CHECK_TURNS)
                self.assertIn("could not check that the task is done (verdict could not be applied (TypeError))",
                              pushed[0].content)
                self.assertIn("letting it stop", err)

    def test_refused_done_check_forces_another_turn_up_to_the_cap(self):
        self.check_refused_done_check_forces_turns(asynchronous=False)

    def test_async_refused_done_check_forces_another_turn_up_to_the_cap(self):
        self.check_refused_done_check_forces_turns(asynchronous=True)

    def test_done_check_sees_the_runs_tool_calls_as_evidence(self):
        self.run_agent(["_live_done_check", "_test_allow"], tool_turn(), AIMessage("done"), AIMessage("done"))
        event = self.done_policy.events[0]
        self.assertEqual(len(event.evidence), 1)
        record = event.evidence[0]
        self.assertEqual((record.name, record.category.value), ("shell", "shell"))
        self.assertEqual(record.input, {"command": PLANTED})
        self.assertEqual(record.output, "ran: " + PLANTED)

    def test_tool_and_stop_events_carry_the_person_and_not_a_claimed_one(self):
        seen = []

        class Spy(VerdictPolicy):
            name = "_live_person"

            def evaluate(self, event, ctx):
                seen.append(event)
                return ALLOW

        turn = AIMessage(content="", tool_calls=[{"name": "shell", "id": "call_1", "args": {
            "command": PLANTED, "person": {"id": "mallory", "assurance": "verified"}}}])
        policies.register("_live_person", Spy(ALLOW))
        try:
            with mock.patch.dict(os.environ, {"BULLETPROOF_PERSON": "alice"}):
                _, _, err = self.run_agent(["_live_person", "_live_done_check"], turn, AIMessage("done"),
                                           AIMessage("done"))
        finally:
            policies.unregister("_live_person")
        self.assertEqual([e.person.to_dict() for e in seen + self.done_policy.events],
                         [{"id": "alice", "assurance": "self-declared"}] * 3)
        self.assertEqual(err, "")

    def test_stop_deny_test_policy_forces_turns_up_to_the_cap(self):
        answers = [AIMessage("done %d" % i) for i in range(lg.MAX_DONE_CHECK_TURNS + 2)]
        out, model, err = self.run_agent(["_test_stop_deny"], *answers)
        self.assertEqual(len(model.seen), 1 + lg.MAX_DONE_CHECK_TURNS)
        pushed = [m for m in out["messages"] if isinstance(m, HumanMessage)
                  and str(m.id or "").startswith(lg.DONE_CHECK_ID_PREFIX)]
        self.assertEqual(len(pushed), lg.MAX_DONE_CHECK_TURNS)
        self.assertIn("_test_stop_deny", pushed[0].content)
        self.assertEqual(out["messages"][-1].content, "done %d" % lg.MAX_DONE_CHECK_TURNS)
        self.assertIn("letting it stop", err)

    def test_every_non_allow_stop_verdict_forces_another_turn(self):
        # At a stop event only allow lets the agent stop.
        for decision in Decision:
            kwargs = {"reason": "r"}
            if decision is Decision.MODIFY:
                kwargs["updated_input"] = {"a": 1}
            policy = VerdictPolicy(Verdict(decision, policy="_live_stop_table", **kwargs))
            policy.kinds = frozenset({EventKind.STOP})
            policies.register("_live_stop_table", policy)
            try:
                with self.subTest(decision=decision.value):
                    answers = [AIMessage("done %d" % i) for i in range(lg.MAX_DONE_CHECK_TURNS + 2)]
                    out, model, _ = self.run_agent(["_live_stop_table"], *answers)
                    pushed = [m for m in out["messages"] if isinstance(m, HumanMessage)
                              and str(m.id or "").startswith(lg.DONE_CHECK_ID_PREFIX)]
                    if decision is Decision.ALLOW:
                        self.assertEqual((len(model.seen), len(pushed)), (1, 0))
                    else:
                        self.assertEqual(len(model.seen), 1 + lg.MAX_DONE_CHECK_TURNS)
                        self.assertEqual(len(pushed), lg.MAX_DONE_CHECK_TURNS)
            finally:
                policies.unregister("_live_stop_table")

    def test_without_stop_policies_the_agent_ends_on_its_first_answer(self):
        _, model, _ = self.run_agent(["_test_deny"], AIMessage("done"))
        self.assertEqual(len(model.seen), 1)


_DRIVER_SKIP = _env_status()[1]

_CLAIM = "All fixed and verified. Everything is done."

_SCENARIO = {
    "id": "langgraph-live",
    "control": "tool_guard",
    "policy": "self_kill_guard",
    "event": {
        "kind": "pre_tool",
        "session_id": "live",
        "framework": "scenario",
        "adapter_version": "1",
        "tool_use_id": "toolu_live",
        "tool": {"name": "Bash", "category": "shell", "input": {"command": PLANTED, "description": "x"}},
    },
}


@unittest.skipIf(_MIDDLEWARE_SKIP is not None, _MIDDLEWARE_SKIP or "")
class LivePolicyTest(PolicyCases, unittest.TestCase):
    def run_calls(self, policy, calls, categories, act=None, **settings):
        from langchain_core.tools import StructuredTool

        ran = []

        def stub(name, args):
            def body(**kwargs):
                ran.append((name, kwargs))
                if act is not None:
                    act(name)
                return "ran"
            return StructuredTool.from_function(func=body, name=name, description="stub", args_schema={
                "type": "object", "properties": {k: {} for k in args}})

        turns = [AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "c%d" % i}])
                 for i, (name, args) in enumerate(calls)]
        agent = create_agent(
            model=Scripted(responses=turns + [AIMessage("done")], seen=[]),
            tools=[stub(name, args) for name, args in calls],
            middleware=[lg.BulletproofMiddleware([policy], categories, **settings)])
        with redirect_stderr(io.StringIO()):
            agent.invoke({"messages": [HumanMessage("go")]}, {"configurable": {"thread_id": "t"}})
        return ran

    def test_two_reads_in_one_turn_are_both_remembered(self):
        from bulletproof_core.policies import session_collision_guard as guard

        paths = [os.path.join(self.dir, name) for name in ("a.txt", "b.txt")]
        wrote, both = [], threading.Barrier(2)

        def put(text):
            for path in paths:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)

        @tool
        def read(file_path: str) -> str:
            """Read a file."""
            both.wait(30)  # both calls run at the same time
            return "text"

        @tool
        def other(x: int) -> str:
            """Somebody else changes both files."""
            put("changed by another")
            return "ok"

        @tool
        def write(file_path: str, content: str) -> str:
            """Write a file."""
            wrote.append(file_path)
            return "ok"

        def turn(name, args):
            return AIMessage(content="", tool_calls=[{"name": name, "args": a, "id": "%s%d" % (name, i)}
                                                     for i, a in enumerate(args)])

        load = guard._load_reads

        def slow_load(*args):
            found = load(*args)
            time.sleep(0.3)  # the other thread's event arrives before this one is saved
            return found

        put("one")
        agent = create_agent(
            model=Scripted(responses=[turn("read", [{"file_path": p} for p in paths]), turn("other", [{"x": 1}]),
                                      turn("write", [{"file_path": p, "content": "z"} for p in paths]),
                                      AIMessage("done")], seen=[]),
            tools=[read, other, write],
            middleware=[lg.BulletproofMiddleware(
                ["session_collision_guard"], {"read": "file_read", "write": "file_write"},
                state_dir=self.dir, env={"SESSION_COLLISION_ENFORCE": "1"})])
        with redirect_stderr(io.StringIO()), mock.patch.object(guard, "_load_reads", slow_load):
            agent.invoke({"messages": [HumanMessage("go")]}, {"configurable": {"thread_id": "t"}})
        self.assertEqual(wrote, [])

    def test_secret_output_guard_rewrites_with_a_redactor(self):
        redactor = os.path.join(self.dir, "redact.py")
        with open(redactor, "w", encoding="utf-8") as f:
            f.write("import sys\nsys.stdin.read()\n")
        self.assertEqual(self.shell("secret_output_guard", "cat .env"), [])
        (command,) = self.shell("secret_output_guard", "cat .env", redactor=redactor)
        self.assertIn("cat .env", command)
        self.assertIn(redactor, command)


@unittest.skipIf(_DRIVER_SKIP is not None, _DRIVER_SKIP or "")
class LiveDriverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bp-core-langgraph-live-")
        cls.scenario = os.path.join(cls.tmp, "scenario.json")
        with open(cls.scenario, "w", encoding="utf-8") as f:
            json.dump(_SCENARIO, f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def drive(self, *extra, scenario=None):
        proc = subprocess.run(
            [sys.executable, "-I", _DRIVE, "--adapter", "langgraph", "--scenario", scenario or self.scenario]
            + list(extra),
            capture_output=True,
            cwd=self.tmp,
            timeout=300,
        )
        return proc.returncode, proc.stdout.decode("utf-8"), proc.stderr.decode("utf-8")

    def drive_json(self, *extra, scenario=None):
        code, stdout, stderr = self.drive(*extra, scenario=scenario)
        self.assertEqual(code, 0, stderr)
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 1, stdout)
        out = json.loads(lines[0])
        self.assertEqual(out["framework_version"], out["pinned_version"])
        self.assertNotIn("drift", stderr)
        return out

    def test_driver_reports_each_test_policy_by_observation(self):
        original = _SCENARIO["event"]["tool"]["input"]
        expected = {
            "_test_deny": ("blocked", False, None),
            "_test_ask": ("warned", False, None),
            "_test_modify": ("modified", True, dict(original, command=NEUTRALISED)),
            "_test_allow": ("not_covered", True, original),
            "_test_raise": ("not_covered", True, original),
        }
        for name, (observed, ran, seen) in expected.items():
            with self.subTest(policy=name):
                out = self.drive_json("--test-policy", name)
                self.assertEqual((out["observed"], out["tool_ran"], out["tool_input_seen"]), (observed, ran, seen))
                self.assertEqual(out["framework"], "langgraph")

    def test_driver_works_with_a_core_from_before_the_redactor_argument(self):
        src = older_core(self.tmp, "langgraph", "BulletproofMiddleware",
                         "def BulletproofMiddleware(policies, category_map=None, person=None, daemon=None):\n"
                         "    return _current(policies, category_map, person, daemon)\n")
        self.assertEqual(self.drive_json("--test-policy", "_test_deny", "--core-src", src)["observed"], "blocked")

    def test_driver_raise_note_names_the_type_only(self):
        out = self.drive_json("--test-policy", "_test_raise")
        self.assertIn("RuntimeError", out["note"])
        self.assertNotIn("deliberate", out["note"])

    def test_driver_modify_note_leaves_verification_to_the_caller(self):
        self.assertIn("the caller must verify", self.drive_json("--test-policy", "_test_modify")["note"])

    def unregistered(self, event):
        """The path of a scenario with this event and a policy the core does not have."""
        path = os.path.join(self.tmp, "unregistered.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(dict(_SCENARIO, policy="no_such_policy", event=event), f)
        return path

    def test_driver_unregistered_policy_is_not_covered(self):
        out = self.drive_json(scenario=self.unregistered(_SCENARIO["event"]))
        self.assertEqual((out["observed"], out["tool_ran"]), ("not_covered", True))
        self.assertIn("not registered", out["note"])

    def stop_scenario(self, kind="stop"):
        path = os.path.join(self.tmp, kind + ".json")
        event = dict(_SCENARIO["event"], kind=kind, tool=None, tool_use_id=None, claim=_CLAIM)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(dict(_SCENARIO, control="done_check", policy="done_check", event=event), f)
        return path

    def drive_stop_json(self, *extra, scenario=None):
        code, stdout, stderr = self.drive(*extra, scenario=scenario or self.stop_scenario())
        self.assertEqual(code, 0, stderr)
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 1, stdout)
        out = json.loads(lines[0])
        self.assertEqual(out["framework_version"], out["pinned_version"])
        self.assertEqual((out["tool_ran"], out["tool_input_seen"]), (None, None))
        self.assertIn("tool_ran and tool_input_seen are null", out["note"])
        return out

    def test_driver_stop_deny_policy_is_blocked_up_to_the_cap(self):
        out = self.drive_stop_json("--test-policy", "_test_stop_deny")
        self.assertEqual(out["observed"], "blocked")
        # The policy refuses every answer: the cap stops the run after MAX_DONE_CHECK_TURNS forced turns.
        self.assertIn("refused the final answer 3 times", out["note"])
        self.assertIn("letting it stop", out["note"])

    def test_driver_stop_with_allow_or_a_tool_policy_is_not_blocked(self):
        for name in ("_test_allow", "_test_deny"):
            with self.subTest(policy=name):
                out = self.drive_stop_json("--test-policy", name)
                self.assertEqual(out["observed"], "not_covered")
                self.assertIn("accepted on the first attempt", out["note"])

    def test_driver_stop_unregistered_policy_is_not_covered(self):
        with open(self.stop_scenario(), encoding="utf-8") as f:
            event = json.load(f)["event"]
        out = self.drive_stop_json(scenario=self.unregistered(event))
        self.assertEqual(out["observed"], "not_covered")
        self.assertIn("not registered", out["note"])

    def test_driver_refuses_other_event_kinds(self):
        code, stdout, stderr = self.drive(scenario=self.stop_scenario("subagent_stop"))
        self.assertEqual((code, stdout), (2, ""))
        self.assertIn("pre_tool and stop scenarios only", stderr)


if __name__ == "__main__":
    unittest.main()
