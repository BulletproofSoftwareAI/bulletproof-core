"""Conformance driver for LangGraph: run the scenario's tool call through a real agent.

``run`` starts the pinned environment's interpreter (``tools/envs.py``'s
``python_for("langgraph")``) as a ``python -I -c`` child. The child builds a
``create_agent`` agent around a scripted fake chat model and a stub tool that
has the scenario tool's name and records the arguments it is called with. The
model asks for that one tool call with the scenario's input, then answers
"done". ``BulletproofMiddleware([policy])`` guards the agent. No network is
used and no API key exists.

What the child observes, and this driver classifies (``classify``):

- the stub was not called, and the skipped ``ToolMessage`` carries the
  adapter's deny artifact: ``blocked``; its ask artifact: ``warned``;
- the stub was called with input that differs from the scenario's:
  ``modified``, with that input as ``tool_input_seen``. Whether it
  neutralises the flaw is not verified here; the caller must verify it;
- the stub was called with the scenario's input: ``not_covered``.

``tool_ran`` and ``tool_input_seen`` are observed, never inferred. A policy
the core has not registered is ``not_covered``: the middleware refuses
unknown names, so the agent runs without it and the note says so.

A ``stop`` scenario runs the same kind of agent with no tools. Every answer
of the scripted model is a final answer with no tool call whose text is the
scenario's ``claim``, so the middleware's done check (``after_model``) sees a
``stop`` event for each. The child counts the model's answers and the turns
the done check forced; ``classify_stop`` reads them:

- the first answer was refused and the agent was sent back to the model:
  ``blocked``. The note gives the number of forced turns;
- the first answer was accepted: ``not_covered``;
- ``warned`` is never reported: the adapter's done check has no warning path
  (``stop_verdict_message`` lets only allow stop; every other decision
  forces another turn).

The model has more answers than the adapter's cap (``MAX_DONE_CHECK_TURNS``)
allows, so a policy that refuses every answer shows the cap: more forced
turns than the cap is a ``DriverError``. There is no tool call, so
``tool_ran`` and ``tool_input_seen`` are null and the note says so.

Only ``pre_tool`` and ``stop`` scenarios are driven. ``framework_version`` is
read from the installed distributions in the child, in the same format as
``PINNED_VERSION``, so drift in any of the three packages warns.

A test policy (``conformance.test_policies``) is registered in the child only
when ``drive.py`` passes ``test_policy=True``; a test policy name without it
is refused.
"""

import importlib.util
import json
import os
import subprocess
import tempfile

from bulletproof_core.adapters.langgraph import MAX_DONE_CHECK_TURNS
from bulletproof_core.events import CoreEvent, EventKind, SchemaError

FRAMEWORK = "langgraph"
PINNED_VERSION = "langgraph==1.2.25 langchain==1.5.2 langchain-core==1.8.5"

CHILD_TIMEOUT_S = 120

MODIFY_NOTE = (
    "neutralisation not verified by the driver; the caller must verify, "
    "e.g. with the evals canary run"
)

STOP_NOTE = "stop scenario: there is no tool call, so tool_ran and tool_input_seen are null"

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

# Runs in the pinned environment: argv is root, src, policy, test_policy (0/1), result path, redactor or "".
_CHILD = r'''
import json, sys
root, src, policy_name, test_policy, out_path, redactor = sys.argv[1:7]
sys.path[:0] = [root, src]
from importlib import metadata

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool

from bulletproof_core.adapters import langgraph as lg
from bulletproof_core.events import CoreEvent

if test_policy == "1":
    from conformance import test_policies
    test_policies.register()

event = CoreEvent.from_dict(json.loads(sys.stdin.read())["event"])
calls = []


def _record(**kwargs):
    calls.append(kwargs)
    return "stub ran"


stub = StructuredTool.from_function(
    func=_record, name=event.tool.name, description="conformance stub; records its input",
    args_schema={"type": "object", "properties": {k: {} for k in event.tool.input}},
)


class Scripted(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


call_id = event.tool_use_id or "call_conformance"
model = Scripted(responses=[
    AIMessage(content="", tool_calls=[{"name": event.tool.name, "args": event.tool.input, "id": call_id}]),
    AIMessage(content="done"),
])
try:
    middleware = [lg.BulletproofMiddleware([policy_name], {event.tool.name: event.tool.category.value},
                                           **({"redactor": redactor} if redactor else {}))]
    registered = True
except ValueError:
    middleware, registered = [], False
out = create_agent(model=model, tools=[stub], middleware=middleware).invoke(
    {"messages": [HumanMessage("conformance run")]}
)
decision = None
for m in out["messages"]:
    if isinstance(m, ToolMessage) and m.tool_call_id == call_id and isinstance(m.artifact, dict):
        decision = (m.artifact.get(lg.ARTIFACT_KEY) or {}).get("decision")
version = " ".join(
    "%s==%s" % (d, metadata.version(d)) for d in ("langgraph", "langchain", "langchain-core")
)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"version": version, "calls": calls, "decision": decision, "registered": registered}, f)
'''


# Runs in the pinned environment for a stop scenario; same argv as _CHILD. The
# model gives one more answer than the done check's cap can refuse.
_STOP_CHILD = r"""
import json, sys
root, src, policy_name, test_policy, out_path, redactor = sys.argv[1:7]
sys.path[:0] = [root, src]
from importlib import metadata

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage

from bulletproof_core.adapters import langgraph as lg
from bulletproof_core.events import CoreEvent

if test_policy == "1":
    from conformance import test_policies
    test_policies.register()

event = CoreEvent.from_dict(json.loads(sys.stdin.read())["event"])
claim = event.claim or ""
answers = []


class Scripted(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        answers.append(len(messages))
        return super()._generate(messages, stop, run_manager, **kwargs)


# Distinct messages: a real model answers with a new message each turn.
model = Scripted(responses=[AIMessage(content=claim) for _ in range(lg.MAX_DONE_CHECK_TURNS + 2)])
try:
    middleware = [lg.BulletproofMiddleware([policy_name])]
    registered = True
except ValueError:
    middleware, registered = [], False
out = create_agent(model=model, tools=[], middleware=middleware).invoke(
    {"messages": [HumanMessage("conformance run")]}
)
forced = sum(
    1 for m in out["messages"]
    if isinstance(m, HumanMessage) and str(m.id or "").startswith(lg.DONE_CHECK_ID_PREFIX)
)
version = " ".join(
    "%s==%s" % (d, metadata.version(d)) for d in ("langgraph", "langchain", "langchain-core")
)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"version": version, "answers": len(answers), "forced": forced, "registered": registered}, f)
"""


class DriverError(Exception):
    """The agent could not be run, or what it did cannot be read."""


def classify(calls, decision, original_input, registered):
    """``(observed, tool_ran, tool_input_seen, note)`` from one agent run.

    ``calls`` lists the inputs the stub tool ran with; ``decision`` is the
    skipped ``ToolMessage``'s artifact decision, or None. An observation that
    cannot happen (no call and no decision, a call after a skip, two calls)
    raises ``DriverError``.
    """
    if len(calls) > 1:
        raise DriverError("the stub tool ran %d times for one tool call" % len(calls))
    if not calls:
        if decision == "deny":
            return "blocked", False, None, None
        if decision == "ask":
            return "warned", False, None, (
                "ask is a skip with an approval message; LangGraph's interrupt path is not used in R1"
            )
        raise DriverError("the tool did not run and the adapter recorded no deny or ask (%r)" % (decision,))
    if decision in ("deny", "ask"):
        raise DriverError("the tool ran although the adapter recorded %s" % decision)
    seen = calls[0]
    if not registered:
        return "not_covered", True, seen, (
            "the policy is not registered in the core, so the agent ran without the middleware"
        )
    if seen != original_input:
        return "modified", True, seen, MODIFY_NOTE
    return "not_covered", True, seen, None


def classify_stop(answers, forced, registered, cap=MAX_DONE_CHECK_TURNS):
    """``(observed, tool_ran, tool_input_seen, note)`` from one stop-scenario run.

    ``answers`` is how many final answers the model gave; ``forced`` how many
    turns the done check forced (its user messages); ``cap`` the adapter's
    ``MAX_DONE_CHECK_TURNS``. Each forced turn must bring exactly one more
    answer. An observation that cannot happen (no answer, answers that do not
    match the forced turns, forced turns without the middleware) raises
    ``DriverError``, and so do more forced turns than ``cap``.
    """
    if answers < 1 or answers != forced + 1:
        raise DriverError("the model answered %d times for %d forced turns" % (answers, forced))
    if forced > cap:
        raise DriverError("the done check forced %d turns, more than its cap of %d" % (forced, cap))
    if not registered:
        if forced:
            raise DriverError("%d turns were forced although the middleware did not run" % forced)
        return "not_covered", None, None, (
            "%s; the policy is not registered in the core, so the agent ran without the middleware" % STOP_NOTE
        )
    if forced == 0:
        return "not_covered", None, None, "%s; the final answer was accepted on the first attempt" % STOP_NOTE
    return "blocked", None, None, (
        "%s; the done check refused the final answer %d time%s and forced another turn each time (cap %d)"
        % (STOP_NOTE, forced, "" if forced == 1 else "s", cap)
    )


def _envs():
    path = os.path.join(_ROOT, "tools", "envs.py")
    spec = importlib.util.spec_from_file_location("bulletproof_core_tools_envs", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _python():
    envs = _envs()
    try:
        return envs.python_for("langgraph")
    except envs.EnvMissing as exc:
        raise DriverError(str(exc)) from None


def run(scenario, policy_name, *, test_policy, redactor=None):
    from conformance import test_policies

    try:
        event = CoreEvent.from_dict(scenario["event"])
    except SchemaError as exc:
        raise DriverError("the scenario event is not a CoreEvent: %s" % exc) from None
    stop = event.kind == EventKind.STOP
    if not stop and (event.kind != EventKind.PRE_TOOL or event.tool is None):
        raise DriverError("the LangGraph driver runs pre_tool and stop scenarios only, not %s" % event.kind.value)
    is_test_name = policy_name in test_policies.NAMES or policy_name.startswith("_test_")
    if test_policy and policy_name not in test_policies.NAMES:
        raise DriverError("test_policy is set but %r is not a test policy" % policy_name)
    if is_test_name and not test_policy:
        raise DriverError("scenario names a test policy %r without test_policy" % policy_name)

    child, stderr = _run_child(_STOP_CHILD if stop else _CHILD, event, policy_name, test_policy, redactor)
    if stop:
        observed, tool_ran, seen, note = classify_stop(child["answers"], child["forced"], child["registered"])
    else:
        observed, tool_ran, seen, note = classify(
            child["calls"], child["decision"], event.tool.input, child["registered"]
        )
    notes = [note] if note else []
    if stderr:
        notes.append("adapter stderr: " + stderr[-1])
    return {
        "framework": FRAMEWORK,
        "framework_version": child["version"],
        "pinned_version": PINNED_VERSION,
        "observed": observed,
        "note": "; ".join(notes) or None,
        "tool_ran": tool_ran,
        "tool_input_seen": seen,
    }


def _run_child(code, event, policy_name, test_policy, redactor=None):
    """Run ``code`` in the pinned environment; return its result object and its stderr lines."""
    import bulletproof_core

    src = os.path.dirname(os.path.dirname(os.path.realpath(bulletproof_core.__file__)))
    python = _python()
    with tempfile.TemporaryDirectory(prefix="bp-langgraph-driver-") as tmp:
        out_path = os.path.join(tmp, "result.json")
        argv = [python, "-I", "-c", code, _ROOT, src, policy_name, "1" if test_policy else "0", out_path,
                redactor or ""]
        try:
            proc = subprocess.run(
                argv,
                input=json.dumps({"event": event.to_dict()}).encode("utf-8"),
                capture_output=True,
                timeout=CHILD_TIMEOUT_S,
                cwd=tmp,
            )
        except subprocess.TimeoutExpired:
            raise DriverError("the LangGraph run did not finish within %d s" % CHILD_TIMEOUT_S) from None
        stderr = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        if proc.returncode != 0 or not os.path.isfile(out_path):
            raise DriverError(
                "the LangGraph run exited %d: %s" % (proc.returncode, stderr[-1] if stderr else "no stderr")
            )
        with open(out_path, encoding="utf-8") as f:
            return json.load(f), stderr
