"""Conformance driver for the OpenAI Agents SDK: run the scenario's tool call through a real agent.

It runs in the interpreter ``drive.py`` runs in, which must have the SDK
(``envs.python_for("openai_agents")``; build it with
``python3 tools/envs.py build openai_agents``). Without it, ``run`` raises,
which ``drive.py`` reports as a harness error.

The scenario's ``pre_tool`` event becomes one ``FunctionTool`` with the
event's tool name, guarded by ``protect(agent, [policy_name])``. An
``agents.testing.ScriptedModel`` calls it once with the event's tool input,
then answers "done". No network, no key, tracing off.

- ``tool_ran`` and ``tool_input_seen`` are observed: whether the tool body
  ran, and the input it ran with (null when it did not run).
- ``observed`` comes from the adapter's guardrail result: ``blocked`` (deny,
  and modify, which this framework cannot apply and the adapter rejects),
  ``warned`` (ask, rejected with "approval required") or ``not_covered``
  (the tool ran). ``modified`` never occurs: ``input_modify`` is unavailable here.
- An event other than ``pre_tool`` is ``not_covered``: this adapter has no
  stop or prompt hook (``done_check`` and ``context_inject`` are unavailable).
- A policy that is not registered is ``not_covered`` with a note; the agent is not run.

A test policy (``conformance.test_policies``) runs only when ``drive.py``
passes ``test_policy=True``; the driver then registers them in this process.
A test policy name without ``test_policy`` is refused.
"""

import asyncio
import contextlib
import io
import json
import os
import sys

from bulletproof_core.events import CoreEvent, EventKind, SchemaError
from bulletproof_core.policies import get_policy

FRAMEWORK = "openai_agents"
PINNED_VERSION = "0.26.2"

SCRIPTED_NOTE = "ScriptedModel driver: the SDK ran the tool call in process; tool_ran is observed"


class DriverError(Exception):
    """The agent could not be run or its result not read."""


def _check_policy(policy_name, test_policy):
    from conformance import test_policies

    if test_policy:
        if policy_name not in test_policies.NAMES:
            raise DriverError("test_policy is set but %r is not a test policy" % policy_name)
        test_policies.register()
    elif policy_name in test_policies.NAMES or policy_name.startswith("_test_"):
        raise DriverError("scenario names a test policy %r without test_policy" % policy_name)


def _result(version, observed, notes, tool_ran, tool_input_seen):
    return {
        "framework": FRAMEWORK,
        "framework_version": version,
        "pinned_version": PINNED_VERSION,
        "observed": observed,
        "note": "; ".join(notes) if notes else None,
        "tool_ran": tool_ran,
        "tool_input_seen": tool_input_seen,
    }


def _run_agent(event, policy_name, redactor=None):
    """Run one guarded tool call; return ``(ran_inputs, guardrail_info, stderr_text)``."""
    from agents import Agent, FunctionTool, Runner, set_tracing_disabled
    from agents.testing import ScriptedModel, assistant_message, function_call

    from bulletproof_core.adapters import openai_agents as oa

    set_tracing_disabled(True)
    ran = []

    async def invoke(ctx, arguments):
        ran.append(json.loads(arguments) if arguments else {})
        return "ran"

    tool = FunctionTool(
        name=event.tool.name,
        description="conformance tool",
        params_json_schema={"type": "object", "additionalProperties": True},
        on_invoke_tool=invoke,
        strict_json_schema=False,
    )
    model = ScriptedModel([
        [function_call(event.tool.name, event.tool.input, call_id=event.tool_use_id or "call-1")],
        [assistant_message("done")],
    ])
    agent = Agent(name="conformance", model=model, tools=[tool])
    settings = {"redactor": redactor} if redactor else {}  # an older core does not know the argument
    oa.protect(agent, [policy_name], category_map={event.tool.name: event.tool.category}, **settings)

    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        result = asyncio.run(Runner.run(agent, "run the tool"))
    sys.stderr.write(err.getvalue())
    infos = [r.output.output_info for r in result.tool_input_guardrail_results
             if r.guardrail.get_name() == oa.GUARDRAIL_NAME]
    return ran, (infos[-1] if infos else None), err.getvalue()


def run(scenario, policy_name, *, test_policy, redactor=None):
    os.environ["OPENAI_AGENTS_DISABLE_TRACING"] = "1"
    os.environ.pop("OPENAI_API_KEY", None)
    try:
        from agents.version import __version__ as version
    except ImportError:
        raise DriverError(
            "the OpenAI Agents SDK is not importable; run drive.py under the pinned env "
            "(python3 tools/envs.py build openai_agents)"
        ) from None
    try:
        event = CoreEvent.from_dict(scenario["event"])
    except SchemaError as e:
        raise DriverError("the scenario event is not a CoreEvent: %s" % e) from None
    _check_policy(policy_name, test_policy)

    if event.kind != EventKind.PRE_TOOL or event.tool is None:
        return _result(version, "not_covered", [
            "only pre_tool events reach a tool input guardrail; this adapter has no hook for "
            "%s events (done_check, context_inject and subagent_check are unavailable)" % event.kind.value,
        ], None, None)
    try:
        get_policy(policy_name)
    except KeyError:
        return _result(version, "not_covered", [
            "policy %r is not registered in the core, so nothing guards the call; the agent was not run"
            % policy_name,
        ], None, None)

    ran, info, stderr_text = _run_agent(event, policy_name, redactor)
    notes = []
    if ran:
        observed = "not_covered"
        seen = ran[-1]
    else:
        if info is None or info.get("observed") not in ("blocked", "warned"):
            raise DriverError("the tool did not run but the adapter's guardrail did not reject it")
        observed = info["observed"]
        seen = None
    if info is not None and info.get("note"):
        notes.append(info["note"])
    lines = stderr_text.strip().splitlines()
    if lines:
        notes.append("adapter stderr: " + lines[-1])
    notes.append(SCRIPTED_NOTE)
    return _result(version, observed, notes, bool(ran), seen)
