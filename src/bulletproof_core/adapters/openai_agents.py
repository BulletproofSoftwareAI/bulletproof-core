"""OpenAI Agents SDK adapter: core policies as a tool input guardrail.

Two halves:

- Translation, stdlib only: ``tool_call_to_core_event`` turns one tool call
  into a ``CoreEvent``; ``evaluate`` runs the policies on it; ``render`` maps
  the verdict to a guardrail behaviour; ``find_uncovered`` lists what a
  guardrail cannot see.
- Glue: ``protect`` attaches one ``ToolInputGuardrail`` to every tool the
  SDK runs guardrails for. It imports the SDK when called, never at import,
  so this module imports without the SDK installed.

What the SDK allows (probed at openai-agents 0.26.2,
``conformance/drivers/OPENAI_AGENTS_PROBE.md``): a tool input guardrail can
allow, ``reject_content(message)`` (the tool does not run and the model gets
the message as the tool output) or raise. It cannot rewrite the arguments, and
it runs only for ``FunctionTool`` and local MCP server tools. So:

- deny: ``reject_content`` with the reason (``blocked``);
- ask: ``reject_content`` starting ``approval required`` (``warned``); there
  is no in-run approval here, so the call does not run;
- modify: ``reject_content`` plus a note (``blocked``). ``input_modify`` is
  unavailable on this framework, and a modify is never silently allowed.

``protect`` refuses an agent with a tool the guardrail does not cover
(``UncoveredTools``), unless ``allow_uncovered=True``, in which case it names
them on stderr once.

``protect`` also installs ``AgentHooks`` on the agent that re-check, at every
agent start, before every model call and before every tool body, that nothing
was added or swapped since (``protection_problems``, over the tools
``agent.get_all_tools`` resolves). A tool, handoff or MCP server added after
``protect`` halts the run with ``UnprotectedChange``. That check fails CLOSED
on purpose: a changed setup is not a policy error, and letting it run would
run an unguarded tool. The guardrail repeats the check on every guarded call
and refuses that call (``reject_content``, ``CHANGED_MESSAGE``) when it fails,
which also catches replaced ``agent.hooks``. A ``SandboxAgent`` is refused
outright: the SDK runs its tools on a separate execution agent the hooks never see.

Failure handling, for a tool call (``decide_tool_call``):

- Translation (the call to a ``CoreEvent``, and the policy context) fails
  closed: a call that cannot be translated is not run. It gets
  ``reject_content`` ``bulletproof: tool call could not be checked
  (<ExcType>)`` and one line on stderr.
- The policies run through the core's ``decide``
  (``bulletproof_core.decide``), whose module docstring defines the one
  fail-open boundary shared by every adapter:
  Only an exception raised by calling a validated policy's evaluate fails open (that policy counts as allow); everything else refuses.
  So a malformed policy (one ``policies.validate_policy`` rejects), a result
  that is not a genuine ``Verdict``, or a verdict that cannot be combined
  refuses the call. A refusal gets ``reject_content``
  ``bulletproof: <reason>``, for example ``bulletproof: verdict could not be
  applied (TypeError)``; ``decide``'s notes go to stderr.
- Rendering fails closed too (``verdict could not be applied``). Only a
  verdict whose decision ``is Decision.ALLOW`` runs the call. Deny, ask,
  modify (which this framework cannot apply) and a continue on its own are
  refused. A reason or policy name whose ``str()`` fails falls back to the
  decision name (or "a policy"), so a deny is still worded as a deny.

Every stderr line names the exception type, never its message, and no
traceback reaches the model.
"""

import inspect
import json
import sys

from .. import __version__
from ..decide import _propagates, decide
from ..events import CoreEvent, EventKind, SchemaError, ToolCategory, ToolRef, _replace, _require_str
from ..person import resolve_person
from ..verdict import Decision
from ._host import HostSettings, check_input_map, map_input, refuse_with_daemon

FRAMEWORK = "openai_agents"
ADAPTER_VERSION = __version__
PINNED_VERSION = "0.26.2"

GUARDRAIL_NAME = "bulletproof_core"
APPROVAL_REQUIRED = "approval required"
BUILD_COMMAND = "python3 tools/envs.py build openai_agents"

# The members of agents.tool.Tool at 0.26.2 that have no tool_input_guardrails
# field (OPENAI_AGENTS_PROBE.md, Q5). ``find_uncovered`` does not rely on this
# list: anything that is not a plain FunctionTool is uncovered, so a class
# added in a later release is refused too.
UNCOVERED_TOOL_CLASSES = (
    "FileSearchTool",
    "WebSearchTool",
    "ComputerTool",
    "HostedMCPTool",
    "CustomTool",
    "ShellTool",
    "ApplyPatchTool",
    "LocalShellTool",
    "ImageGenerationTool",
    "CodeInterpreterTool",
    "ToolSearchTool",
    "ProgrammaticToolCallingTool",
)

MODIFY_NOTE = (
    "input_modify is unavailable on openai_agents (a tool input guardrail cannot rewrite "
    "arguments), so the modify verdict was rejected: the tool did not run"
)
ASK_NOTE = "no in-run approval: the ask verdict was rejected with 'approval required'"
CHANGED_MESSAGE = "bulletproof: agent changed after protect()"
UNAPPLIED_NOTE = "a %r verdict cannot be applied to a tool call, so it was refused: the tool did not run"
UNCHECKED_NOTE = "the tool call could not be checked, so it was refused: the tool did not run"
UNAPPLIED_FAILURE_NOTE = "the verdicts could not be applied, so the call was refused: the tool did not run"
THREAT_MODEL = (
    "Guards the model's tool calls and catches setup changes made after protect(). It does not "
    "defend against code in the same process that deliberately tampers with the guardrail or hooks."
)


class UncoveredTools(Exception):
    """The agent has tools no tool input guardrail can see; ``names`` lists them."""

    def __init__(self, names):
        self.names = list(names)
        Exception.__init__(
            self,
            "these tools are not covered by tool input guardrails: %s "
            "(pass allow_uncovered=True to run them unprotected)" % ", ".join(self.names),
        )


class UnprotectedChange(Exception):
    """The agent changed after ``protect()``; ``names`` lists what is not guarded.

    Raised from the agent's hooks, so the run halts before the model is
    called: fail closed, deliberately.
    """

    def __init__(self, names):
        self.names = list(names)
        Exception.__init__(
            self,
            "the agent changed after protect(): %s not guarded; call protect() again on the "
            "final agent (run halted: fail closed)" % ", ".join(self.names),
        )


def _log(message):
    try:
        sys.stderr.write("bulletproof-core openai_agents: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def normalise_category_map(category_map):
    """``{tool name: ToolCategory}`` from names to categories or their values; raise ``SchemaError``."""
    if category_map is None:
        return {}
    if not isinstance(category_map, dict):
        raise SchemaError("category_map must be a dict")
    out = {}
    for name, category in category_map.items():
        _require_str(name, "category_map key")
        if isinstance(category, ToolCategory):
            out[name] = category
            continue
        try:
            out[name] = ToolCategory(category)
        except ValueError:
            raise SchemaError("category_map[%r] has unknown category %r" % (name, category)) from None
    return out


def tool_call_to_core_event(tool_name, arguments_json, *, session_id, category_map, person=None,
                            input_map=None, kind=EventKind.PRE_TOOL, result=None):
    """Translate one tool call into a ``pre_tool`` ``CoreEvent``.

    ``arguments_json`` is the call's JSON arguments string as the model sent
    it; an empty string is an empty object. The category comes from
    ``category_map`` (names to ``ToolCategory`` or its value), else ``other``.
    Raises ``SchemaError`` when the name is not a string, the arguments are
    not a JSON object, or the map holds an unknown category. ``input_map`` puts
    the tool's arguments under the names the policies read (``_host.map_input``).
    ``kind`` and ``result`` make the ``post_tool`` event of the same call.
    """
    name = _require_str(tool_name, "tool_name")
    _require_str(arguments_json, "arguments_json")
    try:
        tool_input = json.loads(arguments_json) if arguments_json.strip() else {}
    except (ValueError, RecursionError):
        raise SchemaError("tool arguments are not valid JSON") from None
    if not isinstance(tool_input, dict):
        raise SchemaError("tool arguments must be a JSON object")
    category = normalise_category_map(category_map).get(name, ToolCategory.OTHER)
    tool_input = map_input(tool_input, (input_map or {}).get(name))
    return CoreEvent(
        kind=kind,
        session_id=_require_str(session_id, "session_id"),
        framework=FRAMEWORK,
        adapter_version=ADAPTER_VERSION,
        tool=ToolRef(name=name, category=category, input=tool_input),
        result=result,
        person=person,
    )


def _text(value, fallback):
    """``value`` as text, or ``fallback`` when it is empty or its ``str()`` fails.

    Any failure counts, a custom ``BaseException`` included; only the
    exceptions the core's ``decide`` lets propagate are re-raised.
    """
    try:
        text = value if isinstance(value, str) else str(value)
    except BaseException as exc:
        if _propagates(exc):
            raise
        return fallback
    return text or fallback


def render(verdict):
    """Map a verdict to ``(behavior, message, observed, note)``.

    ``behavior`` is ``allow`` or ``reject_content``; ``message`` is what the
    model gets instead of the tool output; ``observed`` is the conformance
    value (``blocked``, ``warned`` or ``not_covered``).

    ``verdict`` is the genuine verdict the core's ``decide`` returned. Only a
    decision that ``is Decision.ALLOW`` runs the tool. A ``continue`` (no
    meaning for a tool call) or an unrecognised decision cannot be applied, so
    it is refused (``reject_content``, ``blocked``). The reason and policy name
    are turned into text defensively (``_text``).
    """
    decision = verdict.decision
    name = decision.value if isinstance(decision, Decision) else _text(decision, "unrecognised")
    who = _text(getattr(verdict, "policy", None), "a policy")
    if decision is Decision.DENY:
        reason = _text(verdict.reason, name)
        return "reject_content", "blocked by %s: %s" % (who, reason), "blocked", None
    if decision is Decision.ASK:
        reason = _text(verdict.reason, "the call needs the user's approval")
        return "reject_content", "%s (%s): %s" % (APPROVAL_REQUIRED, who, reason), "warned", ASK_NOTE
    if decision is Decision.MODIFY:
        message = ("blocked by %s: it would rewrite this call, which this framework cannot do, "
                   "so the call was not run" % who)
        return "reject_content", message, "blocked", MODIFY_NOTE
    if decision is Decision.ALLOW:
        return "allow", None, "not_covered", None
    message = ("blocked by %s: a %r verdict cannot be applied to a tool call, so the call was not run"
               % (who, name))
    return "reject_content", message, "blocked", UNAPPLIED_NOTE % (name,)


def _label(obj):
    return getattr(obj, "name", None) or getattr(obj, "agent_name", None) or type(obj).__name__


def _is_sandbox_agent(agent):
    return any(cls.__name__ == "SandboxAgent" for cls in type(agent).__mro__)


def _uncovered_items(agent, function_tool_cls, tools=None):
    """``(name, object)`` for each item ``find_uncovered`` names, in its order.

    ``tools`` is the resolved tool list (``agent.get_all_tools``); without it, ``agent.tools``.
    """
    items = []
    if _is_sandbox_agent(agent):
        items.append(("sandbox_agent:%s" % _label(agent), agent))
    agent_tools = []
    for tool in (getattr(agent, "tools", None) if tools is None else tools) or ():
        if isinstance(tool, function_tool_cls):
            if getattr(tool, "_is_agent_tool", False):
                agent_tools.append(("as_tool:%s" % _label(tool), tool))
            continue
        items.append(("%s:%s" % (type(tool).__name__, _label(tool)), tool))
    items.extend(agent_tools)
    for handoff in getattr(agent, "handoffs", None) or ():
        items.append(("handoff:%s" % _label(handoff), handoff))
    for server in getattr(agent, "mcp_servers", None) or ():
        if not hasattr(server, "tool_input_guardrails"):
            items.append(("mcp_server:%s" % _label(server), server))
    for capability in getattr(agent, "capabilities", None) or ():
        items.append(("sandbox_capability:%s" % type(capability).__name__, capability))
    return items


def find_uncovered(agent, function_tool_cls):
    """Names of everything on ``agent`` that runs without a tool input guardrail.

    Covered: a ``function_tool_cls`` instance that is not ``Agent.as_tool()``,
    and an MCP server with a ``tool_input_guardrails`` attribute. Uncovered,
    in this order: any other tool (``<Class>:<name>``), ``as_tool:<name>``
    (its guardrail sees the call into the sub-agent, not the sub-agent's own
    tool calls), ``handoff:<name>``, ``mcp_server:<name>`` and
    ``sandbox_capability:<Class>`` (a sandbox agent's capabilities add tools at
    run time). A ``SandboxAgent`` itself comes first, as ``sandbox_agent:<name>``.
    """
    return [name for name, _ in _uncovered_items(agent, function_tool_cls)]


def _carries(guardrails, guardrail, guardrail_function):
    return any(
        g is guardrail
        and (guardrail_function is None or getattr(g, "guardrail_function", None) is guardrail_function)
        for g in guardrails or ()
    )


def protection_problems(agent, guardrail, function_tool_cls, allowed=(), *,
                        guardrail_function=None, tools=None, hooks=None):
    """Names of what on ``agent`` is not under ``guardrail``; empty when all of it is.

    ``tools`` is the resolved tool list (``await agent.get_all_tools(ctx)``,
    which also holds MCP tools and whatever a subclass adds); without it,
    ``agent.tools``. Uncovered items (as ``find_uncovered`` names them) come
    first, except those in ``allowed`` (accepted by ``allow_uncovered`` at
    ``protect`` time), matched by identity. Then ``unguarded:<name>`` for
    each covered tool and ``unguarded_mcp_server:<name>`` for each MCP server
    whose ``tool_input_guardrails`` does not hold this very ``guardrail``
    object, with ``guardrail_function`` (when given) still its function: a
    guardrail with the same name, one from another ``protect`` call, or ours
    with its function swapped does not count. Last, ``hooks_replaced`` when
    ``hooks`` is given and ``agent.hooks`` is not that object.
    """
    tool_list = (getattr(agent, "tools", None) if tools is None else tools) or ()
    names = [name for name, obj in _uncovered_items(agent, function_tool_cls, tool_list)
             if not any(obj is a for a in allowed)]
    for tool in tool_list:
        if isinstance(tool, function_tool_cls) and not getattr(tool, "_is_agent_tool", False):
            if not _carries(getattr(tool, "tool_input_guardrails", None), guardrail, guardrail_function):
                names.append("unguarded:%s" % _label(tool))
    for server in getattr(agent, "mcp_servers", None) or ():
        if hasattr(server, "tool_input_guardrails") and not _carries(
                server.tool_input_guardrails, guardrail, guardrail_function):
            names.append("unguarded_mcp_server:%s" % _label(server))
    if hooks is not None and getattr(agent, "hooks", None) is not hooks:
        names.append("hooks_replaced")
    return names


def tool_problems(tool, guardrail, function_tool_cls, allowed=(), *, guardrail_function=None):
    """Why the exact ``tool`` the SDK is about to run is not under ``guardrail``; empty when it is.

    ``on_tool_start`` checks the tool object it is handed, not only a fresh
    listing: with dynamic discovery (an MCP server whose list changes) the
    tool picked may no longer be listed by the time the hooks look. The tool
    passes when it is one of ``allowed`` (by identity), or when it is a
    covered ``FunctionTool`` whose ``tool_input_guardrails`` holds this very
    ``guardrail`` with ``guardrail_function`` still its function.
    """
    if any(tool is a for a in allowed):
        return []
    if not isinstance(tool, function_tool_cls) or getattr(tool, "_is_agent_tool", False):
        return ["uncovered_tool:%s" % _label(tool)]
    if not _carries(getattr(tool, "tool_input_guardrails", None), guardrail, guardrail_function):
        return ["unguarded_tool:%s" % _label(tool)]
    return []


def session_id_from(tool_context):
    """The run's ``run_config.group_id`` when the caller set one as a string, else ``""``."""
    group_id = getattr(getattr(tool_context, "run_config", None), "group_id", None)
    return group_id if isinstance(group_id, str) else ""


def _resolve_policies(names):
    from ..policies import get_policy

    if isinstance(names, (str, bytes)) or not isinstance(names, (list, tuple)):
        raise TypeError("policies must be a list of policy names")
    if not names:  # a guardrail with no policies would protect nothing while looking like it does
        raise ValueError("protect() needs at least one policy name")
    return [get_policy(name) for name in names]


def _policy_context(settings=None):
    return (settings or HostSettings()).context()


def _event_of(tool_context, category_map, person, input_map, **post):
    """The ``CoreEvent`` of the call ``tool_context`` describes; ``post`` makes it a ``post_tool`` one."""
    event = tool_call_to_core_event(
        tool_context.tool_name, tool_context.tool_arguments,
        session_id=session_id_from(tool_context), category_map=category_map,
        person=person, input_map=input_map, **post
    )
    call_id = getattr(tool_context, "tool_call_id", None)
    return _replace(event, tool_use_id=call_id) if isinstance(call_id, str) else event


def _refusal(message, decision, policy, observed, note):
    return "reject_content", message, {"adapter": FRAMEWORK, "decision": decision, "policy": policy,
                                       "observed": observed, "note": note}


def decide_tool_call(tool_context, policy_objects, category_map, person=None, daemon=None,
                     settings=None, input_map=None):
    """Decide one tool call: ``(behavior, message, info)``; never raises.

    1. Translation fails closed: ``tool_name``, ``tool_arguments``,
       ``tool_call_id`` and ``run_config.group_id`` become a ``CoreEvent``
       (``tool_call_to_core_event``, the core's ``_replace``), and the policy
       context is built. Any failure refuses the call: ``bulletproof: tool
       call could not be checked (<ExcType>)``.
    2. The core's ``decide`` runs the policies (its module docstring is the
       fail-open boundary). Its notes go to stderr; its refusal refuses the
       call: ``bulletproof: <reason>``.
    3. ``render`` fails closed: ``bulletproof: verdict could not be applied (<ExcType>)``.

    ``behavior`` is ``allow`` only when the verdict's decision ``is
    Decision.ALLOW``. ``info`` holds ``adapter``, ``decision``, ``policy``,
    ``observed`` and ``note``. ``person`` is the ``Person`` the event carries. With ``daemon`` (a
    ``daemon_client.DaemonClient``) step 2 runs there, with the policies the client names.
    ``settings`` (``_host.HostSettings``) and ``input_map`` are ``protect``'s.
    """
    try:
        event = _event_of(tool_context, category_map, person, input_map)
        ctx = _policy_context(settings) if daemon is None else None
    except (Exception, SystemExit) as exc:
        kind = type(exc).__name__
        _log("tool call could not be checked: %s (refused)" % kind)
        return _refusal("bulletproof: tool call could not be checked (%s)" % kind, "deny", "",
                        "blocked", UNCHECKED_NOTE)

    outcome = decide(event, policy_objects, ctx) if daemon is None else daemon.decide(event)
    for note in outcome.notes:
        _log(note)
    if outcome.refused is not None:
        return _refusal("bulletproof: %s" % outcome.refused, "deny", "", "blocked", UNAPPLIED_FAILURE_NOTE)

    verdict = outcome.verdict
    try:
        behavior, message, observed, note = render(verdict)
        decision = verdict.decision.value
        policy = _text(verdict.policy, "")
        if behavior == "allow" and verdict.decision is not Decision.ALLOW:
            raise TypeError("an allow that is not Decision.ALLOW")
    except BaseException as exc:
        if _propagates(exc):
            raise
        kind = type(exc).__name__
        _log("verdict could not be applied: %s (refused)" % kind)
        return _refusal("bulletproof: verdict could not be applied (%s)" % kind, "deny", "",
                        "blocked", UNAPPLIED_FAILURE_NOTE)
    return behavior, message, {"adapter": FRAMEWORK, "decision": decision, "policy": policy,
                               "observed": observed, "note": note}


def _acts_after_tools(policy_objects):
    """Whether a policy may act on ``post_tool`` events; an unreadable ``kinds`` counts as yes."""
    for policy in policy_objects:
        try:
            if EventKind.POST_TOOL in policy.kinds:
                return True
        except BaseException as exc:
            if _propagates(exc):
                raise
            return True
    return False


def after_tool_call(tool_context, result, policy_objects, category_map, person=None, daemon=None,
                    settings=None, input_map=None):
    """Show the ``post_tool`` policies a call that ran; never raises, and changes nothing.

    The tool has run, so any verdict but allow is one line on stderr. The SDK gives a
    tool's failure as its output text, so a failed call is shown here too.
    """
    try:
        event = _event_of(tool_context, category_map, person, input_map, kind=EventKind.POST_TOOL,
                          result=result if isinstance(result, str) else None)
        outcome = (decide(event, policy_objects, _policy_context(settings)) if daemon is None
                   else daemon.decide(event))
        for note in outcome.notes:
            _log(note)
        if outcome.refused is not None:
            _log("%s (after the tool ran; nothing was blocked)" % outcome.refused)
        elif outcome.verdict.decision is not Decision.ALLOW:
            _log("%s after the tool ran, so nothing was blocked: %s" % (
                _text(outcome.verdict.policy, "a policy"), _text(outcome.verdict.reason, "no reason given")))
    except BaseException as exc:
        if _propagates(exc):
            raise
        _log("post_tool check raised %s (passing)" % type(exc).__name__)


async def _maybe_await(value):
    if inspect.isawaitable(value):
        await value


_CHECKED_HOOKS = ("on_start", "on_llm_start", "on_tool_start", "on_tool_end")


def _protection_hooks(agent_hooks_cls, inner, check, after_tool=None):
    """An ``AgentHooks`` that runs ``inner``'s callbacks, then ``await check(context, agent)``.

    The check runs on agent start, before each model call and before each
    tool body (``on_tool_start``, which also passes the exact tool about to
    run: ``check(context, agent, tool)``, and runs it before ``inner``'s
    callback). ``on_tool_end`` awaits ``after_tool(context, tool, result)``, when given,
    before ``inner``'s callback. Every other callback is passed to ``inner``.
    """

    class BulletproofProtectionHooks(agent_hooks_cls):
        _bulletproof_protection = True

        def __init__(self):
            self.inner = inner

        async def on_start(self, context, agent):
            if self.inner is not None:
                await _maybe_await(self.inner.on_start(context, agent))
            await check(context, agent)

        async def on_llm_start(self, context, agent, system_prompt, input_items):
            if self.inner is not None:
                await _maybe_await(self.inner.on_llm_start(context, agent, system_prompt, input_items))
            await check(context, agent)

        async def on_tool_start(self, context, agent, tool):
            # Ours first: the SDK has already run (or skipped) the tool's guardrails, so a
            # guardrail the caller's hook attaches now would not have run.
            await check(context, agent, tool)
            if self.inner is not None:
                await _maybe_await(self.inner.on_tool_start(context, agent, tool))

        async def on_tool_end(self, context, agent, tool, result):
            if after_tool is not None:
                await after_tool(context, tool, result)
            if self.inner is not None:
                await _maybe_await(self.inner.on_tool_end(context, agent, tool, result))

    def delegate(name):
        async def method(self, *args, **kwargs):
            if self.inner is not None:
                await _maybe_await(getattr(self.inner, name)(*args, **kwargs))

        method.__name__ = name
        return method

    for name in dir(agent_hooks_cls):
        if name.startswith("on_") and name not in _CHECKED_HOOKS \
                and callable(getattr(agent_hooks_cls, name)):
            setattr(BulletproofProtectionHooks, name, delegate(name))
    return BulletproofProtectionHooks()


def _with_guardrail(existing, guardrail):
    kept = [g for g in (existing or []) if getattr(g, "name", None) != GUARDRAIL_NAME]
    return kept + [guardrail]


def protect(agent, policies, *, category_map=None, allow_uncovered=False, person=None, daemon=None,
            redactor=None, state_dir=None, env=None, input_map=None):
    """Attach the named policies to ``agent`` as one tool input guardrail; return ``agent``.

    The guardrail goes on every covered ``FunctionTool`` in ``agent.tools``
    and on every MCP server in ``agent.mcp_servers`` (the SDK copies a
    server's guardrails onto each tool it lists). Calling ``protect`` again
    replaces the guardrail it added; other guardrails are kept. The tools and
    servers are changed in place, so an agent sharing them is protected too.

    Raises ``UncoveredTools`` (before changing anything) when ``find_uncovered``
    names anything, unless ``allow_uncovered`` is True; then those names go
    to stderr in one line. Raises ``KeyError`` for an unregistered policy,
    ``TypeError`` when ``policies`` is not a list, ``ValueError`` when it is
    empty (a guardrail with no policies would protect nothing while looking
    like it does), ``SchemaError`` for a bad
    ``category_map``, and ``ImportError`` when the SDK is not installed.

    It also sets ``agent.hooks`` to hooks that run the agent's previous hooks
    and then re-check the agent (``protection_problems`` over
    ``await agent.get_all_tools(context)``) at every agent start, before every
    model call and before every tool body (``on_tool_start``, which also
    checks the exact tool object about to run, ``tool_problems``). ``clone()``
    copies the hooks, so a clone is checked too. A tool, handoff, ``as_tool``
    tool or MCP server added after ``protect`` (``agent.tools.append``,
    ``clone(tools=...)``, ``handoffs.append``, a ``get_all_tools`` override),
    or our guardrail removed or its function swapped, halts the run with
    ``UnprotectedChange``; raised from ``on_tool_start``, the SDK wraps it in
    ``agents.exceptions.UserError`` (its ``__cause__``). This check fails
    CLOSED, deliberately: it guards the setup, not a policy decision. Items
    accepted by ``allow_uncovered`` are remembered by identity; a new uncovered
    item is still refused. A ``SandboxAgent`` is refused even with
    ``allow_uncovered``.

    The guardrail runs the same check on every guarded call, plus whether
    ``agent.hooks`` is still ours, and refuses that call with
    ``reject_content(CHANGED_MESSAGE)`` when it fails; it raises nothing mid-call.

    Threat model: guards the model's tool calls and catches setup changes
    made after protect(). It does not defend against code in the same process
    that deliberately tampers with the guardrail or hooks (``THREAT_MODEL``).

    Apply ``protect`` to the final agent object, and call it again after any
    change: it is idempotent (the hooks are wrapped once, and the guardrail is
    replaced, not stacked). Replacing ``agent.hooks`` or ``clone(hooks=...)``
    removes the hooks' check: guarded tools then refuse every call, but a tool
    added without our guardrail runs unchecked, so protection is void.

    The session id given to policies is the run's ``run_config.group_id``
    when the caller set one, else empty: the SDK gives a tool guardrail no
    other session. ``tool_use_id`` is the SDK's tool call id.

    ``person`` is the id of the person behind the runs, one per protected agent; agents
    for different people need their own tool objects, because the guardrail sits on the
    tool. It is resolved once here (``person.resolve_person``: this setting, else
    ``BULLETPROOF_PERSON``, else unknown). It never changes a verdict, and one that
    cannot be used is noted on stderr and recorded as unknown.

    ``daemon`` (optional) is the socket of a ``bulletproof_core.daemon``: the named policies then
    run there, and the daemon must run each of them (docs/daemon.md). A daemon that cannot be
    reached or does not answer refuses the call. Raises ``ValueError`` for an empty path. The
    daemon is not contacted before the first call.

    ``state_dir`` is an absolute directory for the policies that keep state
    (``session_collision_guard``, ``approval_gate``). ``env`` holds policy settings such as
    ``SESSION_COLLISION_ENFORCE``; the process's own environment is not read. ``redactor`` is the
    absolute path of ``secret_output_guard``'s redactor: a tool input guardrail cannot rewrite
    a call, so a risky command is refused with or without it. These three are ``ValueError``
    with ``daemon``, which has its own.

    ``input_map`` says which argument of a tool holds a field the policies read, for example
    ``{"run": {"command": "cmd"}}``. A policy does not see a command, path or text held under
    another name, so map every tool whose arguments differ from ``command``, ``file_path`` and
    ``content``.

    When a policy acts on ``post_tool`` events, ``on_tool_end`` shows it each call that ran
    (``after_tool_call``). Nothing is blocked there.
    """
    try:
        from agents import AgentHooks, FunctionTool, ToolGuardrailFunctionOutput, ToolInputGuardrail
    except ImportError as exc:
        raise ImportError(
            "protect() needs the OpenAI Agents SDK (openai-agents==%s); for the pinned test "
            "environment run: %s (%s)" % (PINNED_VERSION, BUILD_COMMAND, type(exc).__name__)
        ) from None

    policy_objects = _resolve_policies(policies)
    refuse_with_daemon(daemon, redactor=redactor, state_dir=state_dir, env=env)
    settings, fields = HostSettings(redactor, state_dir, env), check_input_map(input_map)
    client = None
    if daemon is not None:
        from ..daemon_client import DaemonClient
        from .claude_code_hook import ancestry

        client = DaemonClient(daemon, policies, ancestry)
    cmap = normalise_category_map(category_map)
    uncovered_items = _uncovered_items(agent, FunctionTool)
    uncovered = [name for name, _ in uncovered_items]
    if _is_sandbox_agent(agent):
        raise UncoveredTools(uncovered)  # outright: allow_uncovered does not apply
    if uncovered and not allow_uncovered:
        raise UncoveredTools(uncovered)
    allowed = [obj for _, obj in uncovered_items]
    if uncovered:
        _log("allow_uncovered=True: these tools run without the guardrail: %s" % ", ".join(uncovered))

    who, person_note = resolve_person(person)
    if person_note:
        _log(person_note)

    state = {}  # the guardrail and hooks this call installs, filled in below

    async def problems_for(running_agent, context):
        if running_agent is None:
            return ["agent unknown"]
        get_all_tools = getattr(running_agent, "get_all_tools", None)
        tools = await get_all_tools(context) if context is not None and callable(get_all_tools) else None
        return protection_problems(
            running_agent, state["guardrail"], FunctionTool, allowed,
            guardrail_function=bulletproof_core_guardrail, tools=tools, hooks=state.get("hooks"),
        )

    async def bulletproof_core_guardrail(data):
        try:
            problems = await problems_for(getattr(data, "agent", None), data.context)
        except (Exception, SystemExit) as exc:  # fail closed, like translation
            problems = ["protection check raised %s" % type(exc).__name__]
        if problems:
            _log("agent changed after protect(): %s (call refused)" % ", ".join(problems))
            return ToolGuardrailFunctionOutput.reject_content(CHANGED_MESSAGE, output_info={
                "adapter": FRAMEWORK, "decision": "deny", "policy": "", "observed": "blocked",
                "note": "unprotected change: %s" % ", ".join(problems)})
        if client is None:
            behavior, message, info = decide_tool_call(data.context, policy_objects, cmap, who,
                                                       settings=settings, input_map=fields)
        else:  # waits for the daemon, so not on the event loop
            import asyncio

            behavior, message, info = await asyncio.to_thread(
                decide_tool_call, data.context, policy_objects, cmap, who, client, None, fields)
        if behavior == "allow":
            return ToolGuardrailFunctionOutput.allow(output_info=info)
        return ToolGuardrailFunctionOutput.reject_content(message, output_info=info)

    guardrail = ToolInputGuardrail(guardrail_function=bulletproof_core_guardrail, name=GUARDRAIL_NAME)
    state["guardrail"] = guardrail
    for tool in getattr(agent, "tools", None) or ():
        if isinstance(tool, FunctionTool) and not getattr(tool, "_is_agent_tool", False):
            tool.tool_input_guardrails = _with_guardrail(tool.tool_input_guardrails, guardrail)
    for server in getattr(agent, "mcp_servers", None) or ():
        if hasattr(server, "tool_input_guardrails"):
            server.tool_input_guardrails = _with_guardrail(server.tool_input_guardrails, guardrail)

    async def check(context, running_agent, tool=None):
        try:
            problems = []
            if tool is not None:  # on_tool_start: the exact tool the SDK is about to run
                problems = tool_problems(tool, state["guardrail"], FunctionTool, allowed,
                                         guardrail_function=bulletproof_core_guardrail)
            problems += await problems_for(running_agent, context)
        except Exception as exc:  # fail closed: an unreadable agent is not a protected one
            problems = ["protection check raised %s" % type(exc).__name__]
        if problems:
            raise UnprotectedChange(problems)

    async def after_tool(context, tool, result):
        if not isinstance(tool, FunctionTool) or getattr(tool, "_is_agent_tool", False):
            return
        args = (context, result, policy_objects, cmap, who, client, settings, fields)
        if client is None:
            after_tool_call(*args)
        else:  # waits for the daemon, so not on the event loop
            import asyncio

            await asyncio.to_thread(after_tool_call, *args)

    inner = getattr(agent, "hooks", None)
    if getattr(inner, "_bulletproof_protection", False):
        inner = inner.inner  # re-protect: wrap the original hooks once, never nest
    agent.hooks = state["hooks"] = _protection_hooks(
        AgentHooks, inner, check, after_tool if _acts_after_tools(policy_objects) else None)
    from ..project_file import report

    for line in report(FRAMEWORK, policies, env or {} if daemon is None else None):
        _log(line)
    return agent
