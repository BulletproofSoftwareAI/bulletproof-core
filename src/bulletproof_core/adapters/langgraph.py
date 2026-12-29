"""LangGraph adapter: pure translation, plus a LangChain agent middleware built on demand.

The translation half is stdlib only:

- ``tool_call_to_core_event`` turns a LangChain tool call (``{"name", "args",
  "id"}``) into a ``pre_tool`` ``CoreEvent``;
- ``tool_records`` and ``stop_event`` build the ``stop`` event a done check
  sees, with the run's tool calls as evidence;
- ``verdict_to_action`` and ``stop_verdict_message`` say what the middleware
  does with a ``Verdict``.

The policies run through the core's ``decide`` (``bulletproof_core.decide``),
which every adapter shares.

What a policy needs besides the call comes from the application, through keyword
settings of ``BulletproofMiddleware``: ``redactor``, ``state_dir``, ``env`` and
``input_map``. Without them the policies that need them do less: ``secret_output_guard``
refuses instead of redacting, ``session_collision_guard`` allows everything, and a
tool whose command argument is not called ``command`` is not read (docs/policies.md).

The glue half is ``BulletproofMiddleware(policies, category_map=None)``. It
imports LangChain inside the call, so importing this module never needs
LangChain. It returns an ``AgentMiddleware`` for ``create_agent(...,
middleware=[...])`` with these hooks:

- ``wrap_tool_call`` and ``awrap_tool_call``: every tool call the agent's tool
  node runs goes through the policies first. Deny skips the tool and returns
  a ``ToolMessage`` with ``status="error"`` carrying the reason. Ask also
  skips it, with a message saying approval is needed: LangGraph's own
  interrupt and human-in-the-loop path is not used in R1. Modify runs the tool
  with the rewritten arguments, through ``request.override(tool_call=...)``.
  Allow runs it unchanged. A skipped call's ``ToolMessage.artifact`` is
  ``{"bulletproof": {"decision", "policy"}}``.
  When a policy acts on ``post_tool`` events, it sees the call again once the tool
  has returned without an error. The tool has run, so nothing is blocked there: any
  verdict but allow is one line on stderr.
- ``after_model``, when a policy acts on ``stop`` events: when the model
  answers without a tool call (the agent is about to finish), the policies
  see a ``stop`` event whose ``claim`` is the answer's text. Any verdict but
  allow (deny, ask, continue or modify), or a refusal from the core's ``decide`` (a malformed policy or a
  verdict that cannot be applied, the stricter outcome), adds a user message
  with the reason and jumps back to the model, at
  most ``MAX_DONE_CHECK_TURNS`` (3) times per user message per thread. The
  next answer after that is returned as final, with only one line on stderr
  saying so; nothing marks it as unchecked.

What it does not cover: a tool that runs outside ``create_agent``'s tool node
(graph code that calls a tool directly, or a tool calling another tool), and
provider built-in tools passed to ``create_agent`` as dicts, which the provider
runs and which never reach the tool node. A middleware listed after this one
in ``middleware=[...]`` sits inside it and can rewrite the call after the
check, so this middleware must be listed last.

Scope: guards the model's tool calls and catches setup changes made after
``BulletproofMiddleware()``. It does not defend against code in the same
process that deliberately tampers with the guardrail or hooks.

Failure handling, for a tool call:

- Translation (the call to a ``CoreEvent``) fails closed: a call that cannot
  be translated is not run. It gets an error ``ToolMessage`` ``bulletproof:
  tool call could not be checked (<ExcType>)`` and one line on stderr. JSON
  arguments from a provider always translate, at any depth and with shared or
  cyclic containers; what does not is a non-JSON value that code (a custom
  model or another middleware) put in the call and the core cannot copy, such
  as a lock, or non-JSON containers nested past the recursion limit.
- The policies run through the core's ``decide``, whose module docstring
  (``bulletproof_core.decide``) defines the one fail-open boundary shared by
  every adapter:
  Only an exception raised by calling a validated policy's evaluate fails open (that policy counts as allow); everything else refuses.
  So a malformed policy (one ``policies.validate_policy`` rejects), a result
  that is not a genuine ``Verdict`` (a plain string such as ``"allow"`` included), or
  a verdict that cannot be combined refuses the call with ``bulletproof:
  <reason>``, for example ``bulletproof: verdict could not be applied
  (TypeError)``. ``decide``'s notes go to stderr.
- Only a verdict whose decision ``is Decision.ALLOW`` runs the call as asked.
  Modify runs it with the rewritten arguments. A modify whose
  ``updated_input`` is missing or not a dict is refused by ``decide``
  (``bulletproof: verdict could not be applied (TypeError)``); a rewrite that
  ``request.override`` rejects is refused with ``bulletproof: rewrite could
  not be applied (<ExcType>)``. A
  continue on its own (no meaning on a tool call) is refused with
  ``bulletproof: verdict could not be applied (<ExcType>)``. Each writes one
  line on stderr. A reason or policy name whose ``str()`` fails falls back to
  the decision name.
- A verdict's ``enforcement`` is ignored: an advisory deny or ask still
  refuses the call, which is stricter than advisory.
- Once the call is refused (deny, ask, untranslatable or a verdict that
  cannot be applied), nothing calls the
  tool. A call without an id gets a synthetic one (``bulletproof-skip-<hex>``)
  in its refusal; if the refusal message still cannot be built,
  ``RefusalFailed`` is raised and the tool does not run.

On the done check, a refusal from ``decide`` forces another turn (it counts
toward the cap, so it cannot loop), while a failure in the adapter's own code
fails open: the agent stops as it would have. Every
stderr line names the exception type, never its message, and nothing reaches
the model or the tool output. ``KeyboardInterrupt``, ``GeneratorExit`` and
``asyncio.CancelledError`` always propagate; every other ``BaseException`` is
handled as above, like the Claude Code hook. Unknown policy names, an empty
policy list or a bad ``category_map`` raise ``ValueError`` at construction,
before any run.

``person=`` names the person behind the runs (``person.resolve_person``: this
setting, else ``BULLETPROOF_PERSON``, else unknown), resolved once at construction.

``daemon=`` (optional) is the socket of a ``bulletproof_core.daemon``, which then decides instead of
this process and records each decision (docs/daemon.md). A daemon that cannot be reached or does
not answer refuses, like every other refusal from ``decide``.
"""

import asyncio
import sys
import threading
import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .. import __version__
from ..events import CoreEvent, EventKind, Person, SchemaError, ToolCategory, ToolRecord, ToolRef
from ..events import _copy_json, _require_dict, _require_str, cap_evidence
from ..decide import decide
from ..person import resolve_person
from ..policies import get_policy
from ..verdict import Decision, Verdict
from ._host import HostSettings, check_input_map, map_input, refuse_with_daemon, unmap_input

FRAMEWORK = "langgraph"
ADAPTER_VERSION = __version__

MAX_DONE_CHECK_TURNS = 3
DONE_CHECK_ID_PREFIX = "bulletproof-done-check-"
SKIP_ID_PREFIX = "bulletproof-skip-"
ARTIFACT_KEY = "bulletproof"
UNCHECKED = "unchecked"
UNAPPLIED = "unapplied"

_NOTE_PREFIX = "bulletproof-core langgraph: "

# Never handled: these end the run or the task, as their raiser means them to.
_PROPAGATE = (KeyboardInterrupt, GeneratorExit, asyncio.CancelledError)


class RefusalFailed(RuntimeError):
    """A tool call was refused, but its refusal message could not be built; the tool did not run."""


def _note(message: str) -> None:
    try:
        sys.stderr.write(_NOTE_PREFIX + message + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def category_for(name: str, category_map: Optional[Dict[str, Any]]) -> ToolCategory:
    """The category ``category_map`` gives tool ``name``, or ``other``.

    Values may be ``ToolCategory`` members or their string values; an unknown
    value raises ``SchemaError``.
    """
    if not category_map or name not in category_map:
        return ToolCategory.OTHER
    value = category_map[name]
    if isinstance(value, ToolCategory):
        return value
    try:
        return ToolCategory(value)
    except ValueError:
        raise SchemaError("category_map[%r] has unknown category %r" % (name, value)) from None


def _lenient_id(v: Any) -> Optional[str]:
    if isinstance(v, str):
        return v
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    return None


def session_id_from_config(config: Any) -> str:
    """The LangGraph ``thread_id`` from a runnable config, as a string, or ``""``."""
    if not isinstance(config, dict):
        return ""
    configurable = config.get("configurable")
    if not isinstance(configurable, dict):
        return ""
    return _lenient_id(configurable.get("thread_id")) or ""


def tool_call_to_core_event(tool_call: dict, *, session_id: str, category_map: Optional[dict],
                            person: Optional[Person] = None, input_map: Optional[dict] = None,
                            kind: EventKind = EventKind.PRE_TOOL, result: Any = None) -> CoreEvent:
    """Translate a LangChain tool call into a ``pre_tool`` ``CoreEvent``.

    ``tool_call`` needs a string ``name`` and an object ``args``; ``id`` is
    lenient (an int becomes its string, anything else None). Other keys are
    ignored. Malformed input raises ``SchemaError``. ``input_map`` puts the tool's
    arguments under the names the policies read (``_host.map_input``). ``kind`` and
    ``result`` make the ``post_tool`` event of the same call.
    """
    if not isinstance(tool_call, dict):
        raise SchemaError("tool_call must be an object")
    if "name" not in tool_call:
        raise SchemaError("tool_call is missing keys: name")
    name = _require_str(tool_call["name"], "tool_call.name")
    args = map_input(_require_dict(tool_call.get("args"), "tool_call.args"), (input_map or {}).get(name))
    return CoreEvent(
        kind=kind,
        session_id=session_id,
        framework=FRAMEWORK,
        adapter_version=ADAPTER_VERSION,
        tool_use_id=_lenient_id(tool_call.get("id")),
        tool=ToolRef(name=name, category=category_for(name, category_map), input=_copy_json(args)),
        result=result,
        person=person,
    )


def message_text(content: Any) -> str:
    """The text of a LangChain message ``content``: a string, or the text of its blocks."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            parts.append(block["text"])
    return "\n".join(parts)


def _evidence_input(args: dict, fields: Optional[dict]) -> dict:
    """``map_input`` for a call already made: one it cannot map (it was refused) stays as it was."""
    try:
        return map_input(args, fields)
    except ValueError:
        return args


def tool_records(history: Iterable[dict], category_map: Optional[dict],
                 input_map: Optional[dict] = None) -> Tuple[ToolRecord, ...]:
    """Evidence records from ``{"name", "args", "output"}`` dicts, oldest first.

    ``seq`` counts from 1. LangGraph tool results carry no exit status or
    timestamp, so ``exit_status`` is None and ``ts`` is ``""``. The evidence
    caps (``cap_evidence``) apply.
    """
    records = []
    for seq, item in enumerate(history, 1):
        name = _require_str(item.get("name"), "history.name")
        records.append(
            ToolRecord(
                seq=seq,
                category=category_for(name, category_map),
                name=name,
                input=_copy_json(_evidence_input(_require_dict(item.get("args"), "history.args"),
                                                 (input_map or {}).get(name))),
                output=_require_str(item.get("output"), "history.output"),
                exit_status=None,
                ts="",
            )
        )
    return cap_evidence(records)


def stop_event(claim: str, *, session_id: str, evidence: Sequence[ToolRecord] = (),
               person: Optional[Person] = None) -> CoreEvent:
    """The ``stop`` event for a final answer ``claim``, with the run's tool calls as evidence."""
    return CoreEvent(
        kind=EventKind.STOP,
        session_id=session_id,
        framework=FRAMEWORK,
        adapter_version=ADAPTER_VERSION,
        claim=_require_str(claim, "claim"),
        evidence=tuple(evidence),
        person=person,
    )


def _text(value: Any, fallback: str) -> str:
    """``value`` as text: a string as is, anything else through ``str()``.

    ``fallback`` when ``value`` is None or empty, or when ``str()`` fails.
    """
    try:
        if value is None:
            return fallback
        text = value if isinstance(value, str) else str(value)
        return text if isinstance(text, str) and text else fallback
    except _PROPAGATE:
        raise
    except BaseException:
        return fallback


def decision_name(decision: Any) -> str:
    """The name of a verdict's decision: a ``Decision``'s value, or the text of anything else."""
    if isinstance(decision, Decision):
        return decision.value
    return _text(decision, "unrecognised")


def _reason(verdict: Verdict) -> str:
    """The verdict's reason as text; ``no reason given`` when empty, the decision name if it has no text."""
    try:
        reason = verdict.reason
        if reason is None or (isinstance(reason, str) and not reason):
            return "no reason given"
    except _PROPAGATE:
        raise
    except BaseException:
        return decision_name(getattr(verdict, "decision", None))
    return _text(reason, decision_name(verdict.decision))


def _by(verdict: Verdict) -> str:
    policy = _text(getattr(verdict, "policy", None), "")
    return "Bulletproof (policy %s)" % (policy,) if policy else "Bulletproof"


def verdict_to_action(verdict: Verdict) -> Tuple[str, Optional[dict], Optional[str]]:
    """``(action, replacement_args, message)`` for a tool call's verdict.

    - allow: ``("run", None, None)``, the tool runs unchanged.
    - modify: ``("run", updated_input, None)``, the tool runs with a copy of
      the rewritten arguments.
    - deny: ``("skip", None, message)``, the tool does not run; the message
      says it was blocked and gives the reason.
    - ask: ``("skip", None, message)``; the message says approval is needed.

    The reason and policy name are turned into text defensively, so a reason
    whose ``str()`` fails falls back to the decision name. Raises
    ``ValueError`` for a modify without ``updated_input``, for continue, which
    has no meaning for a tool call, and for an unrecognised decision.
    """
    decision = verdict.decision
    if decision is Decision.ALLOW:
        return "run", None, None
    if decision is Decision.MODIFY:
        if verdict.updated_input is None:
            raise ValueError("a modify verdict needs updated_input")
        return "run", _copy_json(verdict.updated_input), None
    if decision is Decision.DENY:
        return "skip", None, "%s blocked this tool call: %s" % (_by(verdict), _reason(verdict))
    if decision is Decision.ASK:
        return "skip", None, (
            "%s needs the user's approval for this tool call, and this agent cannot ask for it, "
            "so the call was not run: %s" % (_by(verdict), _reason(verdict))
        )
    raise ValueError("the LangGraph adapter does not act on %r verdicts for tool calls" % (decision_name(decision),))


def stop_verdict_message(verdict: Verdict) -> Optional[str]:
    """The message that sends the agent back to work, or None to let it stop.

    Only allow lets it stop; every other decision sends it back. LangGraph has
    no interactive ask here, and a modify has no meaning on a final answer.
    """
    if verdict.decision is Decision.ALLOW:
        return None
    return "%s does not accept that the task is done: %s" % (_by(verdict), _reason(verdict))


def _ancestry() -> List[Tuple[int, str]]:
    from .claude_code_hook import ancestry

    return ancestry()


def _acts_on(policies: Iterable[Any], kind: EventKind) -> bool:
    """Whether a policy may act on ``kind`` events; a ``kinds`` that cannot be read counts as yes.

    Such a policy is malformed, so the core's ``decide`` refuses the event.
    """
    for policy in policies:
        try:
            if kind in policy.kinds:
                return True
        except _PROPAGATE:
            raise
        except BaseException:
            return True
    return False


def _resolve(policies: Any) -> List[Any]:
    if isinstance(policies, str) or not isinstance(policies, (list, tuple)):
        raise ValueError("policies must be a list of policy names")
    if not policies:
        raise ValueError("BulletproofMiddleware needs at least one policy name")
    resolved = []
    for name in policies:
        try:
            resolved.append(get_policy(name))
        except KeyError:
            raise ValueError("unknown policy %r" % (name,)) from None
    return resolved


def _check_category_map(category_map: Any) -> Dict[str, Any]:
    if category_map is None:
        return {}
    if not isinstance(category_map, dict):
        raise ValueError("category_map must be a dict of tool name to category")
    for name in category_map:
        try:
            category_for(name, category_map)
        except SchemaError as exc:
            raise ValueError(str(exc)) from None
    return dict(category_map)


_MIDDLEWARE_CLASS = None


def _middleware_class():
    """Build the ``AgentMiddleware`` subclass once; LangChain is imported here only."""
    global _MIDDLEWARE_CLASS
    if _MIDDLEWARE_CLASS is not None:
        return _MIDDLEWARE_CLASS
    try:
        from langchain.agents.middleware import AgentMiddleware, hook_config
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
    except ImportError as exc:
        raise ImportError(
            "BulletproofMiddleware needs LangChain 1.x (the langchain and langgraph packages): %s" % exc
        ) from None

    def _session_id() -> str:
        try:
            from langgraph.config import get_config

            return session_id_from_config(get_config())
        except Exception:
            return ""

    class BulletproofAgentMiddleware(AgentMiddleware):
        """Runs bulletproof-core policies on tool calls and, for stop policies, on final answers."""

        _daemon = None  # a daemon_client.DaemonClient, set by BulletproofMiddleware(daemon=...)

        _input_map = {}  # set by BulletproofMiddleware(input_map=...)

        def __init__(self, policies, category_map, person):
            super().__init__()
            self._policies = policies
            self._category_map = category_map
            self._person = person
            self._ctx = HostSettings().context()  # replaced by BulletproofMiddleware's settings
            self._post_lock = threading.RLock()  # tools of one turn run in threads and share the state

        def _outcome(self, event):
            if self._daemon is not None:
                return self._daemon.decide(event)
            return decide(event, self._policies, self._ctx)

        # Tool calls -------------------------------------------------------

        def _refusal(self, call, content, decision, policy):
            """The error ``ToolMessage`` for a refused call; raises ``RefusalFailed``, never returns None.

            A call without a usable id gets a synthetic ``bulletproof-skip-<hex>`` id.
            """
            try:
                call_id = call.get("id") if isinstance(call, dict) else None
                if not isinstance(call_id, str) or not call_id:
                    call_id = SKIP_ID_PREFIX + uuid.uuid4().hex
                name = call.get("name") if isinstance(call, dict) else None
                return ToolMessage(
                    content=content,
                    tool_call_id=call_id,
                    name=name if isinstance(name, str) else None,
                    status="error",
                    artifact={ARTIFACT_KEY: {"decision": decision, "policy": policy}},
                )
            except _PROPAGATE:
                raise
            except BaseException as exc:
                raise RefusalFailed(
                    "bulletproof: the tool call was refused (%s) but its refusal message could not be "
                    "built (%s); the tool was not run" % (decision, type(exc).__name__)
                ) from None

        def _decide(self, request):
            """``("skip", ToolMessage)`` or ``("run", request)``, stage by stage.

            Translation fails closed; the core's ``decide`` runs the policies
            and its refusal refuses the call. Only a verdict whose decision ``is
            Decision.ALLOW`` runs the call as asked; a failure applying any other
            decision refuses the call, and a refusal never runs the tool (if it
            cannot be built, ``RefusalFailed`` propagates).
            """
            call = getattr(request, "tool_call", None)
            try:
                session = session_id_from_config(getattr(request.runtime, "config", None))
                event = tool_call_to_core_event(call, session_id=session, category_map=self._category_map,
                                                person=self._person, input_map=self._input_map)
            except _PROPAGATE:
                raise
            except BaseException as exc:
                kind = type(exc).__name__
                _note("tool call could not be checked: %s (refused)" % kind)
                return "skip", self._refusal(
                    call, "bulletproof: tool call could not be checked (%s)" % kind, UNCHECKED, ""
                )

            outcome = self._outcome(event)
            for note in outcome.notes:
                _note(note)
            if outcome.refused is not None:
                return "skip", self._refusal(call, "bulletproof: %s" % outcome.refused, UNAPPLIED, "")

            verdict = outcome.verdict
            try:
                decision = verdict.decision
                if decision is Decision.ALLOW:
                    return "run", request
                action, args, message = verdict_to_action(verdict)
                if action == "run":
                    if args is None:
                        raise ValueError("a %s verdict asked to run the call unchanged" % decision_name(decision))
                    args = unmap_input(args, self._input_map.get(call["name"]))
                    return "run", request.override(tool_call=dict(call, args=args))
            except _PROPAGATE:
                raise
            except BaseException as exc:
                return self._refuse_unapplied(call, verdict, exc)
            return "skip", self._refusal(
                call, message, decision_name(decision), _text(getattr(verdict, "policy", None), "")
            )

        def _refuse_unapplied(self, call, verdict, exc):
            """Refuse a call whose non-allow verdict could not be applied."""
            kind = type(exc).__name__
            try:
                modify = verdict is not None and verdict.decision is Decision.MODIFY
            except _PROPAGATE:
                raise
            except BaseException:
                modify = False
            what = "rewrite" if modify else "verdict"
            _note("%s could not be applied: %s (refused)" % (what, kind))
            policy = _text(getattr(verdict, "policy", None), "") if verdict is not None else ""
            return "skip", self._refusal(
                call, "bulletproof: %s could not be applied (%s)" % (what, kind), UNAPPLIED, policy
            )

        def _after_tool(self, request, message):
            """Show the ``post_tool`` policies a call that ran. Nothing here changes its result."""
            try:
                if getattr(message, "status", None) == "error":
                    return
                event = tool_call_to_core_event(
                    request.tool_call, session_id=session_id_from_config(getattr(request.runtime, "config", None)),
                    category_map=self._category_map, person=self._person, input_map=self._input_map,
                    kind=EventKind.POST_TOOL,
                    result=message_text(message.content) if isinstance(message, ToolMessage) else None,
                )
                with self._post_lock:
                    outcome = self._outcome(event)
                for note in outcome.notes:
                    _note(note)
                if outcome.refused is not None:
                    _note("%s (after the tool ran; nothing was blocked)" % outcome.refused)
                elif outcome.verdict.decision is not Decision.ALLOW:
                    _note("%s after the tool ran, so nothing was blocked: %s"
                          % (_by(outcome.verdict), _reason(outcome.verdict)))
            except _PROPAGATE:
                raise
            except BaseException as exc:
                _note("post_tool check raised %s (passing)" % type(exc).__name__)

        def wrap_tool_call(self, request, handler):
            action, value = self._decide(request)
            if action == "skip":
                return value
            result = handler(value)
            if _acts_on(self._policies, EventKind.POST_TOOL):
                self._after_tool(value, result)
            return result

        async def awrap_tool_call(self, request, handler):
            if self._daemon is None:
                action, value = self._decide(request)
            else:  # waits for the daemon, so not on the event loop
                action, value = await asyncio.to_thread(self._decide, request)
            if action == "skip":
                return value
            result = await handler(value)
            if _acts_on(self._policies, EventKind.POST_TOOL):
                if self._daemon is None:
                    self._after_tool(value, result)
                else:
                    await asyncio.to_thread(self._after_tool, value, result)
            return result

        # Final answers ----------------------------------------------------

        def _done_check(self, state):
            messages = list(state["messages"])
            if not messages:
                return None
            last = messages[-1]
            if not isinstance(last, AIMessage) or last.tool_calls:
                return None
            start = 0
            forced = 0
            for i, m in enumerate(messages):
                if isinstance(m, HumanMessage):
                    if str(m.id or "").startswith(DONE_CHECK_ID_PREFIX):
                        forced += 1
                    else:
                        start, forced = i + 1, 0
            calls = {}
            history = []
            for m in messages[start:]:
                if isinstance(m, AIMessage):
                    for call in m.tool_calls:
                        calls[call.get("id")] = call
                elif isinstance(m, ToolMessage) and m.tool_call_id in calls:
                    call = calls[m.tool_call_id]
                    history.append(
                        {"name": call["name"], "args": call["args"], "output": message_text(m.content)}
                    )
            event = stop_event(
                message_text(last.content),
                session_id=_session_id(),
                evidence=tool_records(history, self._category_map, self._input_map),
                person=self._person,
            )
            outcome = self._outcome(event)
            for note in outcome.notes:
                _note(note)
            if outcome.refused is not None:
                # The stricter outcome: another turn, within the same cap as a deny.
                message = "Bulletproof could not check that the task is done (%s), so it does not accept it yet" % (
                    outcome.refused,
                )
            else:
                message = stop_verdict_message(outcome.verdict)
            if message is None:
                return None
            if forced >= MAX_DONE_CHECK_TURNS:
                _note("done check sent the agent back %d times already; letting it stop" % forced)
                return None
            return {
                "messages": [HumanMessage(content=message, id=DONE_CHECK_ID_PREFIX + uuid.uuid4().hex)],
                "jump_to": "model",
            }

        def _done_check_or_pass(self, state):
            try:
                if not _acts_on(self._policies, EventKind.STOP):
                    return None
                return self._done_check(state)
            except _PROPAGATE:
                raise
            except BaseException as exc:
                _note("done check raised %s (passing)" % type(exc).__name__)
                return None

        @hook_config(can_jump_to=["model"])
        def after_model(self, state, runtime):
            return self._done_check_or_pass(state)

        @hook_config(can_jump_to=["model"])
        async def aafter_model(self, state, runtime):
            if self._daemon is None:
                return self._done_check_or_pass(state)
            return await asyncio.to_thread(self._done_check_or_pass, state)

    _MIDDLEWARE_CLASS = BulletproofAgentMiddleware
    return _MIDDLEWARE_CLASS


def BulletproofMiddleware(policies: List[str], category_map: Optional[dict] = None,
                          person: Optional[str] = None, daemon: Optional[str] = None, *,
                          redactor: Optional[str] = None, state_dir: Optional[str] = None,
                          env: Optional[Dict[str, str]] = None, input_map: Optional[dict] = None):
    """An ``AgentMiddleware`` that runs the named policies; pass it to ``create_agent``.

    List it last in ``middleware=[...]``: a middleware listed after it sits
    inside it and can rewrite the tool call after the check.

    Guards the model's tool calls and catches setup changes made after
    BulletproofMiddleware(). It does not defend against code in the same process
    that deliberately tampers with the guardrail or hooks. A verdict's
    ``enforcement`` is ignored: an advisory deny still blocks, which is stricter.

    ``category_map`` maps tool names to ``ToolCategory`` values (or their
    strings); unmapped tools are ``other``. Raises ``ImportError`` when
    LangChain is not installed, and ``ValueError`` for an empty or unknown
    policy name or a bad ``category_map``.

    ``person`` is the id of the person behind the runs, one per middleware: an
    application serving several people builds one middleware for each. It never
    changes a verdict, and one that cannot be used is noted on stderr and recorded
    as unknown (``person.resolve_person``).

    ``daemon`` is the path of a running daemon's socket: the named policies then run there, and
    the daemon must run each of them. Raises ``ValueError`` for an empty path. The daemon is
    not contacted before the first event.

    ``redactor`` is the absolute path of the script ``secret_output_guard`` pipes a risky
    command's output through; without one such a command is refused. ``state_dir`` is an
    absolute directory for the policies that keep state (``session_collision_guard``,
    ``approval_gate``). ``env`` holds policy settings such as ``SESSION_COLLISION_ENFORCE``;
    the process's own environment is not read. These three are ``ValueError`` with ``daemon``,
    which has its own.

    ``input_map`` says which argument of a tool holds a field the policies read, for example
    ``{"run": {"command": "cmd"}}``. A policy does not see a command, path or text held under
    another name, so map every tool whose arguments differ from ``command``, ``file_path`` and
    ``content``.
    """
    cls = _middleware_class()
    resolved, categories = _resolve(policies), _check_category_map(category_map)
    refuse_with_daemon(daemon, redactor=redactor, state_dir=state_dir, env=env)
    settings, fields = HostSettings(redactor, state_dir, env), check_input_map(input_map)
    who, note = resolve_person(person)
    if note:
        _note(note)
    middleware = cls(resolved, categories, who)
    if any(value is not None for value in (redactor, state_dir, env)):
        middleware._ctx = settings.context()
    if fields:
        middleware._input_map = fields
    if daemon is not None:
        from ..daemon_client import DaemonClient

        middleware._daemon = DaemonClient(daemon, policies, _ancestry)
    from ..project_file import report

    for line in report(FRAMEWORK, policies, env or {} if daemon is None else None):
        _note(line)
    return middleware
