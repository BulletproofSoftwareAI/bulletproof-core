"""decide: run the policies on one event and return one genuine verdict, or a refusal.

This is the one place the fail-open boundary is defined. Every framework
adapter that runs more than one policy on an event calls ``decide`` and acts on
its ``Outcome``; the adapters' docstrings and manifests point here. (The
Claude Code hook still runs one policy itself.)

The boundary: Only an exception raised by calling a validated policy's evaluate fails open (that policy counts as allow); everything else refuses. (A policy that declares fail_closed is the one exception: its raise refuses the call.)

Stages, in this order:

1. Validation, before any policy runs and outside any ``evaluate``. Each
   policy must pass ``policies.validate_policy``, the check ``register``
   runs: a readable, non-string ``kinds`` collection, and an ``evaluate``
   that ``inspect.signature`` reads and that binds ``(event, ctx)``. The
   result is cached per policy object and per ``evaluate`` function, so a
   validated policy costs one attribute lookup and a dictionary hit per call;
   only a plain function or a bound method of one is cached, and anything
   else (a ``functools.partial``, a callable object) is validated on every
   call. ``evaluate`` is looked up once per call and stage 2 calls that same
   callable. Any failure refuses the whole call: ``policy is malformed
   (<reason>)``. A policy whose ``kinds`` does not include the event's kind
   (asked on every call; if asking fails, the call is refused) is skipped. A
   policy list that cannot be iterated refuses the call: ``policies could not
   be read (<ExcType>)``; so does an event whose kind cannot be read
   (``event could not be read (<ExcType>)``).
2. Evaluate each applicable policy on its own copy of the event: the tool
   input, the result and each evidence record's input are copied per policy
   (``events._copy_json``), so a policy that changes them affects neither the
   other policies nor what runs. An exception raised by calling a validated
   policy's ``evaluate`` (any ``BaseException`` except ``KeyboardInterrupt``,
   ``GeneratorExit`` and ``asyncio.CancelledError``, which propagate, as does
   a ``BaseExceptionGroup`` holding any of them, on Python 3.11 and later,
   searched to a depth of 100 and never twice through the same group) fails
   open for that policy only: it counts as allow, and the others still
   decide. This is the only failure that fails open, and not for a policy that
   declares ``fail_closed = True`` (``policies.declares_fail_closed``): its
   exception refuses the whole call, ``fail-closed policy '<name>' raised
   (<ExcType>)``. One note names the
   policy (``<unnamed>`` when its name cannot be read or is not an exact non-empty str) and the exception type
   (``<exception>`` when even that cannot be read), never its message. A copy of
   the event that cannot be made refuses the whole call: ``event could not be
   copied (<ExcType>)``.
3. Validate each result. It must be a ``Verdict`` (or a subclass) whose fields
   can all be read, and whose decision is a ``Decision`` member by identity;
   a modify's ``updated_input`` must be a dict. Each field is read once into a snapshot, and only the snapshot (a plain
   ``Verdict``) is used from then on. Anything else refuses the whole call:
   a plain string such as ``"allow"``, None, any other object, a decision
   that is a string or a member of another enum, a modify whose
   ``updated_input`` is not a dict, or a field that cannot be read. The refusal is ``verdict could not be applied (<ExcType>)``.
4. ``combine(snapshots, kind=event.kind)``, so on a tool event a continue never
   outranks or cancels deny, ask or modify. If it raises, the call is refused:
   ``verdict could not be applied (<ExcType>)``. No applicable verdict gives
   ``ALLOW``.
5. The result is a genuine ``Verdict``. An adapter runs a tool only when its
   decision ``is Decision.ALLOW``. Rendering the verdict stays in each
   adapter, and a rendering failure must refuse the call there. What an
   adapter can do with modify differs by framework (its manifest says).

``Outcome.person`` is the event's person, read and checked before any policy runs. It
takes no part in the decision: one that cannot be read is left out, and nothing
else changes.

``decide`` never raises, except for the exceptions that propagate. It
writes nothing: the adapter prints ``Outcome.notes``.

Stdlib only, and cheap to import: no ``dataclasses``, runtime ``typing`` or
``subprocess``.
"""

from __future__ import annotations

import builtins
import sys
import types

from .events import _copy_json, _copy_person, _Frozen, _replace
from .policies import (_KINDS_TYPES, MalformedPolicy, _check_evaluate, _check_kinds,
                       declares_fail_closed, type_name)
from .verdict import _VERDICT_FIELDS, Decision, Verdict, combine

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Optional, Sequence, Tuple

    from .events import Person

UNNAMED = "<unnamed>"
_DECISIONS = tuple(Decision)


class Outcome(_Frozen):
    """What ``decide`` found: a genuine ``verdict``, or a ``refused`` reason; plus stderr ``notes``.

    Exactly one of ``verdict`` and ``refused`` is set. ``refused`` is a short
    reason such as ``verdict could not be applied (TypeError)``; ``notes`` is a
    tuple of lines for stderr, each naming an exception type only. ``person`` is
    the person behind the event, None when the event names none.
    """

    __slots__ = ("verdict", "refused", "notes", "person")
    __match_args__ = __slots__

    verdict: Optional[Verdict]
    refused: Optional[str]
    notes: Tuple[str, ...]
    person: Optional[Person]

    def __init__(self, verdict: Optional[Verdict] = None, refused: Optional[str] = None,
                 notes: Tuple[str, ...] = (), person: Optional[Person] = None) -> None:
        self._init(verdict, refused, tuple(notes), person)


_GROUP = getattr(builtins, "BaseExceptionGroup", None)  # Python 3.11+; None on 3.9 and 3.10
_GROUP_MEMBERS = _GROUP.__dict__["exceptions"] if _GROUP is not None else None
_MAX_GROUP_DEPTH = 100
_VALIDATED_LIMIT = 4096
_VALIDATED = {}  # id(policy) -> (policy, callable key): validate_policy accepted what that key calls


def _propagates(exc: BaseException) -> bool:
    """True for ``KeyboardInterrupt``, ``GeneratorExit`` and ``asyncio.CancelledError``.

    Also true, on Python 3.11+, for a ``BaseExceptionGroup`` holding any of
    them at any depth; any other group is handled like any other exception.
    ``asyncio`` is looked up, never imported: if it is not loaded, nothing can
    have raised its ``CancelledError``.
    """
    cancelled = getattr(sys.modules.get("asyncio"), "CancelledError", None)
    stop = (KeyboardInterrupt, GeneratorExit) + ((cancelled,) if isinstance(cancelled, type) else ())
    if issubclass(type(exc), stop):   # the real type: a ``__class__`` property never runs
        return True
    if _GROUP is None:
        return False
    pending = [(exc, 0)]
    seen = set()
    while pending:
        current, depth = pending.pop()
        if issubclass(type(current), stop):
            return True
        if not issubclass(type(current), _GROUP) or id(current) in seen or depth >= _MAX_GROUP_DEPTH:
            continue
        seen.add(id(current))
        try:
            # Through BaseExceptionGroup's own descriptor: a subclass's ``exceptions``
            # property never runs.
            members = tuple(_GROUP_MEMBERS.__get__(current))
        except Exception:
            continue  # a group whose members cannot be read is handled like any other exception
        pending.extend((member, depth + 1) for member in members)
    return False


def policy_name(policy: Any) -> str:
    """The policy's ``name`` as text, or ``<unnamed>`` when it cannot be read or is not a non-empty string."""
    try:
        name = policy.name
        if type(name) is str and name:   # an exact str: a subclass could run code when formatted
            return name
    except BaseException as exc:
        if _propagates(exc):
            raise
    return UNNAMED


def applies(policy: Any, kind: Any) -> bool:
    """Whether ``policy`` runs on events of ``kind``; raises when its ``kinds`` is malformed."""
    kinds = policy.kinds
    if not isinstance(kinds, _KINDS_TYPES):
        raise MalformedPolicy("kinds is %s, not a set, tuple or list" % type_name(kinds))
    return bool(kind in kinds)


def validated_evaluate(policy: Any) -> Any:
    """The policy's ``evaluate``, once ``validate_policy`` has accepted it; raises ``MalformedPolicy``.

    ``evaluate`` is looked up once per call. The checks are
    ``validate_policy``'s, cached per policy object and per what will
    actually be called (``_callable_key``), holding the objects so their ids
    cannot be reused: a policy seen before costs that lookup and a dictionary
    hit. Only plain functions and bound methods of them are cached
    (``_cacheable``); anything else is validated on every call.
    """
    try:
        evaluate = policy.evaluate
    except Exception as exc:
        raise MalformedPolicy("evaluate could not be read: %s" % type_name(exc)) from None
    if not _cacheable(evaluate):  # a partial or callable object: its target can change in place
        _check_kinds(policy)
        _check_evaluate(evaluate)
        return evaluate
    key = _callable_key(evaluate)
    entry = _VALIDATED.get(id(policy))
    if entry is not None and entry[0] is policy and len(entry[1]) == len(key) \
            and all(a is b for a, b in zip(entry[1], key)):
        return evaluate
    _check_kinds(policy)
    _check_evaluate(evaluate)  # the same checks as validate_policy, on the evaluate looked up above
    if len(_VALIDATED) >= _VALIDATED_LIMIT:
        _VALIDATED.clear()
    _VALIDATED[id(policy)] = (policy, key)
    return evaluate


def _cacheable(evaluate: Any) -> bool:
    """Only a plain function, or a bound method of one, is cached.

    A ``functools.partial`` (its ``keywords`` dict can be changed in place), a
    callable object, a builtin and anything else is validated on every call.
    """
    if type(evaluate) is types.FunctionType:
        return True
    return type(evaluate) is types.MethodType and type(evaluate.__func__) is types.FunctionType


def _callable_key(evaluate: Any) -> tuple:
    """What calling ``evaluate`` will run: a bound method's type, function and object, else the callable.

    So a bound method and its plain function (which takes ``self`` as well)
    never share a cache entry, nor do two bindings of one function.
    """
    func = getattr(evaluate, "__func__", None)
    owner = getattr(evaluate, "__self__", None)
    if func is not None and owner is not None:
        return (type(evaluate), func, owner)
    return (evaluate,)


def copy_event(event: Any) -> Any:
    """A copy of ``event`` whose tool input, result and evidence inputs are fresh copies."""
    changes = {"result": _copy_json(event.result)}
    if getattr(event, "person", None) is not None:
        changes["person"] = _event_person(event)
    if event.tool is not None:
        changes["tool"] = _replace(event.tool, input=_copy_json(event.tool.input))
    if event.evidence:
        changes["evidence"] = tuple(_replace(r, input=_copy_json(r.input)) for r in event.evidence)
    return _replace(event, **changes)


def genuine_verdict(value: Any) -> Verdict:
    """A plain ``Verdict`` snapshot of ``value``, or raise ``TypeError`` / the read's exception.

    ``value`` must be a ``Verdict`` instance; each field is read once, and the
    decision must be a ``Decision`` member by identity.
    """
    if not isinstance(value, Verdict):
        raise TypeError("a policy returned %s, not a Verdict" % type(value).__name__)
    snapshot = {}
    for name in _VERDICT_FIELDS:
        snapshot[name] = getattr(value, name)
    decision = snapshot["decision"]
    if not any(decision is member for member in _DECISIONS):
        raise TypeError("a verdict's decision is %s, not a Decision member" % type(decision).__name__)
    if decision is Decision.MODIFY and not isinstance(snapshot["updated_input"], dict):
        raise TypeError("a modify verdict's updated_input is %s, not a dict"
                        % type(snapshot["updated_input"]).__name__)
    return Verdict(**snapshot)


def _refused(what: str, exc: BaseException, notes: list) -> Outcome:
    detail = type_name(exc)
    if issubclass(type(exc), MalformedPolicy):
        try:
            # The core's own exception carries a plain str; a subclass a policy raised
            # may not, and nothing it does here may stop the refusal.
            given = exc.reason
            if type(given) is str:
                detail = given
        except BaseException:  # noqa: BLE001
            pass
    reason = "%s (%s)" % (what, detail)
    return Outcome(refused=reason, notes=tuple(notes) + ("%s (refused)" % reason,))


def _event_person(event: Any) -> Optional[Person]:
    """The event's person as a checked copy; None when it has none or it cannot be read."""
    try:
        return _copy_person(getattr(event, "person", None))
    except BaseException as exc:
        if _propagates(exc):
            raise
        return None


def decide(event: Any, policies: Sequence[Any], ctx: Any = None) -> Outcome:
    """Run ``policies`` on ``event`` stage by stage (see the module docstring).

    ``ctx`` is the ``PolicyContext`` handed to each ``evaluate``.
    """
    person = _event_person(event)
    outcome = _decide(event, policies, ctx)
    return outcome if person is None else _replace(outcome, person=person)


def _decide(event: Any, policies: Sequence[Any], ctx: Any) -> Outcome:
    notes = []
    try:
        kind = event.kind
    except BaseException as exc:
        if _propagates(exc):
            raise
        return _refused("event could not be read", exc, notes)
    try:
        policies = list(policies)
    except BaseException as exc:
        if _propagates(exc):
            raise
        return _refused("policies could not be read", exc, notes)

    # 1. Validation: outside any evaluate, for every policy, before any runs.
    applicable = []
    for policy in policies:
        try:
            evaluate = validated_evaluate(policy)
            runs = applies(policy, kind)
        except BaseException as exc:
            if _propagates(exc):
                raise
            return _refused("policy is malformed", exc, notes)
        if runs:
            # The posture is read before the policy runs: evaluate cannot change it.
            applicable.append((policy, evaluate, declares_fail_closed(policy)))

    # 2. Evaluate, each on its own copy; only an exception raised by calling a
    #    validated policy's evaluate fails open.
    results = []
    for policy, evaluate, closed in applicable:
        try:
            own = copy_event(event)
        except BaseException as exc:
            if _propagates(exc):
                raise
            return _refused("event could not be copied", exc, notes)
        try:
            result = evaluate(own, ctx)
        except BaseException as exc:
            if _propagates(exc):
                raise
            if closed:
                reason = "fail-closed policy %r raised (%s)" % (policy_name(policy), type_name(exc))
                return Outcome(refused=reason, notes=tuple(notes) + ("%s (refused)" % reason,))
            notes.append("policy %r raised %s (passing)" % (policy_name(policy), type_name(exc)))
            continue
        results.append(result)

    # 3. Validate and snapshot; 4. combine.
    try:
        snapshots = [genuine_verdict(result) for result in results]
        verdict = combine(snapshots, kind=kind)
    except BaseException as exc:
        if _propagates(exc):
            raise
        return _refused("verdict could not be applied", exc, notes)
    return Outcome(verdict=verdict, notes=tuple(notes))
