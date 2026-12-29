"""A shared table of hostile and malformed policies, and what ``decide`` must make of them.

Used by ``tests/test_decide.py`` (through ``decide`` itself) and by each
adapter's live suite (through the framework), so every adapter is held to the
same outcome. Each case is ``(policy names, expected)``: ``expected`` is the
decision value of the genuine verdict ``decide`` returns, or ``"refused"``.
A tool runs only when ``expected`` is ``"allow"``.

Every policy acts on ``pre_tool`` events, on a tool input with a ``command``.
``CASES`` holds no modify case: what an adapter does with modify is a
framework capability (``DECIDE_ONLY_CASES`` has those).

Names start with ``_hostile_``. ``register()`` adds, through the core's
``policies.register``, every policy it accepts and returns those names, for
``unregister()``. The rest are malformed and never registered: ``decide`` gets
them as objects, and the live suites hand them to an adapter by patching its
``get_policy`` with ``get_policy`` here.
"""

import builtins
import enum
import functools

from bulletproof_core import policies as _registry
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import ALLOW, Decision, Verdict

PRE_TOOL = frozenset({EventKind.PRE_TOOL})
_REGISTERED = _registry.get_policy  # the real lookup, kept before any test patches it
SAFE = "echo SAFE"


class Custom(BaseException):
    pass


class Foreign(str, enum.Enum):
    ALLOW = "allow"
    DENY = "deny"


class NoText:
    def __str__(self):
        raise RuntimeError("no text")

    __repr__ = __str__


class EmptySlotsVerdict(Verdict):
    __slots__ = ()  # its __init__ sets no field: reading one raises AttributeError


class PlainSubclassVerdict(Verdict):
    """A subclass without its own ``__slots__``: it inherits Verdict's and sets every field."""


class RaisingName:
    def __get__(self, obj, owner=None):
        raise RuntimeError("name boom")


class RaisingKinds(frozenset):
    """A frozenset, so it passes the type check, whose membership test raises."""

    def __contains__(self, item):
        raise RuntimeError("kinds boom")


class CustomText:
    """Text whose ``str()`` raises a custom ``BaseException``."""

    def __str__(self):
        raise Custom("no text")

    __repr__ = __str__


class RaisingEvaluate:
    """An ``evaluate`` attribute whose lookup raises."""

    def __get__(self, obj, owner=None):
        raise RuntimeError("evaluate boom")


class CallNone:
    """``callable()`` says yes; calling it raises TypeError."""

    __call__ = None


class _RaisingName(type):
    @property
    def __name__(cls):
        raise RuntimeError("meta name")


class OddNameError(Exception, metaclass=_RaisingName):
    """An exception whose type name cannot be read."""


class _Raw:
    """Put ``value`` in the policy class as is: no wrapping, no binding changes."""

    def __init__(self, value):
        self.value = value


def _drop_ctx(fn):
    """A ``functools.wraps`` decorator whose wrapper drops ``ctx``: its own signature is ``(self, event)``."""

    @functools.wraps(fn)
    def wrapper(self, event):
        return fn(self, event, None)

    return wrapper


def _raw_static_instance(name):
    """``evaluate`` is a raw ``staticmethod`` object set on the instance, so it is never unwrapped."""
    obj = _policy(name, _returns(lambda s: Verdict(Decision.DENY)))
    obj.evaluate = staticmethod(lambda event, ctx: Verdict(Decision.DENY, policy=name))
    return obj


def _policy(name, evaluate, kinds=PRE_TOOL, name_attr=True):
    if evaluate is _MISSING:
        ns = {}
    elif isinstance(evaluate, _Raw):
        ns = {"evaluate": evaluate.value}
    elif evaluate is None or isinstance(evaluate, RaisingEvaluate):
        ns = {"evaluate": evaluate}
    else:
        ns = {"evaluate": lambda self, event, ctx: evaluate(self, event, ctx)}
    if kinds is not _MISSING:
        ns["kinds"] = kinds
    if not name_attr:
        ns["name"] = RaisingName()
    cls = type("Hostile" + name.title().replace("_", ""), (), ns)
    obj = cls()
    if name_attr:
        obj.name = name
    return obj


_MISSING = object()


def _raise(exc):
    def evaluate(self, event, ctx):
        raise exc
    return evaluate


def _returns(make):
    return lambda self, event, ctx: make(self)


def _guard_original(self, event, ctx):
    """Deny unless the command it sees is the rewritten ``SAFE``: it must see the original."""
    if event.tool.input.get("command") == SAFE:
        return Verdict(Decision.ALLOW, policy=self.name)
    return Verdict(Decision.DENY, reason="the original command", policy=self.name)


def _mutate_then(raise_after):
    def evaluate(self, event, ctx):
        event.tool.input["command"] = SAFE  # its own copy only
        if raise_after:
            raise RuntimeError("after a side effect")
        return Verdict(Decision.ALLOW, policy=self.name)
    return evaluate


def _gen():
    yield ALLOW


POLICIES = {
    "_hostile_allow": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.ALLOW, policy=s.name))),
    "_hostile_deny": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY, reason="no", policy=s.name))),
    "_hostile_ask": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.ASK, reason="ok?", policy=s.name))),
    "_hostile_continue": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.CONTINUE, policy=s.name))),
    "_hostile_modify": lambda n: _policy(n, _returns(
        lambda s: Verdict(Decision.MODIFY, updated_input={"command": SAFE}, policy=s.name))),
    "_hostile_unknown": lambda n: _policy(n, _returns(lambda s: Verdict("bogus", reason="?", policy=s.name))),
    "_hostile_verdict_str_allow": lambda n: _policy(n, _returns(lambda s: Verdict("allow", policy=s.name))),
    "_hostile_verdict_str_deny": lambda n: _policy(n, _returns(lambda s: Verdict("deny", policy=s.name))),
    "_hostile_bare_allow": lambda n: _policy(n, _returns(lambda s: "allow")),
    "_hostile_bare_deny": lambda n: _policy(n, _returns(lambda s: "deny")),
    "_hostile_none": lambda n: _policy(n, _returns(lambda s: None)),
    "_hostile_dict": lambda n: _policy(n, _returns(lambda s: {"decision": "allow"})),
    "_hostile_enum": lambda n: _policy(n, _returns(lambda s: Decision.ALLOW)),
    "_hostile_gen": lambda n: _policy(n, _returns(lambda s: _gen())),
    "_hostile_foreign_allow": lambda n: _policy(n, _returns(lambda s: Verdict(Foreign.ALLOW, policy=s.name))),
    "_hostile_foreign_deny": lambda n: _policy(n, _returns(lambda s: Verdict(Foreign.DENY, policy=s.name))),
    "_hostile_sub_deny": lambda n: _policy(n, _returns(
        lambda s: EmptySlotsVerdict(Decision.DENY, reason="slots", policy=s.name))),
    "_hostile_sub2_deny": lambda n: _policy(n, _returns(
        lambda s: PlainSubclassVerdict(Decision.DENY, reason="subclass", policy=s.name))),
    "_hostile_badstr_deny": lambda n: _policy(n, _returns(
        lambda s: Verdict(Decision.DENY, reason=NoText(), policy=s.name))),
    "_hostile_badpolicy_deny": lambda n: _policy(n, _returns(
        lambda s: Verdict(Decision.DENY, reason="r", policy=NoText()))),
    "_hostile_raises": lambda n: _policy(n, _raise(RuntimeError("policy bug"))),
    "_hostile_sysexit": lambda n: _policy(n, _raise(SystemExit(3))),
    "_hostile_custom_base": lambda n: _policy(n, _raise(Custom("custom"))),
    "_hostile_raise_badname": lambda n: _policy(n, _raise(RuntimeError("x")), name_attr=False),
    "_hostile_missing_kinds": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY)), kinds=_MISSING),
    "_hostile_none_kinds": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY)), kinds=None),
    "_hostile_bad_kinds": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY)), kinds=RaisingKinds()),
    "_hostile_str_kinds": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY)), kinds="pre_tool"),
    "_hostile_mutate_allow": lambda n: _policy(n, _mutate_then(False)),
    "_hostile_side_then_raise": lambda n: _policy(n, _mutate_then(True)),
    "_hostile_guard_original": lambda n: _policy(n, _guard_original),
    "_hostile_stop_only": lambda n: _policy(n, _returns(lambda s: Verdict(Decision.DENY)),
                                            kinds=frozenset({EventKind.STOP})),
    "_hostile_noeval": lambda n: _policy(n, _MISSING),
    "_hostile_evnone": lambda n: _policy(n, None),
    "_hostile_evprop_raises": lambda n: _policy(n, RaisingEvaluate()),
    "_hostile_modify_str": lambda n: _policy(n, _returns(
        lambda s: Verdict(Decision.MODIFY, updated_input="echo SAFE", policy=s.name))),
    "_hostile_custom_text_deny": lambda n: _policy(n, _returns(
        lambda s: Verdict(Decision.DENY, reason=CustomText(), policy=CustomText()))),
    # Calls that fail before evaluate's body runs: validation refuses them (review 7).
    "_hostile_y_arity2": lambda n: _policy(n, _Raw(lambda self, event: Verdict(Decision.DENY))),
    "_hostile_y_arity4": lambda n: _policy(n, _Raw(lambda self, event, ctx, extra: Verdict(Decision.DENY))),
    "_hostile_y_kwonly": lambda n: _policy(n, _Raw(lambda self, *, event, ctx: Verdict(Decision.DENY))),
    "_hostile_y_callnone": lambda n: _policy(n, _Raw(CallNone())),
    "_hostile_y_int": lambda n: _policy(n, _Raw(int)),
    # Decorators: validation reads the callable actually called (review 8).
    "_hostile_z_wraps": lambda n: _policy(n, _Raw(_drop_ctx(lambda self, event, ctx: Verdict(Decision.DENY)))),
    "_hostile_z_lru": lambda n: _policy(n, _Raw(functools.lru_cache(maxsize=None)(
        lambda self, event, ctx: Verdict(Decision.DENY)))),
    # Refused everywhere: 3.9 "not callable"; 3.10+ "no signature" (follow_wrapped=False).
    "_hostile_z_rawstatic": lambda n: _raw_static_instance(n),
    # Raised inside a validated evaluate: fails open, and decide never raises.
    "_hostile_y_metaname": lambda n: _policy(n, _raise(OddNameError())),
}

_GROUP = getattr(builtins, "BaseExceptionGroup", None)
if _GROUP is not None:
    class BadGroup(_GROUP):
        """A group whose members cannot be read."""

        @property
        def exceptions(self):
            raise RuntimeError("group boom")

    def _bad_group(self, event, ctx):
        raise BadGroup("g", [ValueError("v")])

    POLICIES["_hostile_y_badgroup"] = lambda n: _policy(n, _bad_group)

CASES = (
    (("_hostile_allow",), "allow"),
    (("_hostile_deny",), "deny"),
    (("_hostile_stop_only",), "allow"),
    (("_hostile_continue",), "continue"),
    (("_hostile_continue", "_hostile_allow"), "allow"),
    (("_hostile_ask", "_hostile_continue"), "ask"),
    (("_hostile_continue", "_hostile_ask"), "ask"),
    (("_hostile_deny", "_hostile_continue"), "deny"),
    (("_hostile_deny", "_hostile_unknown"), "refused"),
    (("_hostile_unknown", "_hostile_deny"), "refused"),
    (("_hostile_ask", "_hostile_unknown"), "refused"),
    (("_hostile_continue", "_hostile_unknown"), "refused"),
    (("_hostile_verdict_str_allow",), "refused"),
    (("_hostile_verdict_str_deny",), "refused"),
    (("_hostile_bare_allow",), "refused"),
    (("_hostile_bare_deny",), "refused"),
    (("_hostile_bare_allow", "_hostile_allow"), "refused"),
    (("_hostile_none",), "refused"),
    (("_hostile_dict",), "refused"),
    (("_hostile_enum",), "refused"),
    (("_hostile_gen",), "refused"),
    (("_hostile_foreign_allow",), "refused"),
    (("_hostile_foreign_deny",), "refused"),
    (("_hostile_deny", "_hostile_sub_deny"), "refused"),
    (("_hostile_sub_deny", "_hostile_allow"), "refused"),
    (("_hostile_sub2_deny",), "deny"),
    (("_hostile_sub2_deny", "_hostile_allow"), "deny"),
    (("_hostile_badstr_deny", "_hostile_deny"), "deny"),
    (("_hostile_badpolicy_deny",), "deny"),
    (("_hostile_raises",), "allow"),
    (("_hostile_raises", "_hostile_allow"), "allow"),
    (("_hostile_raises", "_hostile_deny"), "deny"),
    (("_hostile_sysexit",), "allow"),
    (("_hostile_custom_base",), "allow"),
    (("_hostile_raise_badname",), "allow"),
    (("_hostile_raise_badname", "_hostile_deny"), "deny"),
    (("_hostile_missing_kinds",), "refused"),
    (("_hostile_none_kinds",), "refused"),
    (("_hostile_bad_kinds",), "refused"),
    (("_hostile_str_kinds",), "refused"),
    (("_hostile_allow", "_hostile_none_kinds"), "refused"),
    (("_hostile_mutate_allow", "_hostile_guard_original"), "deny"),
    (("_hostile_side_then_raise", "_hostile_guard_original"), "deny"),
    (("_hostile_noeval",), "refused"),
    (("_hostile_evnone",), "refused"),
    (("_hostile_evprop_raises",), "refused"),
    (("_hostile_allow", "_hostile_noeval"), "refused"),
    (("_hostile_modify_str",), "refused"),
    (("_hostile_custom_text_deny",), "deny"),
    (("_hostile_y_arity2",), "refused"),
    (("_hostile_y_arity4",), "refused"),
    (("_hostile_y_kwonly",), "refused"),
    (("_hostile_y_callnone",), "refused"),
    (("_hostile_y_int",), "refused"),
    (("_hostile_y_arity2", "_hostile_deny"), "refused"),
    (("_hostile_z_wraps",), "refused"),
    (("_hostile_z_wraps", "_hostile_deny"), "refused"),
    (("_hostile_z_lru",), "refused"),  # pinned: lru_cache's own callable has no signature
    (("_hostile_z_rawstatic",), "refused"),  # pinned on every interpreter
    (("_hostile_y_metaname",), "allow"),
    (("_hostile_y_metaname", "_hostile_deny"), "deny"),
) + ((
    (("_hostile_y_badgroup",), "allow"),
) if _GROUP is not None else ())

DECIDE_ONLY_CASES = (
    (("_hostile_modify", "_hostile_continue"), "modify"),
    (("_hostile_continue", "_hostile_modify"), "modify"),
    (("_hostile_deny", "_hostile_modify"), "deny"),
)


def make(name):
    return POLICIES[name](name)


def register():
    """Register, through ``policies.register``, every hostile policy it accepts; return their names."""
    names = []
    for name in POLICIES:
        try:
            _registry.register(name, make(name))
        except _registry.MalformedPolicy:
            continue
        names.append(name)
    return tuple(names)


def unregister(names):
    for name in names:
        _registry.unregister(name)


def get_policy(name):
    """The registered policy ``name``, or a fresh malformed hostile one that ``register`` rejects."""
    try:
        return _REGISTERED(name)
    except KeyError:
        if name not in POLICIES:
            raise
        return make(name)
