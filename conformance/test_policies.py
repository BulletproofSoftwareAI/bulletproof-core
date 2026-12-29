"""Test-only policies for conformance runs.

``register()`` adds them to the core's policy registry in the calling
process. Only ``drive.py``, the drivers' own subprocess wrappers and the tests
call it; production code never does, and the hook entry point never reads the
environment to enable them. This departs from the H4 plan, which has only
``drive.py`` and the tests call it: a driver whose adapter runs in its own
process (the Claude Code hook) must register them inside that process, so its
``-c`` wrapper calls ``register()`` before running the hook with ``runpy``.
That is acceptable because the hook still never reads the environment.

Each acts on tool calls (``pre_tool``) only, whatever the tool, except
``_test_stop_deny``, which acts on final answers (``stop`` and
``subagent_stop``) only:

- ``_test_deny``: deny.
- ``_test_ask``: ask.
- ``_test_modify``: rewrite the input's ``command`` as ``echo NEUTRALISED``,
  keeping every other key; allow when the input has no string ``command``.
- ``_test_allow``: allow.
- ``_test_raise``: raise ``RuntimeError``, to check that the adapter fails open.
- ``_test_stop_deny``: deny every final answer, whatever its claim, to check
  that the adapter's done check refuses it.
"""

from bulletproof_core import policies
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import ALLOW, Decision, Verdict

NEUTRALISED_COMMAND = "echo NEUTRALISED"

_TOOL_KINDS = frozenset({EventKind.PRE_TOOL})
_STOP_KINDS = frozenset({EventKind.STOP, EventKind.SUBAGENT_STOP})


class TestDeny:
    name = "_test_deny"
    kinds = _TOOL_KINDS

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason="_test_deny: blocked by the test policy", policy=self.name)


class TestAsk:
    name = "_test_ask"
    kinds = _TOOL_KINDS

    def evaluate(self, event, ctx):
        return Verdict(Decision.ASK, reason="_test_ask: confirm with the user", policy=self.name)


class TestModify:
    name = "_test_modify"
    kinds = _TOOL_KINDS

    def evaluate(self, event, ctx):
        tool_input = event.tool.input if event.tool is not None else None
        if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
            return ALLOW
        updated = dict(tool_input, command=NEUTRALISED_COMMAND)
        return Verdict(Decision.MODIFY, updated_input=updated, policy=self.name)


class TestAllow:
    name = "_test_allow"
    kinds = _TOOL_KINDS

    def evaluate(self, event, ctx):
        return ALLOW


class TestRaise:
    name = "_test_raise"
    kinds = _TOOL_KINDS

    def evaluate(self, event, ctx):
        raise RuntimeError("_test_raise: deliberate policy failure")


class TestStopDeny:
    name = "_test_stop_deny"
    kinds = _STOP_KINDS

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason="_test_stop_deny: final answer refused by the test policy",
                       policy=self.name)


_CLASSES = (TestDeny, TestAsk, TestModify, TestAllow, TestRaise, TestStopDeny)

NAMES = tuple(c.name for c in _CLASSES)


def register() -> None:
    """Register every test policy in the core's registry; calling it again is harmless."""
    for cls in _CLASSES:
        policies.register(cls.name, cls())
