"""``decide``: the one fail-open boundary every multi-policy adapter uses."""

import asyncio
import builtins
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from bulletproof_core.decide import UNNAMED, Outcome, decide, genuine_verdict
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRecord, ToolRef
from bulletproof_core.verdict import ALLOW, Decision, Verdict
from tests import hostile_policies as hostile

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))


def _event(command="kill $PPID"):
    return CoreEvent(
        kind=EventKind.PRE_TOOL, session_id="s", framework="test", adapter_version="0",
        tool=ToolRef(name="shell", category=ToolCategory.SHELL, input={"command": command}),
    )


def _run(names, event=None):
    return decide(event or _event(), [hostile.make(n) for n in names], None)


def _expected_of(outcome):
    if outcome.refused is not None:
        return "refused"
    return outcome.verdict.decision.value


class SharedTableTest(unittest.TestCase):
    def test_every_case_in_the_shared_table(self):
        for names, expected in hostile.CASES + hostile.DECIDE_ONLY_CASES:
            with self.subTest(policies=names):
                outcome = _run(names)
                self.assertEqual(_expected_of(outcome), expected, outcome)
                if outcome.refused is None:
                    self.assertIs(type(outcome.verdict), Verdict)  # a snapshot, never the policy's object
                    self.assertTrue(any(outcome.verdict.decision is d for d in Decision))
                else:
                    self.assertIsNone(outcome.verdict)

    def test_only_allow_cases_would_run_a_tool(self):
        runs = [names for names, expected in hostile.CASES if expected == "allow"]
        for names in runs:
            with self.subTest(policies=names):
                self.assertIs(_run(names).verdict.decision, Decision.ALLOW)


class RefusalTest(unittest.TestCase):
    def test_malformed_kinds_refuse_the_whole_call_before_any_policy_runs(self):
        cases = {
            "_hostile_missing_kinds": "kinds could not be read: AttributeError",
            "_hostile_none_kinds": "kinds is NoneType, not a set, tuple or list",
            "_hostile_bad_kinds": "kinds could not be checked: RuntimeError",
            "_hostile_str_kinds": "kinds is str, not a set, tuple or list",
        }
        for name, exc in cases.items():
            with self.subTest(policy=name):
                ran = []
                spy = hostile._policy("_spy", lambda s, e, c: ran.append(1) or ALLOW)
                outcome = decide(_event(), [spy, hostile.make(name)], None)
                self.assertEqual(outcome.refused, "policy is malformed (%s)" % exc)
                self.assertEqual(outcome.notes, ("policy is malformed (%s) (refused)" % exc,))
                self.assertEqual(ran, [])  # the shape check runs before any evaluate

    def test_a_policy_without_a_callable_evaluate_is_malformed(self):
        cases = {
            "_hostile_noeval": "evaluate could not be read: AttributeError",
            "_hostile_evnone": "evaluate is NoneType, not callable",
            "_hostile_evprop_raises": "evaluate could not be read: RuntimeError",
            "_hostile_y_arity2": "evaluate cannot be called as evaluate(event, ctx)",
            "_hostile_y_arity4": "evaluate cannot be called as evaluate(event, ctx)",
            "_hostile_y_kwonly": "evaluate cannot be called as evaluate(event, ctx)",
            "_hostile_y_callnone": "evaluate has no signature: ValueError",
            "_hostile_y_int": "evaluate has no signature: ValueError",
            "_hostile_z_wraps": "evaluate cannot be called as evaluate(event, ctx)",
            "_hostile_z_lru": "evaluate has no signature: ValueError",
        }
        for name, exc in cases.items():
            with self.subTest(policy=name):
                outcome = _run(("_hostile_allow", name))
                self.assertEqual(outcome.refused, "policy is malformed (%s)" % exc)
                self.assertNotIn("passing", " ".join(outcome.notes))

    def test_evaluate_is_looked_up_once(self):
        lookups = []

        class Flip:
            name = "_flip"
            kinds = hostile.PRE_TOOL

            def __getattribute__(self, attr):
                if attr == "evaluate":
                    lookups.append(attr)
                    if len(lookups) > 1:
                        raise RuntimeError("second lookup")
                return object.__getattribute__(self, attr)

            def evaluate(self, event, ctx):
                return Verdict(Decision.DENY, policy="_flip")

        outcome = decide(_event(), [Flip()], None)
        self.assertIs(outcome.verdict.decision, Decision.DENY)
        self.assertEqual(lookups, ["evaluate"])

    def test_a_policy_list_that_cannot_be_iterated_is_refused(self):
        def broken():
            yield hostile.make("_hostile_allow")
            raise RuntimeError("iteration boom")

        outcome = decide(_event(), broken(), None)
        self.assertEqual(outcome.refused, "policies could not be read (RuntimeError)")
        self.assertEqual(decide(_event(), 42, None).refused, "policies could not be read (TypeError)")

    def test_an_event_whose_kind_cannot_be_read_is_refused(self):
        self.assertEqual(decide(object(), [hostile.make("_hostile_allow")], None).refused,
                         "event could not be read (AttributeError)")

    def test_a_modify_without_a_dict_input_is_refused(self):
        for bad in ("echo SAFE", None, ["echo", "SAFE"]):
            with self.subTest(updated_input=bad):
                policy = hostile._policy("_m", lambda s, e, c: Verdict(Decision.MODIFY, updated_input=bad))
                self.assertEqual(decide(_event(), [policy], None).refused,
                                 "verdict could not be applied (TypeError)")

    def test_unappliable_verdicts_name_the_exception_type(self):
        self.assertEqual(_run(("_hostile_bare_allow",)).refused, "verdict could not be applied (TypeError)")
        self.assertEqual(_run(("_hostile_sub_deny",)).refused, "verdict could not be applied (AttributeError)")
        self.assertEqual(_run(("_hostile_foreign_deny",)).refused, "verdict could not be applied (TypeError)")

    def test_genuine_verdict_snapshots_each_field_once(self):
        reads = []

        class Counting(Verdict):
            def __getattribute__(self, name):
                if name in Verdict.__slots__:
                    reads.append(name)
                return Verdict.__getattribute__(self, name)

        snap = genuine_verdict(Counting(Decision.DENY, reason="r", policy="p"))
        self.assertIs(type(snap), Verdict)
        self.assertEqual((snap.decision, snap.reason, snap.policy), (Decision.DENY, "r", "p"))
        self.assertEqual(sorted(reads), sorted(Verdict.__slots__))


class ValidatorTest(unittest.TestCase):
    def test_validate_policy_and_register_refuse_what_decide_refuses(self):
        from bulletproof_core import policies

        for names, expected in hostile.CASES:
            for name in names:
                policy = hostile.make(name)
                with self.subTest(policy=name):
                    try:
                        policies.validate_policy(policy)
                        valid = True
                    except policies.MalformedPolicy:
                        valid = False
                    refused = (decide(_event(), [policy], None).refused or "").startswith("policy is malformed")
                    self.assertEqual(valid, not refused)
                    if not valid:
                        with self.assertRaises(policies.MalformedPolicy):
                            policies.register("_validator_probe", policy)
                        with self.assertRaises(KeyError):
                            policies.get_policy("_validator_probe")
        policies.register("_validator_probe", hostile.make("_hostile_allow"))
        self.addCleanup(policies.unregister, "_validator_probe")
        self.assertIsNotNone(policies.get_policy("_validator_probe"))

    def test_validation_is_cached_per_policy_and_evaluate(self):
        from bulletproof_core import decide as core

        policy = hostile.make("_hostile_deny")
        with mock.patch.object(core, "_check_evaluate", wraps=core._check_evaluate) as check:
            for _ in range(3):
                self.assertIs(decide(_event(), [policy], None).verdict.decision, Decision.DENY)
            self.assertEqual(check.call_count, 1)
            policy.evaluate = lambda event: ALLOW  # swapped for one that cannot be called as evaluate(event, ctx)
            self.assertEqual(decide(_event(), [policy], None).refused,
                             "policy is malformed (evaluate cannot be called as evaluate(event, ctx))")
            self.assertEqual(check.call_count, 2)

    def test_the_cache_never_confuses_a_bound_method_with_its_function(self):
        class Bound:
            name = "_bound"
            kinds = hostile.PRE_TOOL

            def evaluate(self, event, ctx):
                return Verdict(Decision.DENY, policy="_bound")

        policy = Bound()
        self.assertIs(decide(_event(), [policy], None).verdict.decision, Decision.DENY)  # bound: validated
        policy.evaluate = Bound.evaluate  # the same function, unbound: it needs self too
        self.assertEqual(decide(_event(), [policy], None).refused,
                         "policy is malformed (evaluate cannot be called as evaluate(event, ctx))")

    def test_the_cache_never_confuses_a_function_with_a_binding_of_it(self):
        def two(event, ctx):
            return Verdict(Decision.DENY, policy="_plain")

        class Plain:
            name = "_plain"
            kinds = hostile.PRE_TOOL

        policy = Plain()
        policy.evaluate = two
        self.assertIs(decide(_event(), [policy], None).verdict.decision, Decision.DENY)
        policy.evaluate = two.__get__(object())  # bound: the object takes event's place
        self.assertEqual(decide(_event(), [policy], None).refused,
                         "policy is malformed (evaluate cannot be called as evaluate(event, ctx))")

    def test_a_raw_staticmethod_instance_attribute_is_refused_on_every_interpreter(self):
        outcome = _run(("_hostile_z_rawstatic",))
        self.assertTrue(outcome.refused.startswith("policy is malformed (evaluate "), outcome.refused)

    def test_a_partial_is_validated_on_every_call(self):
        import functools

        def three(event, ctx, extra):
            return Verdict(Decision.DENY, policy="_partial")

        class Partial:
            name = "_partial"
            kinds = hostile.PRE_TOOL

        policy = Partial()
        policy.evaluate = functools.partial(three, extra=1)
        self.assertIs(decide(_event(), [policy], None).verdict.decision, Decision.DENY)
        policy.evaluate.keywords.clear()  # in place: same partial object, now needs extra
        self.assertEqual(decide(_event(), [policy], None).refused,
                         "policy is malformed (evaluate cannot be called as evaluate(event, ctx))")

    def test_kinds_swapped_after_validation_still_refuses(self):
        policy = hostile.make("_hostile_allow")
        decide(_event(), [policy], None)
        policy.kinds = None
        self.assertEqual(decide(_event(), [policy], None).refused,
                         "policy is malformed (kinds is NoneType, not a set, tuple or list)")


class FailOpenTest(unittest.TestCase):
    def test_a_raising_policy_is_noted_by_name_and_type_only(self):
        outcome = _run(("_hostile_raises", "_hostile_deny"))
        self.assertIs(outcome.verdict.decision, Decision.DENY)
        self.assertEqual(outcome.notes, ("policy '_hostile_raises' raised RuntimeError (passing)",))

    def test_an_unreadable_name_falls_back(self):
        outcome = _run(("_hostile_raise_badname",))
        self.assertIs(outcome.verdict, ALLOW)
        self.assertEqual(outcome.notes, ("policy %r raised RuntimeError (passing)" % UNNAMED,))

    def test_interrupts_and_cancellation_propagate(self):
        for exc in (KeyboardInterrupt(), GeneratorExit(), asyncio.CancelledError()):
            with self.subTest(exc=type(exc).__name__):
                policy = hostile._policy("_p", hostile._raise(exc))
                with self.assertRaises(type(exc)):
                    decide(_event(), [policy], None)

    @unittest.skipUnless(hasattr(builtins, "BaseExceptionGroup"), "BaseExceptionGroup needs Python 3.11+")
    def test_an_exception_group_holding_an_interrupt_propagates(self):
        group = builtins.BaseExceptionGroup
        for inner in (KeyboardInterrupt(), GeneratorExit(), asyncio.CancelledError()):
            with self.subTest(inner=type(inner).__name__):
                exc = group("outer", [ValueError("v"), group("nested", [inner])])
                with self.assertRaises(group):
                    decide(_event(), [hostile._policy("_g", hostile._raise(exc))], None)
        exc = builtins.ExceptionGroup("plain", [ValueError("v"), RuntimeError("r")])
        outcome = decide(_event(), [hostile._policy("_g", hostile._raise(exc))], None)
        self.assertIs(outcome.verdict, ALLOW)
        self.assertEqual(outcome.notes, ("policy '_g' raised ExceptionGroup (passing)",))
        exc = group("custom", [hostile.Custom("c")])
        self.assertIs(decide(_event(), [hostile._policy("_g", hostile._raise(exc))], None).verdict, ALLOW)

    def test_an_unreadable_exception_type_name_never_raises(self):
        outcome = _run(("_hostile_y_metaname",))
        self.assertIs(outcome.verdict, ALLOW)
        self.assertEqual(outcome.notes, ("policy '_hostile_y_metaname' raised OddNameError (passing)",))

    @unittest.skipUnless(hasattr(builtins, "BaseExceptionGroup"), "BaseExceptionGroup needs Python 3.11+")
    def test_group_walks_never_raise_or_loop(self):
        group = builtins.BaseExceptionGroup
        self.assertIs(_run(("_hostile_y_badgroup",)).verdict, ALLOW)  # members cannot be read

        class Loop(group):
            @property
            def exceptions(self):
                return (self,)

        loop = Loop("loop", [ValueError("v")])
        self.assertIs(decide(_event(), [hostile._policy("_l", hostile._raise(loop))], None).verdict, ALLOW)

        deep = KeyboardInterrupt()
        for _ in range(150):
            deep = group("g", [deep])
        outcome = decide(_event(), [hostile._policy("_d", hostile._raise(deep))], None)
        self.assertIs(outcome.verdict, ALLOW)  # past the depth cap of 100
        shallow = KeyboardInterrupt()
        for _ in range(50):
            shallow = group("g", [shallow])
        with self.assertRaises(group):
            decide(_event(), [hostile._policy("_s", hostile._raise(shallow))], None)

    def test_each_policy_gets_its_own_copy_of_the_event(self):
        event = _event()
        event = CoreEvent(
            kind=event.kind, session_id="s", framework="t", adapter_version="0", tool=event.tool,
            result={"r": [1]},
            evidence=(ToolRecord(seq=1, category=ToolCategory.SHELL, name="shell", input={"command": "ls"},
                                 output="", exit_status=0, ts=""),),
        )
        seen = []

        def mutate(self, ev, ctx):
            seen.append(ev)
            ev.tool.input["command"] = hostile.SAFE
            ev.result["r"].append(2)
            ev.evidence[0].input["command"] = "rm"
            return ALLOW

        policies = [hostile._policy("_m1", mutate), hostile._policy("_m2", mutate)]
        decide(event, policies, None)
        self.assertEqual(event.tool.input, {"command": "kill $PPID"})
        self.assertEqual(event.result, {"r": [1]})
        self.assertEqual(event.evidence[0].input, {"command": "ls"})
        self.assertIsNot(seen[0].tool.input, seen[1].tool.input)


class OutcomeTest(unittest.TestCase):
    def test_outcome_is_frozen_with_three_fields(self):
        outcome = Outcome(verdict=ALLOW)
        self.assertEqual((outcome.verdict, outcome.refused, outcome.notes), (ALLOW, None, ()))
        with self.assertRaises(AttributeError):
            outcome.refused = "x"


class ImportCostTest(unittest.TestCase):
    def test_importing_decide_loads_no_heavy_module(self):
        code = (
            "import sys, json\n"
            "sys.path.insert(0, %r)\n"
            "import bulletproof_core.decide\n"
            "print(json.dumps([m for m in ('dataclasses', 'inspect', 'typing', 'subprocess', 'asyncio')"
            " if m in sys.modules]))\n" % _SRC
        )
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), [])


if __name__ == "__main__":
    unittest.main()
