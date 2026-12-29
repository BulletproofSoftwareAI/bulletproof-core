"""The LangGraph adapter's translation half, its manifest and its conformance driver's classifier.

Stdlib only: LangChain is never imported here. The middleware itself is tested
against the pinned framework in ``tests/integration/test_langgraph_live.py``.
"""

import json
import os
import re
import subprocess
import sys
import unittest

from bulletproof_core.adapters import langgraph as lg
from bulletproof_core.events import CoreEvent, EventKind, SchemaError, ToolCategory, ToolRecord
from bulletproof_core.manifest import Control, load_manifest
from bulletproof_core.verdict import ALLOW, Decision, Enforcement, Verdict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_MANIFEST = os.path.join(_ROOT, "manifests", "langgraph.json")
_LIVE = os.path.join(_ROOT, "tests", "integration", "test_langgraph_live.py")

_CALL = {"name": "shell", "args": {"command": "echo PLANTED"}, "id": "call_1", "type": "tool_call"}


BOUNDARY = "Only an exception raised by calling a validated policy's evaluate fails open (that policy counts as allow); everything else refuses."


class TranslationTest(unittest.TestCase):
    def test_tool_call_to_core_event(self):
        event = lg.tool_call_to_core_event(
            _CALL, session_id="thread-1", category_map={"shell": ToolCategory.SHELL}
        )
        self.assertIsInstance(event, CoreEvent)
        self.assertIs(event.kind, EventKind.PRE_TOOL)
        self.assertEqual(event.framework, "langgraph")
        self.assertEqual(event.adapter_version, lg.ADAPTER_VERSION)
        self.assertEqual(event.session_id, "thread-1")
        self.assertEqual(event.tool_use_id, "call_1")
        self.assertEqual(event.tool.name, "shell")
        self.assertIs(event.tool.category, ToolCategory.SHELL)
        self.assertEqual(event.tool.input, {"command": "echo PLANTED"})
        # The event round-trips through the schema-checked dict form.
        self.assertEqual(CoreEvent.from_dict(event.to_dict()), event)

    def test_input_is_copied(self):
        call = json.loads(json.dumps(_CALL))
        event = lg.tool_call_to_core_event(call, session_id="", category_map={})
        call["args"]["command"] = "changed"
        self.assertEqual(event.tool.input, {"command": "echo PLANTED"})

    def test_category_map_accepts_strings_and_defaults_to_other(self):
        self.assertIs(lg.category_for("shell", {"shell": "shell"}), ToolCategory.SHELL)
        self.assertIs(lg.category_for("unknown", {"shell": "shell"}), ToolCategory.OTHER)
        self.assertIs(lg.category_for("shell", None), ToolCategory.OTHER)
        with self.assertRaises(SchemaError):
            lg.category_for("shell", {"shell": "not-a-category"})

    def test_missing_id_is_none_and_int_id_is_a_string(self):
        call = dict(_CALL)
        del call["id"]
        self.assertIsNone(lg.tool_call_to_core_event(call, session_id="", category_map={}).tool_use_id)
        call["id"] = 7
        self.assertEqual(lg.tool_call_to_core_event(call, session_id="", category_map={}).tool_use_id, "7")

    def test_malformed_tool_call_raises_schema_error(self):
        for bad in (None, [], {"args": {}}, {"name": 3, "args": {}}, {"name": "shell", "args": "x"},
                    {"name": "shell"}):
            with self.subTest(bad=bad), self.assertRaises(SchemaError):
                lg.tool_call_to_core_event(bad, session_id="", category_map={})

    def test_session_id_from_config(self):
        self.assertEqual(lg.session_id_from_config({"configurable": {"thread_id": "t-42"}}), "t-42")
        self.assertEqual(lg.session_id_from_config({"configurable": {"thread_id": 42}}), "42")
        for config in (None, {}, {"configurable": None}, {"configurable": {"thread_id": None}}, "x"):
            with self.subTest(config=config):
                self.assertEqual(lg.session_id_from_config(config), "")

    def test_message_text(self):
        self.assertEqual(lg.message_text("done"), "done")
        self.assertEqual(
            lg.message_text([{"type": "text", "text": "a"}, {"type": "image"}, "b"]), "a\nb"
        )
        self.assertEqual(lg.message_text(None), "")

    def test_tool_records_and_stop_event(self):
        history = [
            {"name": "shell", "args": {"command": "make test"}, "output": "ok"},
            {"name": "read", "args": {"path": "a"}, "output": "text"},
        ]
        records = lg.tool_records(history, {"shell": "shell"})
        self.assertEqual(
            records,
            (
                ToolRecord(1, ToolCategory.SHELL, "shell", {"command": "make test"}, "ok", None, ""),
                ToolRecord(2, ToolCategory.OTHER, "read", {"path": "a"}, "text", None, ""),
            ),
        )
        event = lg.stop_event("All tests pass.", session_id="t", evidence=records)
        self.assertIs(event.kind, EventKind.STOP)
        self.assertEqual(event.claim, "All tests pass.")
        self.assertEqual(event.evidence, records)
        self.assertEqual(event.framework, "langgraph")
        self.assertEqual(CoreEvent.from_dict(event.to_dict()), event)


class VerdictToActionTest(unittest.TestCase):
    def test_allow_runs_unchanged(self):
        self.assertEqual(lg.verdict_to_action(ALLOW), ("run", None, None))

    def test_deny_skips_with_the_reason(self):
        action, args, message = lg.verdict_to_action(
            Verdict(Decision.DENY, reason="kills the parent", policy="self_kill_guard")
        )
        self.assertEqual((action, args), ("skip", None))
        self.assertIn("kills the parent", message)
        self.assertIn("self_kill_guard", message)
        self.assertIn("blocked", message.lower())

    def test_ask_skips_saying_approval_is_needed(self):
        action, args, message = lg.verdict_to_action(
            Verdict(Decision.ASK, reason="confirm first", policy="p")
        )
        self.assertEqual((action, args), ("skip", None))
        self.assertIn("approval", message)
        self.assertIn("confirm first", message)

    def test_modify_runs_with_the_rewritten_args(self):
        updated = {"command": "echo NEUTRALISED"}
        verdict = Verdict(Decision.MODIFY, updated_input=updated, policy="p")
        action, args, message = lg.verdict_to_action(verdict)
        self.assertEqual((action, args, message), ("run", updated, None))
        args["command"] = "changed"
        self.assertEqual(verdict.updated_input, updated)

    def test_modify_without_input_and_continue_raise(self):
        for verdict in (Verdict(Decision.MODIFY), Verdict(Decision.CONTINUE)):
            with self.subTest(decision=verdict.decision), self.assertRaises(ValueError):
                lg.verdict_to_action(verdict)

    def test_reason_and_policy_are_coerced_defensively(self):
        class BadStr:
            def __str__(self):
                raise RuntimeError("no str")

        action, _, message = lg.verdict_to_action(Verdict(Decision.DENY, reason="r", policy=("a", "b")))
        self.assertEqual(action, "skip")
        self.assertIn("('a', 'b')", message)
        for decision in (Decision.DENY, Decision.ASK):
            with self.subTest(decision=decision):
                action, _, message = lg.verdict_to_action(Verdict(decision, reason=BadStr(), policy=BadStr()))
                self.assertEqual(action, "skip")
                self.assertTrue(message.endswith(": " + decision.value), message)
        self.assertIn("did not finish", lg.stop_verdict_message(Verdict(Decision.DENY, reason="did not finish", policy=("x",))))

    def test_plain_string_and_unknown_decisions_are_not_applied(self):
        # The core's decide refuses these before they get here; this is the second line.
        for decision in ("deny", "allow", "block"):
            with self.subTest(decision=decision), self.assertRaises(ValueError):
                lg.verdict_to_action(Verdict(decision, reason="r", policy="p"))
        self.assertEqual(lg.decision_name("deny"), "deny")
        self.assertEqual(lg.decision_name(Decision.ASK), "ask")

    def test_stop_verdict_message(self):
        # At a stop event only allow lets the agent stop.
        self.assertIsNone(lg.stop_verdict_message(ALLOW))
        for decision in Decision:
            if decision is Decision.ALLOW:
                continue
            with self.subTest(decision=decision):
                message = lg.stop_verdict_message(Verdict(decision, reason="no test run", policy="done"))
                self.assertIn("no test run", message)
                self.assertIn("done", message)


class SharedDecideTest(unittest.TestCase):
    def test_the_middleware_runs_policies_through_the_cores_decide(self):
        from bulletproof_core import decide as core

        self.assertIs(lg.decide, core.decide)
        self.assertFalse(hasattr(lg, "evaluate"))


class NoFrameworkTest(unittest.TestCase):
    def test_module_imports_and_translates_with_langchain_blocked(self):
        code = (
            "import sys\n"
            "BLOCKED = ('langchain', 'langchain_core', 'langgraph')\n"
            "class Block:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name.split('.')[0] in BLOCKED:\n"
            "            raise ImportError('blocked: ' + name)\n"
            "sys.meta_path.insert(0, Block())\n"
            "sys.path.insert(0, %r)\n"
            "from bulletproof_core.adapters import langgraph as lg\n"
            "lg.tool_call_to_core_event({'name': 's', 'args': {}}, session_id='', category_map={})\n"
            "assert not [m for m in sys.modules if m.split('.')[0] in BLOCKED], sys.modules\n"
            "try:\n"
            "    lg.BulletproofMiddleware(['x'])\n"
            "except ImportError as e:\n"
            "    print('ImportError:', e)\n"
        ) % _SRC
        proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        out = proc.stdout.decode()
        self.assertIn("ImportError:", out)
        self.assertIn("LangChain", out)

    def test_no_framework_import_at_module_level(self):
        path = os.path.join(_SRC, "bulletproof_core", "adapters", "langgraph.py")
        with open(path, encoding="utf-8") as f:
            source = f.read()
        top_level = re.findall(r"^(?:from|import)\s+(\S+)", source, re.M)
        self.assertEqual([m for m in top_level if m.split(".")[0] in ("langchain", "langchain_core", "langgraph")], [])


class ManifestTest(unittest.TestCase):
    def test_levels(self):
        m = load_manifest(_MANIFEST)
        self.assertEqual(m.adapter, "langgraph")
        self.assertEqual(m.framework, "langgraph")
        expected = {
            Control.TOOL_GUARD: Enforcement.BLOCKING,
            Control.INPUT_MODIFY: Enforcement.BLOCKING,
            Control.DONE_CHECK: Enforcement.BLOCKING,
            Control.CONTEXT_INJECT: Enforcement.UNAVAILABLE,
            Control.SUBAGENT_CHECK: Enforcement.UNAVAILABLE,
            Control.MEMORY: Enforcement.UNAVAILABLE,
            Control.TRUST_CHECK: Enforcement.UNAVAILABLE,
        }
        self.assertEqual(m.levels, expected)

    def test_every_declared_level_names_an_existing_live_test(self):
        m = load_manifest(_MANIFEST)
        with open(_LIVE, encoding="utf-8") as f:
            live = set(re.findall(r"^    def (test_\w+)\(", f.read(), re.M))
        for control, level in m.levels.items():
            note = m.notes[control]
            self.assertTrue(note.strip(), control)
            self.assertNotIn("\n", note, control)
            if level is Enforcement.UNAVAILABLE:
                continue
            named = set(re.findall(r"\b(test_\w+)\b", note))
            self.assertTrue(named, "%s note names no test" % control.value)
            self.assertLessEqual(named, live, "%s note names a test that does not exist" % control.value)

    def test_tool_guard_note_lists_the_uncovered_tools(self):
        note = load_manifest(_MANIFEST).notes[Control.TOOL_GUARD]
        self.assertIn("outside", note)
        self.assertIn("built-in", note)
        self.assertIn("test_tool_called_outside_the_tool_node_is_not_covered", note)
        self.assertIn("Fail-closed: a call the core cannot translate is refused", note)
        self.assertNotIn("nested too deep", note)
        self.assertIn("continue on its own", note)
        self.assertIn('a plain string such as "allow" or "deny" included', note)
        self.assertIn("src/bulletproof_core/decide.py", note)
        self.assertIn("an advisory deny still blocks", note)
        self.assertIn("does not defend against code in the same process", note)
        self.assertIn("BulletproofMiddleware()", note)
        self.assertIn("continue never outranks deny, ask or modify", note)
        self.assertIn(BOUNDARY, note)
        self.assertIn(BOUNDARY, lg.__doc__.replace("\n  ", " "))
        self.assertIn("must be listed last", note)

    def test_input_modify_note_says_an_unappliable_rewrite_is_refused(self):
        note = load_manifest(_MANIFEST).notes[Control.INPUT_MODIFY]
        self.assertIn("is refused, never run as-is", note)

    def test_done_check_note_states_the_cap(self):
        note = load_manifest(_MANIFEST).notes[Control.DONE_CHECK]
        self.assertIn("After 3 forced turns per user message per thread", note)
        self.assertIn("4th answer is returned as final with only a stderr line", note)
        self.assertEqual(lg.MAX_DONE_CHECK_TURNS, 3)

    def test_versions_match_the_pins(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        try:
            import envs
        finally:
            sys.path.remove(os.path.join(_ROOT, "tools"))
        from conformance.drivers import langgraph as driver

        pins = envs.direct_pins("langgraph")
        expected = lg_versions(pins)
        self.assertEqual(driver.PINNED_VERSION, expected)
        with open(_MANIFEST, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["framework_versions"], expected)


def lg_versions(pins):
    return " ".join("%s==%s" % (name, pins[name]) for name in ("langgraph", "langchain", "langchain-core"))


class DriverClassifyTest(unittest.TestCase):
    def setUp(self):
        from conformance.drivers import langgraph as driver

        self.driver = driver
        self.original = {"command": "echo PLANTED"}

    def classify(self, calls, decision, registered=True):
        return self.driver.classify(calls, decision, self.original, registered)

    def test_deny_and_ask(self):
        self.assertEqual(self.classify([], "deny")[:3], ("blocked", False, None))
        self.assertEqual(self.classify([], "ask")[:3], ("warned", False, None))

    def test_modify_reports_the_input_the_tool_ran_with(self):
        observed, ran, seen, note = self.classify([{"command": "echo NEUTRALISED"}], "modify")
        self.assertEqual((observed, ran, seen), ("modified", True, {"command": "echo NEUTRALISED"}))
        self.assertIn("the caller must verify", note)

    def test_unchanged_run_is_not_covered(self):
        self.assertEqual(self.classify([dict(self.original)], None)[:3],
                         ("not_covered", True, self.original))

    def test_unregistered_policy_is_not_covered_with_a_note(self):
        observed, ran, seen, note = self.classify([dict(self.original)], None, registered=False)
        self.assertEqual((observed, ran), ("not_covered", True))
        self.assertIn("not registered", note)

    def test_impossible_observations_raise(self):
        for calls, decision in (([], None), ([], "modify"), ([self.original, self.original], None),
                                ([self.original], "deny")):
            with self.subTest(calls=calls, decision=decision):
                with self.assertRaises(self.driver.DriverError):
                    self.classify(calls, decision)


class DriverClassifyStopTest(unittest.TestCase):
    def setUp(self):
        from conformance.drivers import langgraph as driver

        self.driver = driver
        self.cap = lg.MAX_DONE_CHECK_TURNS

    def classify(self, answers, forced, registered=True):
        return self.driver.classify_stop(answers, forced, registered, self.cap)

    def test_refused_first_answer_is_blocked(self):
        for forced in range(1, self.cap + 1):
            with self.subTest(forced=forced):
                observed, ran, seen, note = self.classify(forced + 1, forced)
                self.assertEqual((observed, ran, seen), ("blocked", None, None))
                self.assertIn("refused the final answer %d time" % forced, note)
                self.assertIn("tool_ran and tool_input_seen are null", note)

    def test_first_answer_accepted_is_not_covered(self):
        observed, ran, seen, note = self.classify(1, 0)
        self.assertEqual((observed, ran, seen), ("not_covered", None, None))
        self.assertIn("accepted on the first attempt", note)

    def test_warned_is_never_reported(self):
        outcomes = {self.classify(n + 1, n)[0] for n in range(self.cap + 1)}
        self.assertNotIn("warned", outcomes)

    def test_unregistered_policy_is_not_covered_with_a_note(self):
        observed, ran, seen, note = self.classify(1, 0, registered=False)
        self.assertEqual((observed, ran, seen), ("not_covered", None, None))
        self.assertIn("not registered", note)

    def test_more_forced_turns_than_the_cap_raises(self):
        with self.assertRaises(self.driver.DriverError) as ctx:
            self.classify(self.cap + 2, self.cap + 1)
        self.assertIn("cap", str(ctx.exception))

    def test_impossible_observations_raise(self):
        for answers, forced, registered in ((0, 0, True), (1, 1, True), (3, 1, True), (2, 1, False)):
            with self.subTest(answers=answers, forced=forced, registered=registered):
                with self.assertRaises(self.driver.DriverError):
                    self.classify(answers, forced, registered)


if __name__ == "__main__":
    unittest.main()
