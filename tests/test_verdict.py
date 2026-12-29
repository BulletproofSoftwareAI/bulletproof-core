import json
import os
import unittest

from bulletproof_core.events import EventKind, SchemaError
from bulletproof_core.verdict import ALLOW, Decision, Enforcement, Verdict, combine

_SCHEMA = os.path.join(os.path.dirname(__file__), "..", "schemas", "verdict.v1.schema.json")


class VerdictTest(unittest.TestCase):
    def test_combine_precedence(self):
        allow = Verdict(Decision.ALLOW, policy="p_allow")
        modify = Verdict(Decision.MODIFY, updated_input={"command": "ls"}, policy="p_modify")
        ask = Verdict(Decision.ASK, reason="confirm", policy="p_ask")
        self.assertEqual(combine([allow, modify, ask]).decision, Decision.ASK)

        deny_a = Verdict(Decision.DENY, reason="first deny", policy="a")
        deny_b = Verdict(Decision.DENY, reason="second deny", policy="b")
        self.assertEqual(combine([modify, deny_a, deny_b]).reason, deny_a.reason)

        cont = Verdict(Decision.CONTINUE, reason="keep working")
        self.assertIs(combine([ask, cont, modify]), cont)
        self.assertIs(combine([cont, deny_b]), deny_b)

    def test_combine_continue_never_outranks_on_tool_events(self):
        allow = Verdict(Decision.ALLOW, policy="p_allow")
        modify = Verdict(Decision.MODIFY, updated_input={"command": "ls"}, policy="p_modify")
        ask = Verdict(Decision.ASK, reason="confirm", policy="p_ask")
        deny = Verdict(Decision.DENY, reason="no", policy="p_deny")
        cont = Verdict(Decision.CONTINUE, reason="keep working", policy="p_cont")
        for kind in (EventKind.PRE_TOOL, EventKind.POST_TOOL, "pre_tool"):
            with self.subTest(kind=kind):
                self.assertIs(combine([cont, ask], kind=kind), ask)
                self.assertIs(combine([ask, cont], kind=kind), ask)
                self.assertIs(combine([cont, modify], kind=kind), modify)
                self.assertIs(combine([cont, deny], kind=kind), deny)
                self.assertIs(combine([cont, allow], kind=kind), allow)
                self.assertIs(combine([allow, cont], kind=kind), allow)
                self.assertIs(combine([cont], kind=kind), cont)
                self.assertIs(combine([], kind=kind), ALLOW)

    def test_combine_keeps_the_old_precedence_for_other_kinds(self):
        ask = Verdict(Decision.ASK, reason="confirm")
        modify = Verdict(Decision.MODIFY, updated_input={"command": "ls"})
        cont = Verdict(Decision.CONTINUE, reason="keep working")
        for kind in (None, EventKind.STOP, EventKind.SUBAGENT_STOP, EventKind.PROMPT, EventKind.SESSION_START):
            with self.subTest(kind=kind):
                self.assertIs(combine([ask, cont, modify], kind=kind), cont)
        self.assertIs(combine([ask, cont, modify]), cont)

    def test_combine_empty_is_allow(self):
        self.assertIs(combine([]), ALLOW)
        self.assertEqual(ALLOW.decision, Decision.ALLOW)
        self.assertEqual(ALLOW.enforcement, Enforcement.BLOCKING)

    def test_decision_continue_member(self):
        self.assertEqual(Decision.CONTINUE.value, "continue")

    def test_round_trip(self):
        v = Verdict(
            Decision.MODIFY,
            reason="piped through redactor",
            updated_input={"command": "ls | redact"},
            context="ctx",
            notice="Output piped through the secret redactor",
            enforcement=Enforcement.ADVISORY,
            degraded=True,
            policy="secret_output",
        )
        self.assertEqual(Verdict.from_dict(v.to_dict()), v)
        self.assertEqual(Verdict.from_dict({"decision": "allow"}), ALLOW)

    def test_from_dict_malformed_raises_schema_error(self):
        bad = [
            None,
            [],
            "allow",
            {},
            {"decision": "bogus"},
            {"decision": 1},
            {"decision": "deny", "reason": 5},
            {"decision": "modify", "updated_input": []},
            {"decision": "allow", "context": 1},
            {"decision": "allow", "notice": []},
            {"decision": "allow", "enforcement": "strict"},
            {"decision": "allow", "degraded": "yes"},
            {"decision": "allow", "degraded": 0},
            {"decision": "allow", "policy": None},
            {"decision": "allow", "audit_id": "x"},
        ]
        for d in bad:
            with self.assertRaises(SchemaError, msg=repr(d)):
                Verdict.from_dict(d)

    def test_schema_matches_enums(self):
        with open(_SCHEMA, encoding="utf-8") as f:
            schema = json.load(f)
        self.assertEqual(schema["$id"], "urn:bulletproof:payload:verdict:v1")
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(set(schema["properties"]), set(ALLOW.to_dict()))
        self.assertEqual(schema["properties"]["decision"]["enum"], [d.value for d in Decision])
        self.assertEqual(
            schema["$defs"]["enforcement"]["enum"], [e.value for e in Enforcement]
        )


if __name__ == "__main__":
    unittest.main()
