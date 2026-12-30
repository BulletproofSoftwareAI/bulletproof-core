"""Audit records name the person, inside the hash of a bp-chain v1 chain."""

import copy
import json
import os
import subprocess
import sys
import unittest

from bulletproof_core import audit
from bulletproof_core.decide import Outcome, decide
from bulletproof_core.events import CoreEvent, EventKind, Person, SchemaError, ToolCategory, ToolRef
from bulletproof_core.verdict import ALLOW, Decision, Verdict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_BEFORE = os.path.join(_ROOT, "tests", "golden", "person", "chain_before.jsonl")
SHA = "ab" * 32
TS = "2026-12-24T10:00:00.000000Z"
UNKNOWN = {"id": None, "assurance": "unknown"}
ALICE = {"id": "alice", "assurance": "self-declared"}
BOB = {"id": "bob", "assurance": "self-declared"}


def _event(person=Person("alice"), **changes):
    fields = dict(kind=EventKind.PRE_TOOL, session_id="sess-1", framework="claude_code", adapter_version="0",
                  build_id="build-1", tool_use_id="toolu-1", person=person,
                  tool=ToolRef("Bash", ToolCategory.SHELL, {"command": "echo top-secret-input"}))
    fields.update(changes)
    return CoreEvent(**fields)


def _before():
    with open(_BEFORE, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def _chain():
    event = _event()
    denied = Outcome(verdict=Verdict(Decision.DENY, reason="free text", policy="p"), person=event.person)
    rows = [audit.seal(audit.decision_record(event, denied), ts=TS)]
    rows.append(audit.seal(audit.approval_record(event, granted=True, content_sha256=SHA, approver=Person("bob")),
                           rows[-1], ts=TS))
    rows.append(audit.seal(audit.decision_record(_event(Person()), decide(_event(Person()), [])), rows[-1], ts=TS))
    return rows


class RecordTest(unittest.TestCase):
    def test_a_decision_names_the_person(self):
        event = _event()
        for outcome, want in ((decide(event, []), "allow"),
                              (Outcome(verdict=Verdict(Decision.DENY, reason="r", policy="p")), "deny"),
                              (decide(event, None), "refused")):
            record = audit.decision_record(event, outcome)
            self.assertEqual((record["type"], record["outcome"], record["person"]), ("decision", want, ALICE))
        self.assertEqual((record["build_id"], record["session_id"], record["tool_use_id"]),
                         ("build-1", "sess-1", "toolu-1"))

    def test_no_person_is_written_as_unknown(self):
        for person in (None, Person()):
            event = _event(person)
            self.assertEqual(audit.decision_record(event, decide(event, []))["person"], UNKNOWN)
            record = audit.approval_record(event, granted=False, content_sha256=SHA)
            self.assertEqual((record["person"], record["attrs"]["requested_by"]), (UNKNOWN, UNKNOWN))

    def test_an_approval_names_the_approver_and_who_asked(self):
        record = audit.approval_record(_event(), granted=True, content_sha256=SHA, approver=Person("bob"))
        self.assertEqual((record["type"], record["outcome"], record["person"]), ("approval", "granted", BOB))
        self.assertEqual((record["attrs"]["requested_by"], record["attrs"]["content_sha256"]), (ALICE, SHA))
        self.assertEqual(audit.approval_record(_event(), granted=False, content_sha256=SHA)["outcome"], "refused")

    def test_records_hold_no_tool_input_and_no_free_text(self):
        text = json.dumps(_chain())
        self.assertNotIn("top-secret-input", text)
        self.assertNotIn("free text", text)

    def test_bad_arguments_raise(self):
        for kwargs in ({"granted": "yes"}, {"granted": 1}, {"content_sha256": "AB" * 32}, {"content_sha256": SHA + "\n"},
                       {"content_sha256": None}, {"approver": "bob"},
                       {"approver": {"id": "bob", "assurance": "verified"}}):
            with self.subTest(kwargs), self.assertRaises(SchemaError):
                audit.approval_record(_event(), **dict({"granted": True, "content_sha256": SHA}, **kwargs))
        with self.assertRaises(SchemaError):
            audit.decision_record(_event(), Outcome())

    def test_a_forged_verified_person_is_not_recorded(self):
        forged = Person("mallory")
        object.__setattr__(forged, "assurance", "verified")
        event = _event()
        with self.assertRaises(SchemaError):
            audit.approval_record(event, granted=True, content_sha256=SHA, approver=forged)
        with self.assertRaises(SchemaError):
            audit.decision_record(event, Outcome(verdict=ALLOW, person=forged))

    def test_hostile_event_text_can_be_sealed(self):
        event = _event(session_id="s\udcff\0" + "x" * 100000,
                       tool=ToolRef("T\ud800" + "y" * 100000, ToolCategory.OTHER, {}))
        row = audit.seal(audit.decision_record(event, decide(event, [])), ts=TS)
        self.assertEqual(audit.verify([row]), [])
        self.assertLess(len(json.dumps(row)), 4000)


class ChainTest(unittest.TestCase):
    def test_a_chain_from_before_the_change_verifies(self):
        # The two published test vectors of the bp-chain v1 format.
        rows = _before()
        self.assertFalse(any("person" in row for row in rows))
        self.assertEqual(audit.verify(rows), [])
        self.assertEqual([audit.row_hash(row) for row in rows], [row["hash"] for row in rows])

    def test_new_rows_continue_an_old_chain(self):
        rows = _before()
        event = _event()
        rows.append(audit.seal(audit.decision_record(event, decide(event, [])), rows[-1], ts=TS))
        self.assertEqual((rows[-1]["seq"], rows[-1]["chain"], rows[-1]["person"]), (3, "governance", ALICE))
        self.assertEqual(audit.verify(rows), [])

    def test_a_new_chain_verifies_after_a_json_round_trip(self):
        rows = _chain()
        self.assertEqual([row["seq"] for row in rows], [1, 2, 3])
        self.assertEqual(audit.verify(json.loads(json.dumps(rows))), [])
        self.assertEqual(audit.verify([]), [])

    def test_changing_the_person_is_detected(self):
        def set_person(value):
            return lambda row: row.__setitem__("person", value)

        changes = {
            "id": lambda row: row["person"].__setitem__("id", "mallory"),
            "assurance": lambda row: row["person"].__setitem__("assurance", "verified"),
            "unknown": set_person(UNKNOWN),
            "null": set_person(None),
            "removed": lambda row: row.pop("person"),
            "extra key": lambda row: row["person"].__setitem__("name", "Alice"),
        }
        for i in (0, 1):
            for label, change in changes.items():
                with self.subTest(label, row=i + 1):
                    rows = copy.deepcopy(_chain())
                    change(rows[i])
                    self.assertEqual(audit.verify(rows), ["row %d: hash does not match its content" % (i + 1)])
        rows = _chain()
        rows[1]["attrs"]["requested_by"]["id"] = "mallory"
        self.assertEqual(audit.verify(rows), ["row 2: hash does not match its content"])

    def test_adding_a_person_to_an_old_row_is_detected(self):
        rows = _before()
        rows[0]["person"] = ALICE
        self.assertEqual(audit.verify(rows), ["row 1: hash does not match its content"])

    def test_rehashing_one_row_breaks_the_next(self):
        rows = _chain()
        rows[0]["person"]["id"] = "mallory"
        rows[0]["hash"] = audit.row_hash(rows[0])
        self.assertEqual(audit.verify(rows), ["row 2: prev_hash is not the hash of the row before"])

    def test_a_rehashed_last_row_is_not_detected(self):
        # A limit of a chain without a signature, stated in docs/person.md.
        rows = _chain()[:2]
        rows[1]["person"] = {"id": "mallory", "assurance": "self-declared"}
        rows[1]["hash"] = audit.row_hash(rows[1])
        self.assertEqual(audit.verify(rows), [])

    def test_a_person_seal_refuses_is_a_problem_even_when_rehashed(self):
        record = audit.decision_record(_event(), decide(_event(), []))
        for value in ({"id": "bob", "assurance": "verified"}, {"id": "bob", "assurance": "unknown"},
                      {"id": "", "assurance": "self-declared"}, None, "bob", {"id": "bob"}, {"id": [], "assurance": {}}):
            for where in ("person", "requested_by"):
                with self.subTest(str(value), where=where):
                    rows = _chain()[:2]
                    (rows[1] if where == "person" else rows[1]["attrs"])[where] = value
                    rows[1]["hash"] = audit.row_hash(rows[1])
                    problems = audit.verify(rows)
                    self.assertEqual(len(problems), 1)
                    self.assertTrue(problems[0].startswith("row 2: names a person that cannot be recorded: "))
                    with self.assertRaises(SchemaError):
                        audit.seal(record, rows[1], ts=TS)

    def test_dropped_swapped_and_malformed_rows_are_problems(self):
        rows = _chain()
        for bad in (rows[1:], [rows[0], rows[2]], [rows[1], rows[0]], [None], ["x"], [{}], [dict(rows[0], v=True)],
                    [dict(rows[0], seq=1.0)], [dict(rows[0], x=1.5)], [dict(rows[0], hash=None)],
                    [{"seq": 1, "prev_hash": "0" * 64, "hash": SHA, "elided": True}],
                    [rows[0], dict(rows[1], chain="other")], None, 7):
            self.assertTrue(audit.verify(bad), str(bad)[:60])
        deep = []
        for _ in range(100000):
            deep = [deep]
        self.assertTrue(audit.verify([dict(rows[0], x=deep)]))

    def test_seal_refuses_what_it_cannot_stand_behind(self):
        record = audit.decision_record(_event(), decide(_event(), []))
        bad = [dict(record, person={"id": "alice", "assurance": "verified"}), dict(record, person=None),
               {k: v for k, v in record.items() if k != "person"}, dict(record, seq=9), dict(record, hash=SHA),
               dict(record, elided=True),
               dict(record, x=1.5), dict(record, x="\udcff"), {}, None,
               dict(record, attrs={"requested_by": {"id": "bob", "assurance": "verified"}})]
        for value in bad:
            with self.subTest(str(value)[:80]), self.assertRaises(SchemaError):
                audit.seal(value, ts=TS)
        tampered = dict(_chain()[0], outcome="allow")
        for previous in (tampered, {}, "x"):
            with self.assertRaises(SchemaError):
                audit.seal(record, previous, ts=TS)
        for ts in ("", "yesterday", "2026-12-24T10:00:00Z", 5, "2026-99-99T99:99:99.000000Z",
                   "2026-02-30T10:00:00.000000Z"):
            with self.assertRaises(SchemaError):
                audit.seal(record, ts=ts)

    def test_a_prev_hash_that_no_chain_can_have_is_a_problem_of_the_row_itself(self):
        record = audit.decision_record(_event(), decide(_event(), []))
        rows = _chain()
        for i, value in ((0, SHA), (0, ""), (1, ""), (1, "x"), (1, "AB" * 32), (1, SHA + "\n")):
            with self.subTest(value, row=i + 1):
                row = dict(rows[i], prev_hash=value)
                row["hash"] = audit.row_hash(row)
                with self.assertRaises(SchemaError):
                    audit.seal(record, row, ts=TS)
                self.assertEqual(len(audit.verify(rows[:i] + [row])), 1)

    def test_seal_stamps_the_time_and_leaves_its_input_alone(self):
        record = audit.decision_record(_event(), decide(_event(), []))
        before = copy.deepcopy(record)
        row = audit.seal(record)
        self.assertEqual(record, before)
        self.assertRegex(row["ts"], r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\Z")
        self.assertEqual(audit.verify([row]), [])

    def test_canonical_form_is_the_formats(self):
        # Keys sort by UTF-16 code units: U+1F600 (a surrogate pair) before U+FB33.
        self.assertEqual(audit.canonical({"\ufb33": 1, "\U0001f600": True, "a": [None, "\u00e9\n"]}),
                         '{"a":[null,"\u00e9\\n"],"\U0001f600":true,"\ufb33":1}'.encode("utf-8"))

    def test_the_hook_does_not_import_the_audit_module(self):
        code = ("import sys; sys.path.insert(0, %r); import bulletproof_core.adapters.codex_hook; "
                "print([m for m in ('bulletproof_core.audit', 'hashlib', 'datetime') if m in sys.modules])"
                % os.path.join(_ROOT, "src"))
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual((done.stdout.strip(), done.stderr), ("[]", ""))


if __name__ == "__main__":
    unittest.main()
