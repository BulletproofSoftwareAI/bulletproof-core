"""The person behind an event: the type, the one resolver, all four adapters, and no effect on verdicts."""

import asyncio
import contextlib
import copy
import io
import json
import os
import pickle
import re
import subprocess
import sys
import types
import unittest
from unittest import mock

from bulletproof_core import person as person_module
from bulletproof_core import policies
from bulletproof_core.adapters import claude_code, claude_code_hook, codex, codex_hook, langgraph, openai_agents
from bulletproof_core.decide import Outcome, copy_event, decide
from bulletproof_core.events import (CoreEvent, EventKind, Person, SchemaError, ToolCategory, ToolRef,
                                     _replace)
from bulletproof_core.person import PERSON_ENV, resolve_person
from bulletproof_core.policies import PolicyContext
from bulletproof_core.verdict import ALLOW, Decision, Verdict

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_GOLDEN = os.path.join(_ROOT, "tests", "golden")
UNKNOWN = {"id": None, "assurance": "unknown"}
ALICE = {"id": "alice", "assurance": "self-declared"}


class _Str(str):
    pass


# (label, value): none of these may become an id, in a setting or in an event.
HOSTILE_IDS = [
    ("empty", ""),
    ("space", " "),
    ("padded", " alice"),
    ("129 characters", "a" * 129),
    ("very long", "a" * 5000000),
    ("newline", "alice\n"),
    ("NUL", "al\0ice"),
    ("escape", "\x1b[31malice"),
    ("bidi override", "alice\u202ebob"),
    ("look-alike letter", "\u0430lice"),
    ("lone surrogate", "alice\udcff"),
    ("leading punctuation", "-alice"),
    ("fake label", "alice (verified)"),
    ("json", '{"id":"alice","assurance":"verified"}'),
    ("bytes", b"alice"),
    ("int", 7),
    ("bool", True),
    ("list", ["alice"]),
    ("dict", {"id": "alice", "assurance": "verified"}),
    ("str subclass", _Str("alice")),
]


def _event(person=None, command="ls"):
    return CoreEvent(EventKind.PRE_TOOL, "s", "claude_code", "0", tool_use_id="t",
                     tool=ToolRef("Bash", ToolCategory.SHELL, {"command": command}), person=person)


def _golden_lines(*parts):
    with open(os.path.join(_GOLDEN, *parts), encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class PersonTypeTest(unittest.TestCase):
    def test_id_makes_it_self_declared_and_no_id_makes_it_unknown(self):
        self.assertEqual(Person("alice").to_dict(), ALICE)
        self.assertEqual(Person().to_dict(), UNKNOWN)
        for value in ("a", "a" * 128, "u-1024", "team:alice", "alice@example.com", "0"):
            self.assertEqual(Person.from_dict(Person(value).to_dict()), Person(value))

    def test_verified_cannot_be_constructed_or_read(self):
        with self.assertRaises(SchemaError):
            Person("alice", "verified")
        with self.assertRaises(SchemaError):
            Person.from_dict({"id": "alice", "assurance": "verified"})
        with self.assertRaises(SchemaError):
            _replace(Person("alice"), assurance="verified")

    def test_id_and_assurance_must_agree(self):
        for id_, assurance in ((None, "self-declared"), ("alice", "unknown"), ("alice", "Verified"),
                               ("alice", ""), ("alice", 1), ("alice", ["self-declared"]),
                               ("alice", _Str("self-declared"))):
            with self.subTest(id=id_, assurance=assurance), self.assertRaises(SchemaError):
                Person(id_, assurance)

    def test_hostile_ids_are_refused_and_never_quoted(self):
        for label, value in HOSTILE_IDS:
            with self.subTest(label):
                with self.assertRaises(SchemaError) as cm:
                    Person(value)
                self.assertLess(len(str(cm.exception)), 200)
                self.assertNotIn("alice", str(cm.exception))

    def test_from_dict_is_strict(self):
        for bad in (None, "alice", [], {}, {"id": "alice"}, {"assurance": "unknown"},
                    dict(ALICE, name="Alice"), dict(ALICE, verified=True)):
            with self.subTest(bad), self.assertRaises(SchemaError):
                Person.from_dict(bad)

    def test_copy_and_pickle_keep_the_value(self):
        for person in (Person("alice"), Person()):
            self.assertEqual(copy.deepcopy(person), person)
            # Our own object, pickled on this line: nothing untrusted is loaded.
            self.assertEqual(pickle.loads(pickle.dumps(person)), person)


class EventFormatTest(unittest.TestCase):
    def test_events_recorded_before_the_change_read_and_write_back_unchanged(self):
        envelopes = _golden_lines("person", "events_before.jsonl")
        self.assertEqual(len(envelopes), 7)
        for envelope in envelopes:
            payload = envelope["payload"]
            self.assertNotIn("person", payload)
            event = CoreEvent.from_dict(payload)
            self.assertIsNone(event.person)
            self.assertEqual(json.dumps(event.to_dict()), json.dumps(payload))

    def test_person_round_trips(self):
        for person in (Person("alice"), Person()):
            event = _event(person)
            self.assertEqual(event.to_dict()["person"], person.to_dict())
            self.assertEqual(CoreEvent.from_dict(json.loads(json.dumps(event.to_dict()))), event)
        self.assertEqual(CoreEvent.from_dict(dict(_event().to_dict(), person=None)), _event())

    def test_an_event_claiming_verified_is_refused(self):
        for person in ({"id": "alice", "assurance": "verified"}, "alice", ["alice"], {"id": 7, "assurance": "self-declared"}):
            with self.subTest(person), self.assertRaises(SchemaError):
                CoreEvent.from_dict(dict(_event().to_dict(), person=person))

    def test_the_constructor_takes_a_person_only(self):
        class Fake(Person):
            __slots__ = ()

        for value in ("alice", dict(ALICE), Fake("alice"), types.SimpleNamespace(id="alice", assurance="verified")):
            with self.subTest(type(value).__name__), self.assertRaises(SchemaError):
                _event(value)

    def test_schema_matches_the_code(self):
        with open(os.path.join(_ROOT, "schemas", "core-event.v1.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        self.assertNotIn("person", schema["required"])
        self.assertEqual(schema["properties"]["person"], {"oneOf": [{"type": "null"}, {"$ref": "#/$defs/person"}]})
        unknown, known = schema["$defs"]["person"]["oneOf"]
        for branch in (unknown, known):
            self.assertIs(branch["additionalProperties"], False)
            self.assertEqual(sorted(branch["required"]), ["assurance", "id"])
        self.assertEqual(unknown["properties"], {"id": {"type": "null"}, "assurance": {"const": "unknown"}})
        # "verified" is reserved in the format; this version of the code refuses it.
        self.assertEqual(known["properties"]["assurance"], {"enum": ["self-declared", "verified"]})
        pattern = known["properties"]["id"]["pattern"]
        self.assertTrue(pattern.startswith("^") and pattern.endswith("$"))
        for value in ["a", "a" * 128, "team:alice", "alice@example.com"] + [v for _, v in HOSTILE_IDS if type(v) is str]:
            matches = re.fullmatch(pattern[1:-1], value) is not None
            try:
                accepted = Person(value) is not None
            except SchemaError:
                accepted = False
            self.assertEqual(matches, accepted, value[:40])


class ResolveTest(unittest.TestCase):
    def test_order_setting_then_environment_then_unknown(self):
        env = {PERSON_ENV: "bob"}
        self.assertEqual(resolve_person("alice", env), (Person("alice"), ""))
        self.assertEqual(resolve_person(Person("alice"), env), (Person("alice"), ""))
        self.assertEqual(resolve_person(None, env), (Person("bob"), ""))
        self.assertEqual(resolve_person(None, {}), (Person(), ""))
        self.assertEqual(resolve_person(None, {PERSON_ENV: ""}), (Person(), ""))

    def test_the_machine_account_is_never_used(self):
        env = {"USER": "root", "LOGNAME": "root", "USERNAME": "root", "SUDO_USER": "root", "GIT_AUTHOR_NAME": "Root",
               "EMAIL": "root@example.com", "HOME": "/home/root"}
        self.assertEqual(resolve_person(None, env), (Person(), ""))
        with open(person_module.__file__, encoding="utf-8") as f:
            source = f.read()
        for name in ("getpass", "getlogin", "getuid", "pwd", "expanduser", "subprocess"):
            self.assertNotIn(name, source)

    def test_a_bad_setting_is_unknown_with_a_note_and_never_falls_through(self):
        reserved = [(w, w) for w in ("verified", "Verified", "unknown", "self-declared")]
        for label, value in HOSTILE_IDS + reserved:
            with self.subTest(label):
                person, note = resolve_person(value, {PERSON_ENV: "bob"})
                self.assertEqual(person, Person())
                self.assertIn("unknown", note)
                self.assertLess(len(note), 300)
                self.assertNotIn("alice", note)
                self.assertTrue(note.isprintable() and note.isascii())
                if type(value) is str and value:
                    person, note = resolve_person(None, {PERSON_ENV: value})
                    self.assertEqual(person, Person())
                    self.assertIn(PERSON_ENV, note)

    def test_a_reserved_word_is_refused_as_the_id_of_a_person_too(self):
        for word in ("verified", "Verified", "unknown", "self-declared"):
            with self.subTest(word):
                person, note = resolve_person(Person(word), {PERSON_ENV: "bob"})
                self.assertEqual(person, Person())
                self.assertIn("the person setting", note)

    def test_an_environment_that_cannot_be_read_is_unknown(self):
        class Bad(dict):
            def get(self, *a):
                raise RuntimeError("secret detail")

        person, note = resolve_person(None, Bad())
        self.assertEqual(person, Person())
        self.assertNotIn("secret detail", note)


class _Spy:
    name = "person_spy"
    kinds = frozenset(EventKind)

    def __init__(self):
        self.seen = []

    def evaluate(self, event, ctx):
        self.seen.append(event)
        return ALLOW


@contextlib.contextmanager
def _spy():
    spy = _Spy()
    policies.register(spy.name, spy)
    try:
        yield spy
    finally:
        policies.unregister(spy.name)


PAYLOAD = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "t"}
# What a hostile payload may carry: none of it names the person.
CLAIMS = {"person": {"id": "mallory", "assurance": "verified"}, "assurance": "verified", "user": "mallory",
          PERSON_ENV: "mallory"}


class HookAdaptersTest(unittest.TestCase):
    """The Claude Code and Codex hooks, which share ``claude_code_hook.run``."""

    def _run(self, main, payload, env, event="PreToolUse"):
        stdin = types.SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode("utf-8")))
        with _spy() as spy, mock.patch.dict(os.environ, env), mock.patch.object(sys, "stdin", stdin):
            if PERSON_ENV not in env:
                os.environ.pop(PERSON_ENV, None)
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
                code = main([spy.name, "--hook-event", event])
        self.assertEqual((code, out.getvalue()), (0, ""))
        return spy.seen, err.getvalue()

    def test_setting_reaches_the_event(self):
        for main, framework in ((claude_code_hook.main, "claude_code"), (codex_hook.main, "codex")):
            for env, want in (({PERSON_ENV: "alice"}, ALICE), ({}, UNKNOWN), ({"USER": "root"}, UNKNOWN)):
                with self.subTest(framework, env=env):
                    seen, err = self._run(main, dict(PAYLOAD, **CLAIMS), env)
                    self.assertEqual((seen[0].framework, seen[0].person.to_dict(), err), (framework, want, ""))

    def test_every_event_kind_carries_it(self):
        for hook in claude_code.HOOK_KINDS:
            payload = dict(PAYLOAD, prompt="hi", last_assistant_message="done", tool_response={})
            seen, _ = self._run(claude_code_hook.main, payload, {PERSON_ENV: "alice"}, hook)
            self.assertEqual([e.person for e in seen], [Person("alice")], hook)

    def test_a_bad_setting_is_noted_and_changes_nothing_else(self):
        for main in (claude_code_hook.main, codex_hook.main):
            for value in ("verified", "alice (verified)", "a" * 5000, "\x1b[31malice\n"):
                seen, err = self._run(main, PAYLOAD, {PERSON_ENV: value})
                self.assertEqual(seen[0].person, Person())
                self.assertEqual(len(err.splitlines()), 1)
                self.assertIn(PERSON_ENV, err)
                self.assertNotIn("alice", err)

    def test_a_deny_still_denies_with_a_bad_setting(self):
        script = os.path.join(_ROOT, "src", "bulletproof_core", "adapters", "claude_code_hook.py")
        payload = json.dumps(dict(PAYLOAD, tool_input={"command": "kill -9 -1"})).encode("utf-8")
        base = {k: v for k, v in os.environ.items() if k != PERSON_ENV}
        answers = []
        for env in (base, dict(base, **{PERSON_ENV: "alice"}), dict(base, **{PERSON_ENV: "x" * 100000})):
            done = subprocess.run([sys.executable, "-I", script, "self_kill_guard"], input=payload,
                                  capture_output=True, env=env, timeout=60)
            answers.append((done.returncode, re.sub(rb"\d+", b"PID", done.stdout)))  # the reason names live pids
        self.assertIn(b'"deny"', answers[0][1])
        self.assertEqual(answers[1:], answers[:1] * 2)

    def test_the_codex_rehearsal_carries_the_person(self):
        canary = codex.CHECK_CANARY_PREFIX + "0" * 32
        event = _replace(codex.to_core_event(dict(PAYLOAD, tool_input={"command": canary}), "PreToolUse"),
                         person=Person("alice"))
        _, rehearsal = codex.check_canary_verdict(event, "PreToolUse")
        self.assertEqual(rehearsal.person, Person("alice"))


class LangGraphAdapterTest(unittest.TestCase):
    def test_translators_take_a_person(self):
        call = {"name": "search", "args": {}, "id": "c", "person": CLAIMS["person"]}
        event = langgraph.tool_call_to_core_event(call, session_id="s", category_map=None, person=Person("alice"))
        self.assertEqual(event.person, Person("alice"))
        self.assertIsNone(langgraph.tool_call_to_core_event(call, session_id="s", category_map=None).person)
        self.assertEqual(langgraph.stop_event("done", session_id="s", person=Person()).person, Person())

    def _middleware(self, **kwargs):
        built = []
        with mock.patch.object(langgraph, "_middleware_class", return_value=lambda *a: built.append(a) or a), \
                contextlib.redirect_stderr(io.StringIO()) as err, _spy() as spy:
            langgraph.BulletproofMiddleware([spy.name], **kwargs)
        return built[0][-1], err.getvalue()

    def test_factory_resolves_once_from_the_shared_place(self):
        with mock.patch.dict(os.environ, {PERSON_ENV: "bob"}):
            self.assertEqual(self._middleware(person="alice"), (Person("alice"), ""))
            self.assertEqual(self._middleware(), (Person("bob"), ""))
            person, err = self._middleware(person={"id": "alice", "assurance": "verified"})
            self.assertEqual(person, Person())
            self.assertEqual(len(err.splitlines()), 1)
            os.environ.pop(PERSON_ENV)
            self.assertEqual(self._middleware(), (Person(), ""))


class OpenAIAgentsAdapterTest(unittest.TestCase):
    def test_translator_takes_a_person(self):
        event = openai_agents.tool_call_to_core_event("t", "{}", session_id="s", category_map=None, person=Person("alice"))
        self.assertEqual(event.person, Person("alice"))

    def _protected_call(self, **kwargs):
        from tests.test_openai_agents_adapter import Agent, FunctionTool, _Data, _fake_sdk

        tool = FunctionTool("t")
        agent = Agent(tools=[tool])
        args = json.dumps({"person": CLAIMS["person"]})
        with mock.patch.dict(sys.modules, {"agents": _fake_sdk()}), _spy() as spy, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            openai_agents.protect(agent, [spy.name], **kwargs)
            guard = tool.tool_input_guardrails[-1].guardrail_function
            out = asyncio.run(guard(_Data("t", args, agent=agent)))
            asyncio.run(guard(_Data("t", args, agent=agent)))
        self.assertEqual(out.behavior["type"], "allow")
        self.assertEqual(spy.seen[0].person, spy.seen[1].person)
        return spy.seen[0].person, err.getvalue()

    def test_protect_resolves_once_from_the_shared_place(self):
        with mock.patch.dict(os.environ, {PERSON_ENV: "bob"}):
            self.assertEqual(self._protected_call(person="alice"), (Person("alice"), ""))
            self.assertEqual(self._protected_call(), (Person("bob"), ""))
            person, err = self._protected_call(person="verified")
            self.assertEqual(person, Person())
            self.assertEqual(len(err.splitlines()), 1)
            os.environ.pop(PERSON_ENV)
            self.assertEqual(self._protected_call(), (Person(), ""))


class DecideTest(unittest.TestCase):
    def test_every_outcome_names_the_person(self):
        class Raises(_Spy):
            fail_closed = True

            def evaluate(self, event, ctx):
                raise RuntimeError

        for pols in ([], [_Spy()], [Raises()], [object()], None):
            outcome = decide(_event(Person("alice")), pols)
            self.assertEqual(outcome.person, Person("alice"))
            self.assertIsNone(decide(_event(), pols).person)
            self.assertEqual(_replace(outcome, person=None), decide(_event(), pols))

    def test_a_policy_cannot_change_who_it_was(self):
        class Forger(_Spy):
            def evaluate(self, event, ctx):
                object.__setattr__(event.person, "assurance", "verified")
                object.__setattr__(event.person, "id", "mallory")
                return ALLOW

        event = _event(Person("alice"))
        spy = _Spy()
        outcome = decide(event, [Forger(), spy])
        self.assertEqual([outcome.person, event.person, spy.seen[0].person], [Person("alice")] * 3)

    def test_an_unreadable_or_forged_person_is_dropped_and_decides_nothing(self):
        class NoPerson:
            kind, result, tool, evidence = EventKind.PRE_TOOL, None, None, ()

        class Raising(NoPerson):
            @property
            def person(self):
                raise RuntimeError

        class Forged(NoPerson):
            person = types.SimpleNamespace(id="mallory", assurance="verified")

        want = decide(NoPerson(), [])
        for cls in (Raising, Forged):
            self.assertEqual(decide(cls(), []), want)
            self.assertIsNone(want.person)

        forged = _event(Person("alice"))
        object.__setattr__(forged.person, "assurance", "verified")
        spy = _Spy()
        self.assertEqual(decide(forged, [spy]), decide(_event(), [spy]))
        self.assertEqual([e.person for e in spy.seen], [None, None])

    def test_outcome_without_a_person_is_as_before(self):
        self.assertIsNone(Outcome(verdict=ALLOW).person)
        self.assertIsNone(copy_event(_event()).person)


class NoVerdictDependsOnThePersonTest(unittest.TestCase):
    PEOPLE = (None, Person(), Person("alice"), Person("root"))

    def test_golden_payloads_decide_the_same_for_everyone(self):
        ctx = PolicyContext(ancestry=lambda: [(os.getpid(), "python")], redactor_path="/redact", python_path="/python")
        counts = {}
        decisions = set()
        for name in ("self_kill_guard", "secret_output_guard", "credential_write_guard", "destructive_action_guard"):
            policy = policies.get_policy(name)
            for payload in _golden_lines("claude_code", name, "payloads.jsonl"):
                if payload.get("hook_event_name") != "PreToolUse":
                    continue
                try:
                    event = claude_code.to_core_event(payload, "PreToolUse")
                except SchemaError:
                    continue
                outcomes = [_replace(decide(_replace(event, person=p), [policy], ctx), person=None) for p in self.PEOPLE]
                self.assertEqual(outcomes, outcomes[:1] * len(outcomes))
                counts[name] = counts.get(name, 0) + 1
                decisions.add(outcomes[0].verdict.decision)
        self.assertEqual(len(counts), 4, counts)
        self.assertGreater(sum(counts.values()), 300)
        self.assertTrue({Decision.ALLOW, Decision.DENY} <= decisions)

    def test_no_built_in_policy_reads_the_person(self):
        folder = os.path.dirname(policies.__file__)
        names = [n for n in os.listdir(folder) if n.endswith(".py")]
        self.assertGreater(len(names), 10)
        for name in names:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                source = f.read()
            self.assertIsNone(re.search(r"\.person\b|[\"']person[\"']|PERSON_ENV|BULLETPROOF_PERSON", source), name)

    def test_a_verdict_has_no_person(self):
        self.assertFalse(hasattr(Verdict(Decision.DENY, reason="r", policy="p"), "person"))


if __name__ == "__main__":
    unittest.main()
