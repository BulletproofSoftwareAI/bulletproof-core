import copy
import json
import random
import sys
import unittest
from unittest import mock

from bulletproof_core import events
from bulletproof_core.events import (
    CoreEvent,
    EventKind,
    FrozenInstanceError,
    SchemaError,
    ToolCategory,
    ToolRecord,
    ToolRef,
    cap_evidence,
    to_events_v1,
)


def _record(seq, output):
    return ToolRecord(
        seq=seq,
        category=ToolCategory.SHELL,
        name="Bash",
        input={"command": "echo %d" % seq},
        output=output,
        exit_status=0,
        ts="2026-12-15T00:00:%02dZ" % seq,
    )


def _depth(value):
    """How many dicts and lists ``value`` nests, each holding at most one item; no recursion."""
    depth = 0
    while isinstance(value, (dict, list)) and value:
        value = next(iter(value.values())) if isinstance(value, dict) else value[0]
        depth += 1
    return depth + (1 if isinstance(value, (dict, list)) else 0)


def _fuzz_json(rng, depth):
    """A random value of the JSON types, ``depth`` levels at most."""
    kinds = ["str", "int", "float", "bool", "none"] + (["dict", "list"] * 2 if depth else [])
    kind = rng.choice(kinds)
    if kind == "str":
        return "".join(rng.choice("ab\u00e9\u6f22\U0001f642\"\\\n") for _ in range(rng.randint(0, 6)))
    if kind == "int":
        return rng.choice([0, -1, 2 ** 70, rng.randint(-10 ** 6, 10 ** 6)])
    if kind == "float":
        return rng.choice([0.0, -0.0, 1.5, 1e300, float("inf"), float("nan"), rng.random()])
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "dict":
        return {"k%d" % rng.randint(0, 9): _fuzz_json(rng, depth - 1) for _ in range(rng.randint(0, 4))}
    return [_fuzz_json(rng, depth - 1) for _ in range(rng.randint(0, 4))]


def _containers(value):
    """The ids of every dict and list in ``value``."""
    seen, stack = set(), [value]
    while stack:
        v = stack.pop()
        if isinstance(v, (dict, list)) and id(v) not in seen:
            seen.add(id(v))
            stack.extend(v.values() if isinstance(v, dict) else v)
    return seen


def _pre_tool_event():
    return CoreEvent(
        kind=EventKind.PRE_TOOL,
        session_id="sess-1",
        framework="claude_code",
        adapter_version="0.1.0.dev0",
        build_id="build-1",
        tool_use_id="toolu-1",
        agent_id="agent-1",
        parent_agent_id="agent-0",
        tool=ToolRef(
            name="Bash",
            category=ToolCategory.SHELL,
            input={"command": "ls -la", "timeout": 5},
        ),
        evidence=(
            _record(1, "first output"),
            ToolRecord(
                seq=2,
                category=ToolCategory.FILE_WRITE,
                name="Write",
                input={"file_path": "a.txt", "content": "x"},
                output="",
                exit_status=None,
                ts="2026-12-15T00:00:02Z",
            ),
        ),
    )


class EventsTest(unittest.TestCase):
    def test_round_trip(self):
        e = _pre_tool_event()
        self.assertEqual(CoreEvent.from_dict(e.to_dict()), e)

    def test_from_dict_rejects_unknown_kind(self):
        d = _pre_tool_event().to_dict()
        d["kind"] = "bogus"
        with self.assertRaises(SchemaError):
            CoreEvent.from_dict(d)

    def test_events_v1_envelope_has_only_six_keys(self):
        e = _pre_tool_event()
        env = to_events_v1(e, "bulletproof-core", "2026-12-15T00:00:00Z")
        self.assertEqual(
            set(env),
            {"category", "type", "payload", "source", "timestamp", "correlation_id"},
        )
        self.assertEqual(env["correlation_id"], e.session_id)

    def test_events_v1_empty_session_gives_null_correlation(self):
        # events/v1: correlation_id is a non-empty string or null.
        e = events._replace(_pre_tool_event(), session_id="")
        env = to_events_v1(e, "bulletproof-core", "2026-12-15T00:00:00Z")
        self.assertIsNone(env["correlation_id"])
        self.assertEqual(env["payload"]["session_id"], "")

    def test_cap_evidence_newest_first(self):
        records = [_record(i, "x" * 40000) for i in (1, 2, 3)]
        with mock.patch.object(events, "EVIDENCE_CAP_TOTAL", 100000):
            kept = cap_evidence(records)
        self.assertEqual([r.seq for r in kept], [2, 3])

        (single,) = cap_evidence([_record(1, "y" * 70000)])
        self.assertEqual(len(single.output.encode("utf-8")), 65536)

    def test_from_dict_deep_nesting_translates(self):
        depth = 2000
        # The 3.9 C decoder needs more than the default limit to parse 2000 levels.
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(max(limit, depth * 3))
        try:
            nested = json.loads("[" * depth + "]" * depth)
        finally:
            sys.setrecursionlimit(limit)
        d = _pre_tool_event().to_dict()
        d["result"] = nested
        result = CoreEvent.from_dict(d).result
        self.assertEqual(_depth(result), depth)
        self.assertIsNot(result, nested)

    def test_copy_json_any_depth(self):
        for depth in (600, 5000, 100000):
            with self.subTest(depth=depth):
                value = "x"
                for _ in range(depth):
                    value = {"a": [value]}
                copied = events._copy_json(value)
                self.assertEqual(_depth(copied), 2 * depth)
                a, b = value, copied
                while not isinstance(a, str):
                    self.assertIsNot(a, b)
                    self.assertEqual(type(a), type(b))
                    a, b = (a["a"], b["a"]) if isinstance(a, dict) else (a[0], b[0])
                self.assertEqual(b, "x")

    def test_copy_json_equals_deepcopy_on_fuzzed_json(self):
        rng = random.Random(4)
        for i in range(500):
            value = _fuzz_json(rng, 6)
            with self.subTest(case=i):
                copied = events._copy_json(value)
                expected = copy.deepcopy(value)
                # In a list, == compares items by identity first, so a NaN
                # equals itself: deepcopy returns the same float object.
                self.assertEqual([copied], [expected])
                # repr tells True from 1 and 1.0 from 1, which == does not.
                self.assertEqual(repr(copied), repr(expected))
                self.assertEqual(_containers(copied) & _containers(value), set())

    def test_copy_json_keeps_sharing_and_cycles_like_deepcopy(self):
        shared = [1, {"k": "v"}]
        value = {"a": shared, "b": [shared, shared]}
        value["self"] = value
        for copied in (events._copy_json(value), copy.deepcopy(value)):
            self.assertIs(copied["self"], copied)
            self.assertIs(copied["a"], copied["b"][0])
            self.assertIs(copied["b"][0], copied["b"][1])
            self.assertIsNot(copied["a"], shared)
            self.assertEqual(copied["a"], shared)

    def test_copy_json_other_types_use_deepcopy(self):
        inner = [1]
        value = {"t": (inner, 2), "l": inner, "e": EventKind.STOP}
        copied = events._copy_json(value)
        self.assertEqual(copied, copy.deepcopy(value))
        self.assertIs(copied["t"][0], copied["l"])
        self.assertIsNot(copied["l"], inner)
        self.assertIs(copied["e"], EventKind.STOP)
        deep = ()
        for _ in range(100000):
            deep = (deep,)
        with self.assertRaises(SchemaError) as ctx:
            events._copy_json({"t": deep})
        self.assertEqual(str(ctx.exception), "nesting too deep")

    def test_from_dict_accepts_whole_float_ints(self):
        d = _pre_tool_event().to_dict()
        d["evidence"][0]["seq"] = 1.0
        e = CoreEvent.from_dict(d)
        self.assertEqual(e.evidence[0].seq, 1)
        self.assertIs(type(e.evidence[0].seq), int)

    def test_frozen_fields_raise_frozen_instance_error_an_attribute_error(self):
        self.assertTrue(issubclass(FrozenInstanceError, AttributeError))
        e = _pre_tool_event()
        for obj, field in ((e, "session_id"), (e.tool, "input"), (e.evidence[0], "output")):
            with self.subTest(type=type(obj).__name__):
                with self.assertRaises(FrozenInstanceError):
                    setattr(obj, field, "x")
                with self.assertRaises(FrozenInstanceError):
                    delattr(obj, field)
                try:
                    setattr(obj, field, "x")
                except AttributeError:
                    pass
                else:
                    self.fail("setattr did not raise")
        self.assertEqual(e, _pre_tool_event())

    def test_from_dict_rejects_bool_and_fractional_ints(self):
        for bad in (True, False, 1.5, "1"):
            d = _pre_tool_event().to_dict()
            d["evidence"][0]["seq"] = bad
            with self.assertRaises(SchemaError, msg=repr(bad)):
                CoreEvent.from_dict(d)


if __name__ == "__main__":
    unittest.main()
