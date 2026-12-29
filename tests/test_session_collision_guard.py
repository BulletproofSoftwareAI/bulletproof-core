"""The ``session_collision_guard`` policy: decisions, state, and the Claude Code parity replay.

The core replay always runs (``tools/session_collision_golden.py replay --core``). The
baseline self-check needs a governance checkout that has the guard as recorded (0.6.0):
point ``BULLETPROOF_GOVERNANCE_GUARDS`` at its ``guards`` directory to run it.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_TOOLS = os.path.join(_ROOT, "tools")
for _p in (_SRC, _TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bulletproof_core.adapters import claude_code_hook  # noqa: E402
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef  # noqa: E402
from bulletproof_core.policies import PolicyContext, get_policy  # noqa: E402
from bulletproof_core.policies import session_collision_guard as scg  # noqa: E402
from bulletproof_core.verdict import Decision  # noqa: E402

_BASELINE_ENV = "BULLETPROOF_GOVERNANCE_GUARDS"
T0 = 1800000000.5


def _event(kind, name, category, tool_input, session="sA"):
    return CoreEvent(kind=kind, session_id=session, framework="test", adapter_version="0",
                     tool=ToolRef(name=name, category=category, input=tool_input))


class Box(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="scg-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.file = os.path.join(self.root, "a.txt")
        with open(self.file, "w") as fh:
            fh.write("one\n")
        os.utime(self.file, (T0 - 100, T0 - 100))
        self.state = os.path.join(self.root, "state")
        self.now = T0

    def ctx(self, env=None, state_dir=None):
        env = {"SESSION_COLLISION_STATE": self.state} if env is None else env
        return PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable,
                             env=env, state_dir=state_dir or "", clock=lambda: self.now)

    def read(self, ctx, session="sA"):
        return scg.POLICY.evaluate(_event(EventKind.POST_TOOL, "Read", ToolCategory.FILE_READ,
                                          {"file_path": self.file}, session), ctx)

    def write(self, ctx, session="sA", category=ToolCategory.FILE_WRITE, name="Write"):
        return scg.POLICY.evaluate(_event(EventKind.PRE_TOOL, name, category,
                                          {"file_path": self.file, "content": "x"}, session), ctx)

    def change_file(self):
        with open(self.file, "w") as fh:
            fh.write("changed by someone else\n")
        os.utime(self.file, (T0 + 1, T0 + 1))

    def rows(self, name):
        path = os.path.join(self.state, name)
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [json.loads(line) for line in fh if line.strip()]


class Decisions(Box):
    def test_registered_as_a_built_in(self):
        self.assertIs(get_policy("session_collision_guard"), scg.POLICY)
        self.assertEqual(scg.POLICY.kinds, frozenset({EventKind.PRE_TOOL, EventKind.POST_TOOL}))

    def test_stale_read_is_denied_when_enforcing(self):
        ctx = self.ctx({"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": "1"})
        self.assertEqual(self.read(ctx).decision, Decision.ALLOW)
        self.change_file()
        self.now = T0 + 42
        v = self.write(ctx)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertTrue(v.reason.startswith("SESSION COLLISION GUARD\n\nSTALE READ: you read this file 42s ago"))
        self.assertEqual(self.rows("shadow.jsonl")[0]["mode"], "enforce")

    def test_the_session_s_own_write_is_not_somebody_else_s(self):
        ctx = self.ctx({"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": "1"})
        for category, name in ((ToolCategory.FILE_WRITE, "Write"), (ToolCategory.FILE_EDIT, "Edit")):
            self.read(ctx)
            self.assertEqual(self.write(ctx, category=category, name=name).decision, Decision.ALLOW)
            self.change_file()
            scg.POLICY.evaluate(_event(EventKind.POST_TOOL, name, category,
                                       {"file_path": self.file}), ctx)
            self.assertEqual(self.write(ctx, category=category, name=name).decision, Decision.ALLOW)
            with open(self.file, "a") as fh:   # somebody else
                fh.write("and more\n")
            verdict = self.write(ctx, category=category, name=name)
            self.assertEqual(verdict.decision, Decision.DENY)
            self.assertIn("a background job or a shell command wrote it", verdict.reason)

    def test_shadow_mode_allows_and_logs(self):
        ctx = self.ctx()
        self.read(ctx)
        self.change_file()
        self.assertEqual(self.write(ctx).decision, Decision.ALLOW)
        self.assertEqual(self.rows("shadow.jsonl")[0]["mode"], "shadow")
        self.assertEqual(len(self.rows("writes.jsonl")), 1)

    def test_concurrent_writer_from_another_session(self):
        ctx = self.ctx({"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": "1",
                        "SESSION_COLLISION_WINDOW_S": "60"})
        self.assertEqual(self.write(ctx, "sessionB-xyz").decision, Decision.ALLOW)
        self.now = T0 + 60
        v = self.write(ctx, "sA", ToolCategory.FILE_EDIT, "Edit")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("CONCURRENT WRITER: session sessionB wrote this path 60s ago.", v.reason)
        self.now = T0 + 200
        self.assertEqual(self.write(ctx, "sC").decision, Decision.ALLOW)  # outside the window

    def test_no_state_directory_means_no_state_and_allow(self):
        ctx = self.ctx(env={}, state_dir="")
        self.assertIsNone(scg.settings(ctx))
        self.read(ctx)
        self.change_file()
        self.assertEqual(self.write(ctx).decision, Decision.ALLOW)
        self.assertFalse(os.path.exists(self.state))
        bare = PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable)
        self.assertIsNone(scg.settings(bare))

    def test_host_state_dir_gives_the_subdirectory(self):
        ctx = self.ctx(env={}, state_dir=os.path.join(self.root, "host-state"))
        self.write(ctx)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "host-state", "session-collision",
                                                    "writes.jsonl")))

    def test_a_state_path_that_is_a_file_allows_silently(self):
        with open(self.state, "w") as fh:
            fh.write("x")
        ctx = self.ctx({"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": "1"})
        self.assertEqual(self.write(ctx).decision, Decision.ALLOW)

    def test_other_tools_and_kinds_are_allowed(self):
        ctx = self.ctx({"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": "1"})
        bash = _event(EventKind.PRE_TOOL, "Bash", ToolCategory.SHELL, {"command": "ls"})
        self.assertEqual(scg.POLICY.evaluate(bash, ctx).decision, Decision.ALLOW)
        stop = CoreEvent(kind=EventKind.STOP, session_id="sA", framework="t", adapter_version="0")
        self.assertEqual(scg.POLICY.evaluate(stop, ctx).decision, Decision.ALLOW)
        self.assertEqual(self.rows("writes.jsonl"), [])

    def test_window_and_enforce_values(self):
        for raw, want in (("60", 60), (" 60 ", 60), ("0", 900), ("-5", 900), ("abc", 900), (None, 900)):
            env = {"SESSION_COLLISION_STATE": self.state}
            if raw is not None:
                env["SESSION_COLLISION_WINDOW_S"] = raw
            self.assertEqual(scg.settings(self.ctx(env)).window_s, want, raw)
        for raw, want in (("1", True), ("true", False), ("1 ", False), ("", False)):
            env = {"SESSION_COLLISION_STATE": self.state, "SESSION_COLLISION_ENFORCE": raw}
            self.assertEqual(scg.settings(self.ctx(env)).enforce, want, raw)

    def test_absent_session_is_recorded_as_null(self):
        ctx = self.ctx()
        self.write(ctx, session="")
        self.assertIsNone(self.rows("writes.jsonl")[0]["session"])


class StateSafety(Box):
    def test_a_symlinked_state_file_is_not_written_through(self):
        os.makedirs(self.state)
        victim = os.path.join(self.root, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("keep me\n")
        for name in ("writes.jsonl", "shadow.jsonl"):
            os.symlink(victim, os.path.join(self.state, name))
        ctx = self.ctx()
        self.read(ctx)
        self.change_file()
        self.assertEqual(self.write(ctx).decision, Decision.ALLOW)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "keep me\n")

    def test_a_symlinked_reads_file_is_not_written_through(self):
        os.makedirs(self.state)
        victim = os.path.join(self.root, "victim.json")
        with open(victim, "w") as fh:
            fh.write("{}")
        os.symlink(victim, os.path.join(self.state, "reads-sA.tmp"))
        self.read(self.ctx())
        with open(victim) as fh:
            self.assertEqual(fh.read(), "{}")
        self.assertFalse(os.path.exists(os.path.join(self.state, "reads-sA.json")))

    def test_new_state_files_are_the_owner_s_only(self):
        self.addCleanup(os.umask, os.umask(0))
        ctx = self.ctx()
        self.read(ctx)
        self.change_file()
        self.write(ctx)
        for name in ("reads-sA.json", "writes.jsonl", "shadow.jsonl"):
            mode = os.stat(os.path.join(self.state, name)).st_mode & 0o777
            self.assertEqual(mode, 0o600, name)


class HostEnvTest(unittest.TestCase):
    def test_a_context_copies_any_mapping_into_a_host_env(self):
        from bulletproof_core.policies import HostEnv
        src = {"HIDDEN_NAME": "hidden-value-123"}
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="", env=src)
        self.assertIsInstance(ctx.env, HostEnv)
        self.assertNotIn("hidden-value", repr(ctx))
        hash(ctx)
        src.clear()
        self.assertEqual(ctx.env.get("HIDDEN_NAME"), "hidden-value-123")
        same = HostEnv({"A": "1"})
        self.assertIs(PolicyContext(ancestry=lambda: [], redactor_path="", python_path="", env=same).env, same)
        self.assertIsNone(PolicyContext(ancestry=lambda: [], redactor_path="", python_path="").env)
        with self.assertRaises(TypeError):
            HostEnv(0)

    def test_the_mapping_base_is_collections_abc_mapping(self):
        import collections.abc
        from bulletproof_core.policies import base
        self.assertIs(base._Mapping, collections.abc.Mapping)

    def test_it_is_a_mapping(self):
        from collections.abc import Mapping
        from bulletproof_core.policies import HostEnv
        env = HostEnv({"A": "1", "B": "2"})
        self.assertIsInstance(env, Mapping)
        self.assertEqual(sorted(env.values()), ["1", "2"])
        self.assertEqual(env, {"A": "1", "B": "2"})
        self.assertEqual(hash(env), hash(HostEnv({"B": "2", "A": "1"})))
        with self.assertRaises(TypeError):
            env._data["A"] = "3"
        import pickle
        self.assertEqual(pickle.loads(pickle.dumps(env)), env)

    def test_repr_shows_no_value_and_it_hashes(self):
        from bulletproof_core.policies import HostEnv
        env = HostEnv({"HIDDEN_NAME": "hidden-value-123", "A": "1"})
        self.assertEqual(env.get("A"), "1")
        self.assertEqual(env["HIDDEN_NAME"], "hidden-value-123")
        self.assertNotIn("hidden-value", repr(env))
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="", env=env)
        self.assertNotIn("hidden-value", repr(ctx))
        hash(ctx)
        self.assertEqual(env, HostEnv({"A": "1", "HIDDEN_NAME": "hidden-value-123"}))
        with self.assertRaises(AttributeError):
            env.x = 1

    def test_it_is_a_snapshot(self):
        from bulletproof_core.policies import HostEnv
        src = {"A": "1"}
        env = HostEnv(src)
        src["A"] = "2"
        self.assertEqual(env.get("A"), "1")


class Harness(unittest.TestCase):
    def setUp(self):
        import session_collision_golden as golden
        self.golden = golden

    def test_cases_must_match_the_payloads_one_to_one(self):
        payloads = [{"id": "a"}, {"id": "b"}]
        self.golden.check_ids([{"id": "a"}, {"id": "b"}], payloads)
        for cases in ([], [{"id": "a"}], [{"id": "a"}, {"id": "a"}], [{"id": "b"}, {"id": "a"}],
                      [{"id": "a"}, {"id": "b"}, {"id": "b"}]):
            with self.assertRaises(ValueError):
                self.golden.check_ids(cases, payloads)
        with self.assertRaises(ValueError):
            self.golden.check_ids([], [])

    def test_snapshot_compares_bytes_and_records_directories(self):
        root = os.path.realpath(tempfile.mkdtemp(prefix="scg-snap-"))
        self.addCleanup(shutil.rmtree, root, True)
        os.mkdir(os.path.join(root, "empty"))
        with open(os.path.join(root, "f"), "wb") as fh:
            fh.write(b"\xff\xfe")
        one = self.golden.snapshot(root)
        with open(os.path.join(root, "f"), "wb") as fh:
            fh.write(b"\xff\xfd")
        self.assertNotEqual(one, self.golden.snapshot(root))
        self.assertEqual(one["empty"], {"type": "dir"})
        # A file whose text spells a link or a digest never equals one.
        os.remove(os.path.join(root, "f"))
        os.symlink("target", os.path.join(root, "f"))
        link = self.golden.snapshot(root)
        os.remove(os.path.join(root, "f"))
        with open(os.path.join(root, "f"), "w") as fh:
            fh.write("<link>target")
        self.assertNotEqual(link, self.golden.snapshot(root))
        self.assertEqual(link["f"], {"type": "link", "target": "target"})

    def test_fixtures_must_be_reproducible_and_consistent(self):
        step = {"clock": 1, "hook_event": "PreToolUse", "payload": {
            "session_id": "s", "hook_event_name": "PostToolUse", "tool_name": "Read",
            "tool_input": {"file_path": "{ROOT}/work/a"}}}
        for case in ({"id": "x", "steps": [step]},
                     {"id": "x", "steps": [], "setup": {"files": {"work/a": {"content": "x"}}}},
                     {"id": "x", "steps": [], "env": {"SESSION_COLLISION_STATE": None}},
                     {"id": "x", "steps": [], "env": {"SESSION_COLLISION_ENFORCE": 1}}):
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.golden.run_case(case, sys.executable, lambda step: [])

    def test_the_state_override_is_seeded(self):
        box = self.golden.Sandbox({"id": "x", "steps": [], "env": {"SESSION_COLLISION_STATE": "{ROOT}/custom"},
                                   "setup": {"state": {"writes.jsonl": "{}\n"}}})
        try:
            self.assertTrue(os.path.isfile(os.path.join(box.root, "custom", "writes.jsonl")))
            self.assertEqual(box.env["SESSION_COLLISION_STATE"], os.path.join(box.root, "custom"))
        finally:
            box.close()

    def test_fixtures_cannot_leave_the_sandbox(self):
        for case in ({"id": "x", "steps": [], "setup": {"files": {"../out": {"content": "x"}}}},
                     {"id": "x", "steps": [], "setup": {"files": {"/tmp/out": {"content": "x"}}}},
                     {"id": "x", "steps": [], "setup": {"state": {"../../out": "x"}}},
                     {"id": "x", "steps": [], "env": {"HOME": "/"}},
                     {"id": "x", "steps": [], "env": {"SESSION_COLLISION_STATE": "/tmp/elsewhere"}},
                     {"id": "x", "steps": [], "env": {"SESSION_COLLISION_STATE": "{ROOT}/../x/../state"}},
                     {"id": "x", "steps": [{"clock": 1, "hook_event": "PostToolUse", "payload": {
                         "session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}}]},
                     {"id": "x", "steps": [{"clock": 1, "hook_event": "PostToolUse", "payload": {
                         "session_id": "s", "tool_name": "Read",
                         "tool_input": {"file_path": "{ROOT}/work/../../x"}}}]}):
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.golden.run_case(case, sys.executable, lambda step: [])


# The governance guard's scan and trim, copied verbatim apart from taking the log path,
# the cutoff and the cap as arguments. The policy reads less of the log than these; the
# tests below check, on generated logs, that it gets exactly what these get.
def _guard_scan(writes_log, path_str, session_id, cutoff):
    hit = None
    try:
        with open(writes_log) as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict) or row.get("path") != path_str:
                    continue
                if row.get("session") == session_id:
                    continue
                if row.get("at", 0) >= cutoff:
                    hit = row
    except OSError:
        return None
    return hit


def _guard_trim(writes_log, cap):
    try:
        with open(writes_log) as fh:
            lines = fh.read().splitlines()
        if len(lines) > cap:
            with open(writes_log, "w") as fh:
                fh.write("\n".join(lines[-cap:]) + "\n")
    except OSError:
        pass


def _outcome(fn, *args):
    """What a call gave, comparable across implementations: its value's repr, or that it
    raised. The type is not compared: on any exception the policy allows and records
    nothing, as the guard does, and when a log both fails to decode and has a row that
    raises, which comes first differs (the guard decodes as it reads lines, the policy
    decodes the whole log before it parses any)."""
    try:
        return ("value", repr(fn(*args)))
    except Exception:  # noqa: BLE001 - any exception is the same outcome
        return ("raised",)


_NOW = 1800000000.0
_WINDOW = 900
_TARGETS = ("/w/src/app.py", "/w/app/[id]/page.tsx", '/w/a "quoted" name.txt', "/w/back\\slash.txt",
            "/w/caf\u00e9.txt", "/w/new\nline.txt", "/w/\u2028sep.txt", "/w/x", "rel/path.md")
_SESSIONS = ("sA", "sB", "sC-long-session-id", None, "", "7")


def _random_line(rng, target):
    """One line of a writes log as bytes (no terminator): mostly rows like the guard's,
    plus every shape that can make json.loads, the path test or the "at" test behave
    differently: escapes, duplicate keys, nesting, wrong types, junk and separators."""
    path = target if rng.random() < 0.5 else rng.choice(_TARGETS + ("/w/other.py", target + "x"))
    session = rng.choice(_SESSIONS)
    at = rng.choice((_NOW - _WINDOW - 1, _NOW - _WINDOW, _NOW - 5, _NOW + 3, 0, -1.5, 10 ** 20))
    row = {"at": at, "session": session, "path": path, "tool": rng.choice(("Write", "Edit", None))}
    kind = rng.randrange(20)
    if kind < 8:
        text = json.dumps(row)
    elif kind == 8:
        text = json.dumps(row, ensure_ascii=False)
    elif kind == 9:  # the path spelt with escapes: same value, different text
        text = json.dumps(row).replace(json.dumps(path), '"' + "".join("\\u%04x" % ord(c) for c in path) + '"')
    elif kind == 10:  # duplicate "path" keys: the last one counts
        other = rng.choice(("/w/other.py", target))
        text = '{"path": %s, "at": %s, "session": %s, "path": %s}' % (
            json.dumps(other), json.dumps(at), json.dumps(session), json.dumps(path))
    elif kind == 11:  # an "at" that cannot be compared with a number
        row["at"] = rng.choice(("soon", [1], {"t": 1}, None, True))
        text = json.dumps(row)
    elif kind == 12:  # valid JSON that is not a row
        text = json.dumps(rng.choice(([path], path, 3, None, {"row": row}, {"path": [path]})))
    elif kind == 13:  # junk, some of it holding the quoted path
        text = rng.choice(("", "   ", "{", '{"path": %s' % json.dumps(path), "not json " + json.dumps(path),
                           json.dumps(row) + " trailing", json.dumps(row)[:-1], "\t" + json.dumps(row) + " "))
    elif kind == 14:  # deep nesting: RecursionError on some Pythons, ValueError on others
        # 900-1100 brackets the RecursionError limit of CPython 3.9-3.11's default.
        depth = rng.choice((600, 3000, 50000, rng.randrange(900, 1100)))
        text = rng.choice(("[" * depth, '{"a":' * depth, "[" * depth + json.dumps(path) + "]" * depth))
    elif kind == 15:  # characters str.splitlines() breaks at, raw inside the line
        sep = rng.choice(("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"))
        text = json.dumps(row, ensure_ascii=False).replace('"tool"', '"t%sool"' % sep)
    elif kind == 16:  # spacing the guard never writes
        text = json.dumps(row, separators=(" , ", " : ")).replace("{", "{ ", 1)
    elif kind == 17:  # a long line with brackets inside strings only
        text = json.dumps(dict(row, note="[" * 700))
    elif kind == 18:
        text = json.dumps(row).replace("/", "\\/")
    else:
        text = json.dumps(row, sort_keys=True)
    data = text.encode("utf-8", "surrogatepass")
    if rng.random() < 0.01:
        data += b"\xff"  # not UTF-8: reading the log fails, for both
    return data


def _random_log(rng, target, lines):
    out = bytearray()
    for _ in range(lines):
        out += _random_line(rng, target) + rng.choice((b"\n", b"\n", b"\n", b"\r\n", b"\r"))
    if out and rng.random() < 0.3:
        out = out.rstrip(b"\r\n")  # no final line break
    return bytes(out)


class ScanAndTrimMatchTheGuard(unittest.TestCase):
    """The policy's scan and trim against the guard's own code, on generated logs."""

    def setUp(self):
        import random

        self.rng = random.Random(20261221)
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="scg-diff-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.settings = scg.Settings(self.root, False, _WINDOW, lambda: _NOW)
        self.log = self.settings.writes_log

    def put(self, data):
        with open(self.log, "wb") as fh:
            fh.write(data)

    def test_the_scan_finds_what_the_guard_finds(self):
        checked = 0
        for i in range(500):
            target = self.rng.choice(_TARGETS)
            data = _random_log(self.rng, target, self.rng.choice((0, 1, 3, 20, 200)))
            # Some logs are mostly this path, so the per-line branch runs too.
            if i % 5 == 0:
                data += b"\n".join(json.dumps({"at": _NOW, "session": "sB", "path": target}).encode()
                                   for _ in range(40))
            self.put(data)
            for session in _SESSIONS:
                # Both called through one lambda frame, so both parse at the same stack depth.
                want = _outcome(lambda: _guard_scan(self.log, target, session, _NOW - _WINDOW))
                got = _outcome(lambda: scg._recent_other_writer(self.settings, target, session)[0])
                self.assertEqual(got, want, (i, target, session, data[:300]))
                checked += 1
        self.assertEqual(checked, 3000)

    def test_the_trim_writes_what_the_guard_writes(self):
        for i in range(400):
            cap = self.rng.choice((1, 2, 5, 20))
            data = _random_log(self.rng, "/w/x", self.rng.choice((0, 1, cap, cap + 1, cap + 7, 60)))
            if b"\xff" in data:
                continue  # an unreadable log stops the scan before the trim runs
            self.put(data)
            _guard_trim(self.log, cap)
            with open(self.log, "rb") as fh:
                want = fh.read()
            # The policy's trim, three ways: with no scan, after a scan of the same log
            # plus one appended row (the normal path), and after a scan of other text.
            appended = json.dumps({"at": _NOW, "session": "sA", "path": "/w/x", "tool": "Write"}) + "\n"
            self.put(data)
            try:
                scanned = scg._recent_other_writer(self.settings, "/w/x", "sA")[1]
            except Exception:  # noqa: BLE001 - the policy stops before its trim
                scanned = None
            for how in ("cold", "scanned", "stale"):
                if how == "scanned" and scanned is None:
                    continue
                self.put(data)
                before = {"cold": None, "scanned": scanned, "stale": scg._LogText("{}\n" * 3, 3)}[how]
                with unittest.mock.patch.object(scg, "MAX_WRITES_KEPT", cap):
                    scg._trim_writes(self.settings, before)
                with open(self.log, "rb") as fh:
                    self.assertEqual(fh.read(), want, (i, how, cap, data[:300]))
            if scanned is None:
                continue
            # And the scan-append-trim sequence the policy runs, against the guard's.
            self.put(data)
            before = scanned
            with open(self.log, "a") as fh:
                fh.write(appended)
            with unittest.mock.patch.object(scg, "MAX_WRITES_KEPT", cap):
                scg._trim_writes(self.settings, before)
            with open(self.log, "rb") as fh:
                got = fh.read()
            self.put(data)
            with open(self.log, "a") as fh:
                fh.write(appended)
            _guard_trim(self.log, cap)
            with open(self.log, "rb") as fh:
                self.assertEqual(got, fh.read(), (i, "append", cap, data[:300]))

    def test_a_low_recursion_limit_turns_the_shortcut_off(self):
        # A nested row the shortcut would skip, then a recent write of the path by another
        # session. Where the nesting raises RecursionError (a low limit on CPython 3.9 to
        # 3.11), the guard fails open on the first row; the scan must too, not skip it and
        # find the second. Elsewhere both parse it and find the second row. The malformed
        # row also needs the room json takes to build its error.
        row = json.dumps({"at": _NOW - 1, "session": "sB", "path": "/w/x", "tool": "Write"})
        here = 0
        frame = sys._getframe()
        while frame is not None:
            here, frame = here + 1, frame.f_back
        old = sys.getrecursionlimit()
        safe_before = scg._nesting_is_safe()
        for nested in ("[" * 200 + "0" + "]" * 200, "[" * 511 + "1.5", '{"a":' * 300):
            self.put((nested + "\n" + row + "\n").encode())
            for extra in (150, 400, 505, 515, 525, 560, 600):
                results = []
                try:
                    sys.setrecursionlimit(here + extra)
                    results.append(scg._nesting_is_safe())
                    results.append(_outcome(lambda: _guard_scan(self.log, "/w/x", "sA", _NOW - _WINDOW)))
                    results.append(_outcome(lambda: scg._recent_other_writer(self.settings, "/w/x", "sA")[0]))
                finally:
                    sys.setrecursionlimit(old)
                safe, want, got = results
                self.assertEqual(got, want, (nested[:12], extra))
                self.assertFalse(safe, extra)  # under _DEEP + _MARGIN of headroom
                if sys.version_info < (3, 12) and extra == 150:  # the limit governs json there
                    self.assertEqual(want, ("raised",))
        self.assertEqual(scg._nesting_is_safe(), safe_before)

    def test_the_shortcut_needs_the_c_scanner_and_is_taken_with_room(self):
        import json.scanner

        here = 0
        frame = sys._getframe()
        while frame is not None:
            here, frame = here + 1, frame.f_back
        old = sys.getrecursionlimit()
        release = not hasattr(sys, "gettotalrefcount") and sys.platform not in ("wasi", "emscripten")
        try:
            sys.setrecursionlimit(here + 2000)
            # Plenty of room on a release build with the C scanner: the shortcut is taken.
            self.assertEqual(scg._nesting_is_safe(), release and json.scanner.c_make_scanner is not None)
            # json's pure-Python scanner spends several frames per level: a 511-level row
            # can raise where the C scanner would not, so the shortcut must be off, and the
            # scan must match the guard on that row followed by a hit.
            row = json.dumps({"at": _NOW - 1, "session": "sB", "path": "/w/x", "tool": "Write"})
            self.put(("[" * 511 + "0" + "]" * 511 + "\n" + row + "\n").encode())
            sys.setrecursionlimit(here + 1000)
            py_scanner = json.scanner.py_make_scanner(json._default_decoder)
            with unittest.mock.patch.object(json._default_decoder, "scan_once", py_scanner):
                self.assertFalse(scg._nesting_is_safe())
                want = _outcome(lambda: _guard_scan(self.log, "/w/x", "sA", _NOW - _WINDOW))
                got = _outcome(lambda: scg._recent_other_writer(self.settings, "/w/x", "sA")[0])
            self.assertEqual(got, want)
            self.assertEqual(want, ("raised",))
        finally:
            sys.setrecursionlimit(old)

    def test_a_log_at_the_cap_is_scanned_and_trimmed_like_the_guard(self):
        rows = [json.dumps({"at": _NOW - k, "session": "s%d" % (k % 7), "path": "/w/f%d" % (k % 300),
                            "tool": "Write"}) for k in range(scg.MAX_WRITES_KEPT)]
        data = ("\n".join(rows) + "\n").encode()
        for target in ("/w/f5", "/w/f299", "/w/none"):
            self.put(data)
            want = _outcome(_guard_scan, self.log, target, "s1", _NOW - _WINDOW)
            got, before = scg._recent_other_writer(self.settings, target, "s1")
            self.assertEqual(("value", repr(got)), want)
            with open(self.log, "a") as fh:
                fh.write(json.dumps({"at": _NOW, "session": "s1", "path": target, "tool": "Write"}) + "\n")
            scg._trim_writes(self.settings, before)
            with open(self.log, "rb") as fh:
                got_bytes = fh.read()
            self.put(data)
            with open(self.log, "a") as fh:
                fh.write(json.dumps({"at": _NOW, "session": "s1", "path": target, "tool": "Write"}) + "\n")
            _guard_trim(self.log, scg.MAX_WRITES_KEPT)
            with open(self.log, "rb") as fh:
                self.assertEqual(got_bytes, fh.read())
            self.assertEqual(got_bytes.count(b"\n"), scg.MAX_WRITES_KEPT)


class Hook(unittest.TestCase):
    def test_claude_code_state_dir_is_under_home(self):
        old = os.environ.get("HOME")
        os.environ["HOME"] = "/h/user"
        try:
            self.assertEqual(claude_code_hook.claude_code_state_dir(), "/h/user/.claude/state")
        finally:
            if old is None:
                del os.environ["HOME"]
            else:
                os.environ["HOME"] = old

    def test_the_hook_passes_its_environment_and_state(self):
        root = os.path.realpath(tempfile.mkdtemp(prefix="scg-hook-"))
        self.addCleanup(shutil.rmtree, root, True)
        hook = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
        payload = {"session_id": "sA", "hook_event_name": "PreToolUse", "tool_name": "Write",
                   "tool_input": {"file_path": os.path.join(root, "f"), "content": "x"}}
        env = {"HOME": root, "PATH": "/usr/bin:/bin"}
        out = subprocess.run([sys.executable, "-I", hook, "session_collision_guard"],
                             input=json.dumps(payload).encode(), capture_output=True, env=env, timeout=60)
        self.assertEqual((out.returncode, out.stdout), (0, b""))
        default = os.path.join(root, ".claude", "state", "session-collision", "writes.jsonl")
        self.assertTrue(os.path.isfile(default))
        env["SESSION_COLLISION_STATE"] = os.path.join(root, "custom")
        subprocess.run([sys.executable, "-I", hook, "session_collision_guard"],
                       input=json.dumps(payload).encode(), capture_output=True, env=env, timeout=60)
        self.assertTrue(os.path.isfile(os.path.join(root, "custom", "writes.jsonl")))


class Parity(unittest.TestCase):
    def test_core_replay_is_identical(self):
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "session_collision_golden.py"),
                              "replay", "--core", _ROOT], capture_output=True, text=True, timeout=900)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("51 cases (128 steps): identical=51 mismatch=0", out.stdout)

    def test_baseline_self_check(self):
        guards = os.environ.get(_BASELINE_ENV)
        guard = os.path.join(guards or "", "session_collision_guard.py")
        if not guards or not os.path.isfile(guard):
            self.skipTest("set %s to a governance guards directory that has session_collision_guard.py"
                          % _BASELINE_ENV)
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "session_collision_golden.py"),
                              "replay", "--guard", guard], capture_output=True, text=True, timeout=900)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
