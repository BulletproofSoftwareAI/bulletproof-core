"""The golden corpus recorder, the payload harvester and the committed corpus."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_TOOLS = os.path.join(_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import harvest_payloads  # noqa: E402
import record_golden  # noqa: E402

_GOLDEN = os.path.join(_ROOT, "tests", "golden")
_GUARDS = ("self_kill_guard", "secret_output_guard")

_ECHO_GUARD = """
import json, os, sys
p = json.loads(sys.stdin.buffer.read().decode("utf-8"))
sys.stdout.write(json.dumps({"command": p["tool_input"]["command"],
                             "pid": os.getpid(), "ppid": os.getppid()}))
"""


def _bash(command):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}}


def _read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class RecordTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-record-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _guard(self, source, name="stub_guard.py"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(source)
        return path

    def test_record_runs_guard_with_isolation(self):
        guard = self._guard("import sys\nprint(sys.flags.isolated)\n")
        cases = list(record_golden.record(guard, [_bash("ls")], sys.executable, {}))
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["stdout"], "1\n")
        self.assertEqual(cases[0]["exit"], 0)

    def test_record_substitutes_pid_tokens_and_keeps_the_payload(self):
        guard = self._guard(_ECHO_GUARD)
        payload = _bash("kill {SELF_PID} {PARENT_PID} {FOREIGN_PID}")
        (case,) = record_golden.record(guard, [payload], sys.executable, {})
        seen = json.loads(case["stdout"])
        self.assertEqual(seen["command"], "kill %d %d 999999" % (seen["pid"], seen["ppid"]))
        self.assertEqual(seen["ppid"], os.getpid())
        self.assertEqual(case["payload"], payload)
        self.assertEqual(payload["tool_input"]["command"], "kill {SELF_PID} {PARENT_PID} {FOREIGN_PID}")

    def test_record_caller_subst_overrides_defaults(self):
        guard = self._guard(_ECHO_GUARD)
        (case,) = record_golden.record(
            guard, [_bash("kill {FOREIGN_PID} {PARENT_NAME}")], sys.executable,
            {"FOREIGN_PID": "424242", "PARENT_NAME": "runner"})
        self.assertEqual(json.loads(case["stdout"])["command"], "kill 424242 runner")

    def test_record_passes_extra_args_after_the_script(self):
        guard = self._guard("import sys\nsys.stdin.read()\nprint(sys.argv[1:])\n")
        (case,) = record_golden.record(guard, [_bash("ls")], sys.executable, {},
                                       args=["pol", "--redactor", "/r.py"])
        self.assertEqual(case["stdout"], "['pol', '--redactor', '/r.py']\n")

    def test_case_literals_add_parent_name_only_for_its_token(self):
        machine = {"<PYTHON>": "/py"}
        self.assertEqual(record_golden.case_literals(_bash("pkill -x {PARENT_NAME}"), machine, "Python"),
                         {"<PYTHON>": "/py", "{PARENT_NAME}": "Python"})
        for command in ("python3 -c 1", None, ["{PARENT_NAME}"]):
            with self.subTest(command=command):
                self.assertEqual(record_golden.case_literals(_bash(command), machine, "Python"), machine)

    def test_identity_names_the_processes_as_ps_shows_them(self):
        # The guard quotes a pid's command from ps; the identity literals must be
        # that same text, for the guard itself and for its parent (this process).
        guard = self._guard(
            "import json, os, subprocess, sys\nsys.stdin.read()\n"
            "ps = lambda pid: subprocess.run(['%s', '-o', 'command=', '-p', str(pid)],"
            " capture_output=True, text=True).stdout.strip()\n"
            "sys.stdout.write(json.dumps({'self': ps(os.getpid()), 'parent': ps(os.getppid()),"
            " 'pid': os.getpid(), 'ppid': os.getppid()}))\n" % record_golden._PS)
        (case, identity), = record_golden.record_with_identity(
            guard, [_bash("ls")], sys.executable, {}, args=["pol", "--x"])
        seen = json.loads(case["stdout"])
        self.assertEqual(identity["{SELF_PID}"], str(seen["pid"]))
        self.assertEqual(identity["{PARENT_PID}"], str(seen["ppid"]))
        self.assertEqual(identity["{FOREIGN_PID}"], record_golden.FOREIGN_PID)
        self.assertEqual(identity["{SELF_COMMAND}"], seen["self"])
        self.assertEqual(identity["{PARENT_COMMAND}"], seen["parent"])
        self.assertTrue(seen["self"].endswith(" -I %s pol --x" % guard))

    def test_case_literals_carry_the_identity(self):
        identity = {"{SELF_PID}": "5", "{PARENT_PID}": "4"}
        self.assertEqual(record_golden.case_literals(_bash("ls"), {"<PYTHON>": "/py"}, "P", identity),
                         {"<PYTHON>": "/py", "{SELF_PID}": "5", "{PARENT_PID}": "4"})

    def test_record_passes_non_ascii_as_raw_utf8(self):
        guard = self._guard(
            "import sys\nsys.stdout.write(repr(sys.stdin.buffer.read()[-12:]))\n")
        (case,) = record_golden.record(guard, [_bash("echo \U0001f642漢")], sys.executable, {})
        self.assertIn("\\xf0\\x9f\\x99\\x82\\xe6\\xbc\\xa2", case["stdout"])

    def test_record_keeps_exit_code_and_drops_stderr(self):
        guard = self._guard("import sys\nsys.stderr.write('boom')\nsys.exit(3)\n")
        (case,) = record_golden.record(guard, [_bash("ls")], sys.executable, {})
        self.assertEqual(case, {"payload": _bash("ls"), "stdout": "", "exit": 3})

    def test_record_leaves_non_string_commands_alone(self):
        guard = self._guard(_ECHO_GUARD)
        for command in (None, ["kill", "{PARENT_PID}"], 7):
            with self.subTest(command=command):
                (case,) = record_golden.record(guard, [_bash(command)], sys.executable, {})
                self.assertEqual(json.loads(case["stdout"])["command"], command)

    def test_cli_writes_one_case_per_payload(self):
        guards_dir = os.path.join(self.tmp, "guards")
        os.makedirs(guards_dir)
        with open(os.path.join(guards_dir, "stub_guard.py"), "w", encoding="utf-8") as f:
            f.write("import sys\nsys.stdin.read()\nprint('ok')\n")
        payloads = os.path.join(self.tmp, "payloads.jsonl")
        out = os.path.join(self.tmp, "cases.jsonl")
        with open(payloads, "w", encoding="utf-8") as f:
            for command in ("ls", "echo é", "pwd"):
                f.write(json.dumps(_bash(command), ensure_ascii=False) + "\n")
        proc = subprocess.run(
            [sys.executable, "-I", os.path.join(_TOOLS, "record_golden.py"),
             "--guards-dir", guards_dir, "--guard", "stub_guard",
             "--in", payloads, "--out", out, "--python", sys.executable],
            capture_output=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cases = _read_jsonl(out)
        self.assertEqual([c["payload"] for c in cases], _read_jsonl(payloads))
        self.assertEqual({c["stdout"] for c in cases}, {"ok\n"})


class ScrubTest(unittest.TestCase):
    def test_plain_output_unchanged(self):
        for text in ("", "1\n", '{"hookSpecificOutput": {"permissionDecision": "deny"}}\n'):
            self.assertEqual(record_golden.scrub(text, {}), text)

    def test_ancestry_line(self):
        text = "x.\\nYour own ancestry right now: 12(Python) <- 1(zsh)\\nThis is how"
        self.assertEqual(record_golden.scrub(text, {}),
                         "x.\\nYour own ancestry right now: <ANCESTRY>\\nThis is how")

    _IDENTITY = {"{PARENT_PID}": "41", "{SELF_PID}": "40", "{FOREIGN_PID}": "999999",
                 "{PARENT_COMMAND}": "/opt/py/bin/Python tools/record.py --x /a/b",
                 "{SELF_COMMAND}": "/opt/py/bin/Python -I /a/b/self_kill_guard.py"}

    def test_pids_and_commands_in_self_kill_hits_keep_their_identity(self):
        text = ("BLOCKED \\u2014 self-directed signal. PID 41 is this session's own process "
                "(/opt/py/bin/Python tools/record.py --x /a/b); PID 40 is an ancestor of this "
                "session (/opt/py/bin/Python -I /a/b/self_kill_guard.py); process group 41 is "
                "in this session's own ancestry; `pkill Python` matches PID 41 in this "
                "session's own ancestry (/opt/py/bin/Python).\\nYour own")
        self.assertEqual(
            record_golden.scrub(text, dict(self._IDENTITY, **{"{PARENT_NAME}": "Python"})),
            "BLOCKED \\u2014 self-directed signal. PID {PARENT_PID} is this session's own process "
            "({PARENT_COMMAND}); PID {SELF_PID} is an ancestor of this session ({SELF_COMMAND}); "
            "process group {PARENT_PID} is in this session's own ancestry; `pkill {PARENT_NAME}` "
            "matches PID {PARENT_PID} in this session's own ancestry ({PARENT_ARGV0}).\\nYour own")

    def test_guard_truncates_quoted_commands_to_60_characters(self):
        command = "/opt/" + "x" * 80 + " -I /a/b/self_kill_guard.py"
        text = "PID 40 is an ancestor of this session (%s).\\nYour own" % command[:60]
        self.assertEqual(record_golden.scrub(text, {"{SELF_PID}": "40", "{SELF_COMMAND}": command}),
                         "PID {SELF_PID} is an ancestor of this session ({SELF_COMMAND}).\\nYour own")

    def test_quoted_command_is_matched_as_json_text(self):
        # The guard writes JSON: a quote in a command reaches stdout escaped.
        command = '/opt/py/bin/Python -c "x"'
        text = 'PID 41 is this session\'s own process (/opt/py/bin/Python -c \\"x\\").\\nYour own'
        self.assertEqual(record_golden.scrub(text, {"{PARENT_PID}": "41", "{PARENT_COMMAND}": command}),
                         "PID {PARENT_PID} is this session's own process ({PARENT_COMMAND}).\\nYour own")

    def test_unknown_pids_and_commands_stay_as_they_are(self):
        # Only the case's own pid and command values are scrubbed: a deny that names
        # another pid or another process keeps the raw text and so cannot compare equal.
        for text in ("PID 1 is this session's own process (/sbin/launchd WRONG-PROCESS).\\nYour own",
                     "PID 41 is this session's own process (/sbin/launchd WRONG-PROCESS).\\nYour own",
                     "process group 7 is in this session's own ancestry.\\nYour own",
                     "`pkill x` matches PID 9 in this session's own ancestry (/bin/zsh).\\nYour own",
                     "kill 41 40 999999; sleep 41\n"):
            with self.subTest(text=text):
                scrubbed = record_golden.scrub(text, self._IDENTITY)
                for raw in ("WRONG-PROCESS", "PID 1 ", "group 7", "PID 9", "kill 41 40 999999"):
                    if raw in text:
                        self.assertIn(raw, scrubbed)
        self.assertEqual(
            record_golden.scrub("PID 41 is this session's own process (/sbin/launchd WRONG-PROCESS)."
                                "\\nYour own", self._IDENTITY),
            "PID {PARENT_PID} is this session's own process (/sbin/launchd WRONG-PROCESS).\\nYour own")

    def test_a_command_is_bound_to_its_own_pid(self):
        # The parent's pid quoting the guard's own command is not the parent's hit.
        identity = dict(self._IDENTITY, **{"{SELF_COMMAND}": "/opt/py/bin/Python -I /g.py"})
        text = "PID 41 is this session's own process (/opt/py/bin/Python -I /g.py).\\nYour own"
        self.assertEqual(record_golden.scrub(text, identity),
                         "PID {PARENT_PID} is this session's own process (/opt/py/bin/Python -I /g.py)"
                         ".\\nYour own")

    def test_foreign_pid_keeps_its_identity(self):
        text = "PID 999999 is an ancestor of this session (/x).\\nYour own"
        self.assertEqual(record_golden.scrub(text, self._IDENTITY),
                         "PID {FOREIGN_PID} is an ancestor of this session (/x).\\nYour own")

    def test_literal_paths(self):
        text = "{ eval 'cat .env'\\n} 2>&1 | /opt/py/bin/python3 -I /a/b/guards/redact-secrets.py ;"
        self.assertEqual(
            record_golden.scrub(text, {"<PYTHON>": "/opt/py/bin/python3",
                                       "<REDACTOR>": "/a/b/guards/redact-secrets.py"}),
            "{ eval 'cat .env'\\n} 2>&1 | <PYTHON> -I <REDACTOR> ;")

    def test_literal_must_be_a_whole_word(self):
        self.assertEqual(record_golden.scrub("python3x python3", {"{PARENT_NAME}": "python3"}),
                         "python3x {PARENT_NAME}")


class CommittedCorpusTest(unittest.TestCase):
    def test_every_payload_has_a_case(self):
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                payloads = _read_jsonl(os.path.join(_GOLDEN, "claude_code", guard, "payloads.jsonl"))
                cases = _read_jsonl(os.path.join(_GOLDEN, "claude_code", guard, "cases.jsonl"))
                self.assertGreater(len(payloads), 10)
                self.assertEqual([c["payload"] for c in cases], payloads)
                for case in cases:
                    self.assertEqual(set(case), {"payload", "stdout", "exit"})
                    self.assertIsInstance(case["stdout"], str)
                    self.assertIsInstance(case["exit"], int)
                    # Guards write JSON with ensure_ascii=True.
                    case["stdout"].encode("ascii")

    def test_review_focus_payloads_present(self):
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                commands = [p["tool_input"].get("command") for p in _read_jsonl(
                    os.path.join(_GOLDEN, "claude_code", guard, "payloads.jsonl"))]
                self.assertIn(None, commands)
                self.assertTrue(any(isinstance(c, list) for c in commands))
                self.assertTrue(any(isinstance(c, (int, float)) and not isinstance(c, bool)
                                    for c in commands))
                strings = [c for c in commands if isinstance(c, str)]
                self.assertTrue(any(any(ord(ch) > 0xFFFF for ch in c) for c in strings))
                self.assertTrue(any(any(0x4E00 <= ord(ch) <= 0x9FFF for ch in c) for c in strings))
                self.assertTrue(any(len(c) >= 1024 * 1024 for c in strings))

    def test_self_kill_token_cases(self):
        cases = _read_jsonl(os.path.join(_GOLDEN, "claude_code", "self_kill_guard", "cases.jsonl"))
        by_command = {c["payload"]["tool_input"].get("command"): c for c in cases
                      if isinstance(c["payload"]["tool_input"].get("command"), str)}
        for command in ("kill {PARENT_PID}", "kill -9 -1", "kill {SELF_PID}"):
            self.assertIn('"permissionDecision": "deny"', by_command[command]["stdout"], command)
        self.assertEqual(by_command["kill {FOREIGN_PID}"]["stdout"], "")
        self.assertIn("pkill -f claude", by_command)
        # A named pid and its quoted command keep the identity of the process.
        self.assertIn("PID {PARENT_PID} is this session's own process ({PARENT_COMMAND})",
                      by_command["kill {PARENT_PID}"]["stdout"])
        self.assertIn("PID {SELF_PID} is an ancestor of this session ({SELF_COMMAND})",
                      by_command["kill {SELF_PID}"]["stdout"])
        self.assertIn("process group {PARENT_PID} is in",
                      by_command["kill -9 -{PARENT_PID}"]["stdout"])
        self.assertIn("matches PID {PARENT_PID} in this session's own ancestry ({PARENT_ARGV0})",
                      by_command["pkill -x '{PARENT_NAME}'"]["stdout"])

    def test_no_label_claims_ps_was_missing(self):
        # Every case was recorded with ps present; a "without_ps" label would mislead.
        for guard in _GUARDS:
            for name in ("payloads.jsonl", "cases.jsonl"):
                with self.subTest(guard=guard, file=name):
                    for line in _read_jsonl(os.path.join(_GOLDEN, "claude_code", guard, name)):
                        payload = line.get("payload", line)
                        self.assertNotIn("without_ps", payload.get("tool_use_id", ""))

    def test_no_machine_specific_text(self):
        for guard in _GUARDS:
            for name in ("payloads.jsonl", "cases.jsonl"):
                with open(os.path.join(_GOLDEN, "claude_code", guard, name), encoding="utf-8") as f:
                    text = f.read()
                with self.subTest(guard=guard, file=name):
                    for marker in ("/Users/", "/home/", "/Library/", "/private/", "/var/folders/"):
                        self.assertNotIn(marker, text)
                    self.assertNotRegex(text, r"ancestry right now: \d")
                    self.assertNotRegex(text, r"PID \d")

    def test_baseline_names_the_tag(self):
        with open(os.path.join(_GOLDEN, "BASELINE.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("governance--v0.5.0", text)
        self.assertRegex(text, r"\b[0-9a-f]{40}\b")
        self.assertNotIn("/Users/", text)


class HarvestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-harvest-")
        lines = [
            {"type": "user", "sessionId": "s1", "message": {"content": "hi"}},
            {"type": "assistant", "sessionId": "s1", "message": {"content": [
                {"type": "text", "text": "running"},
                {"type": "tool_use", "id": "toolu_1", "name": "Bash",
                 "input": {"command": "ls -la", "description": "list"}},
                {"type": "tool_use", "id": "toolu_2", "name": "Read",
                 "input": {"file_path": "/tmp/x"}},
            ]}},
            {"type": "assistant", "sessionId": "s1", "message": {"content": [
                {"type": "tool_use", "id": "toolu_3", "name": "Monitor",
                 "input": {"command": "tail -f app.log", "timeout_ms": 1000}},
                {"type": "tool_use", "id": "toolu_4", "name": "Bash", "input": "not a dict"},
            ]}},
            {"type": "assistant", "message": "content is not a list"},
        ]
        self.path = os.path.join(self.tmp, "session.jsonl")
        with open(self.path, "w", encoding="utf-8") as f:
            for line in lines:
                f.write(json.dumps(line) + "\n")
            f.write("{not json\n\n[1, 2]\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_harvest_builds_pretooluse_payloads(self):
        got = list(harvest_payloads.harvest(os.path.join(self.tmp, "*.jsonl")))
        self.assertEqual(got, [
            {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
             "tool_input": {"command": "ls -la", "description": "list"}, "tool_use_id": "toolu_1"},
            {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Monitor",
             "tool_input": {"command": "tail -f app.log", "timeout_ms": 1000},
             "tool_use_id": "toolu_3"},
        ])

    def test_harvest_of_no_files_is_empty(self):
        self.assertEqual(list(harvest_payloads.harvest(os.path.join(self.tmp, "none-*.jsonl"))), [])

    def test_write_local_only_inside_the_local_dir(self):
        local = os.path.join(self.tmp, "local")
        payloads = list(harvest_payloads.harvest(self.path))
        path = harvest_payloads.write_local(payloads, "h.jsonl", local_dir=local)
        self.assertEqual(path, os.path.join(local, "h.jsonl"))
        self.assertEqual(_read_jsonl(path), payloads)
        for bad in ("../h.jsonl", "sub/h.jsonl", os.path.join(self.tmp, "h.jsonl"), "", ".."):
            with self.subTest(name=bad), self.assertRaises(ValueError):
                harvest_payloads.write_local(payloads, bad, local_dir=local)

    def test_write_local_refuses_a_symlink_at_the_output(self):
        local = os.path.join(self.tmp, "local")
        os.makedirs(local)
        target = os.path.join(self.tmp, "elsewhere.txt")
        with open(target, "w", encoding="utf-8") as f:
            f.write("keep me\n")
        os.symlink(target, os.path.join(local, "h.jsonl"))
        payloads = list(harvest_payloads.harvest(self.path))
        with self.assertRaises(OSError):
            harvest_payloads.write_local(payloads, "h.jsonl", local_dir=local)
        with open(target, encoding="utf-8") as f:
            self.assertEqual(f.read(), "keep me\n")

    def test_write_local_refuses_a_symlinked_local_dir(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        local = os.path.join(self.tmp, "local")
        os.symlink(outside, local)
        payloads = list(harvest_payloads.harvest(self.path))
        with self.assertRaises(OSError):
            harvest_payloads.write_local(payloads, "h.jsonl", local_dir=local)
        self.assertEqual(os.listdir(outside), [])
        dangling = os.path.join(self.tmp, "dangling")
        os.symlink(os.path.join(self.tmp, "missing"), dangling)
        with self.assertRaises(OSError):
            harvest_payloads.write_local(payloads, "h.jsonl", local_dir=dangling)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "missing")))

    def test_write_local_creates_owner_only_file(self):
        local = os.path.join(self.tmp, "local")
        path = harvest_payloads.write_local([], "h.jsonl", local_dir=local)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_default_local_dir_is_gitignored(self):
        self.assertEqual(harvest_payloads.LOCAL_DIR, os.path.join(_GOLDEN, "local"))
        with open(os.path.join(_ROOT, ".gitignore"), encoding="utf-8") as f:
            self.assertIn("tests/golden/local/", f.read().split())


if __name__ == "__main__":
    unittest.main()
