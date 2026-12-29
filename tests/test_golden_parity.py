"""The golden replay harness: normalise, compare, KNOWN_DIFFS and the replays.

The old-against-old self-check needs a governance checkout at the baseline
tag. Point ``BULLETPROOF_GOVERNANCE_GUARDS`` at its ``guards`` directory to
run it; without it that test is skipped and says so.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_TOOLS = os.path.join(_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import record_golden  # noqa: E402
import replay  # noqa: E402

_GOLDEN = os.path.join(_ROOT, "tests", "golden")
_GUARDS = ("self_kill_guard", "secret_output_guard", "credential_write_guard",
           "destructive_action_guard", "install_gate_guard")
_BASELINE_ENV = "BULLETPROOF_GOVERNANCE_GUARDS"
_FAIL_CLOSED = ("install_gate_guard",)

_DENY = ('{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", '
         '"permissionDecisionReason": "BLOCKED"}}\n')

# Prints its own ancestry pids, then its stdin's command; exits with the
# number in the command when there is one.
_STUB_GUARD = """
import json, os, subprocess, sys
p = json.loads(sys.stdin.buffer.read().decode("utf-8"))
cmd = p["tool_input"]["command"]
PS = next(p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p))
chain, pid = [], os.getpid()
while pid > 1 and len(chain) < 24:
    chain.append(pid)
    out = subprocess.run([PS, "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    if not out.isdigit():
        break
    pid = int(out)
sys.stdout.write(json.dumps({"chain": chain, "ppid": os.getppid(), "command": cmd}))
"""

_PLAIN_GUARD = """
import json, sys
p = json.loads(sys.stdin.buffer.read().decode("utf-8"))
cmd = p["tool_input"]["command"]
sys.stdout.write("seen %s%s\\n" % (cmd, MARK))
sys.exit(int(cmd) if cmd.isdigit() else 0)
"""


def _bash(command, label="t"):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}, "tool_use_id": label}


def _case(stdout, exit_code, label="t"):
    return {"payload": _bash("x", label), "stdout": stdout, "exit": exit_code}


def _corpus(guard):
    return record_golden.read_jsonl(os.path.join(_GOLDEN, "claude_code", guard, "cases.jsonl"))


def _replayable(guard):
    """The corpus this account can replay: as root, a fixture guard's root-tier cases (whose
    directory would be root-owned) are left out; every other case still runs."""
    cases = _corpus(guard)
    if guard in replay.FIXTURE_HARNESS and os.geteuid() == 0:
        cases = [c for c in cases if not c["payload"].get("_fixture", {}).get("root_tier")]
    return cases


class NormaliseTest(unittest.TestCase):
    def test_normalise_only_touches_listed_lines(self):
        for text in ("", "plain\n", _DENY, "kill 999999; PID is fine; ancestry\n"):
            self.assertEqual(replay.normalise(text), text)
            self.assertEqual(replay.normalise(text, {"<PYTHON>": "/opt/py/bin/python3"}), text)

    def test_normalise_is_the_recorder_scrub(self):
        # One function on both sides of the corpus, so the two cannot drift.
        self.assertIs(replay.scrub, record_golden.scrub)
        text = ("x.\\nYour own ancestry right now: 9(Python) <- 1(launchd)\\n| /opt/py/bin/python3 "
                "-I /g/redact-secrets.py ;")
        literals = {"<PYTHON>": "/opt/py/bin/python3", "<REDACTOR>": "/g/redact-secrets.py"}
        self.assertEqual(replay.normalise(text, literals), record_golden.scrub(text, literals))
        self.assertEqual(replay.normalise(text, literals),
                         "x.\\nYour own ancestry right now: <ANCESTRY>\\n| <PYTHON> -I <REDACTOR> ;")

    def test_normalise_leaves_a_scrubbed_corpus_unchanged(self):
        # Applied to both sides: the recorded side is already scrubbed.
        literals = {"<PYTHON>": sys.executable, "<REDACTOR>": "/g/redact-secrets.py"}
        for guard in _GUARDS:
            for case in _corpus(guard):
                self.assertEqual(replay.normalise(case["stdout"], literals), case["stdout"])


class CompareTest(unittest.TestCase):
    def test_identical(self):
        self.assertEqual(replay.compare(_case(_DENY, 0), {"stdout": _DENY, "exit": 0}, {}),
                         replay.IDENTICAL)
        self.assertEqual(replay.compare(_case("", 0), {"stdout": "", "exit": 0}, {}),
                         replay.IDENTICAL)

    def test_planted_byte_difference_is_flagged(self):
        for i in (0, len(_DENY) // 2, len(_DENY) - 1):
            planted = _DENY[:i] + chr(ord(_DENY[i]) ^ 1) + _DENY[i + 1:]
            with self.subTest(offset=i):
                self.assertEqual(replay.compare(_case(_DENY, 0), {"stdout": planted, "exit": 0}, {}),
                                 replay.MISMATCH)
        self.assertEqual(replay.compare(_case(_DENY, 0), {"stdout": _DENY + " ", "exit": 0}, {}),
                         replay.MISMATCH)

    def test_exit_difference_is_flagged(self):
        self.assertEqual(replay.compare(_case("", 1), {"stdout": "", "exit": 0}, {}),
                         replay.MISMATCH)

    def test_listed_difference_with_reason_is_accepted(self):
        known = {"crash case": "the old guard crashed; the core passes silently"}
        self.assertEqual(
            replay.compare(_case("", 1, "crash case"), {"stdout": "", "exit": 0}, known),
            replay.KNOWN_DIFF)

    def test_listed_difference_without_reason_is_flagged(self):
        for reason in ("", "   ", "\t\n"):
            with self.subTest(reason=reason):
                self.assertEqual(
                    replay.compare(_case("", 1, "crash case"), {"stdout": "", "exit": 0},
                                   {"crash case": reason}),
                    replay.MISMATCH)

    def test_listed_case_must_still_pass_silently(self):
        # A listing accepts the core's silent pass only, never some other output.
        known = {"crash case": "the old guard crashed"}
        for actual in ({"stdout": _DENY, "exit": 0}, {"stdout": "", "exit": 2}):
            with self.subTest(actual=actual):
                self.assertEqual(replay.compare(_case("", 1, "crash case"), actual, known),
                                 replay.MISMATCH)

    def test_unlisted_difference_is_flagged(self):
        self.assertEqual(
            replay.compare(_case("", 1, "crash case"), {"stdout": "", "exit": 0},
                           {"other case": "listed"}),
            replay.MISMATCH)


class KnownDiffsTest(unittest.TestCase):
    def setUp(self):
        self.known = replay.load_known_diffs(os.path.join(_GOLDEN, "KNOWN_DIFFS.md"))

    def test_known_diffs_are_crash_cases(self):
        self.assertTrue(self.known)
        for guard, entries in self.known.items():
            self.assertIn(guard, _GUARDS)
            cases = _corpus(guard)
            for case_id, reason in entries.items():
                with self.subTest(guard=guard, case=case_id):
                    self.assertTrue(reason.strip())
                    matching = [c for c, cid in zip(cases, replay.case_ids(cases)) if cid == case_id]
                    self.assertEqual(len(matching), 1)
                    self.assertNotEqual(matching[0]["exit"], 0)
                    self.assertEqual(matching[0]["stdout"], "")

    def test_every_crash_case_is_listed(self):
        # Exit 2 is the install gate's deliberate block (it fails closed), not a crash:
        # the core reproduces it, so it is compared like any other outcome.
        for guard in _GUARDS:
            cases = _corpus(guard)
            for case, cid in zip(cases, replay.case_ids(cases)):
                if case["exit"] != 0 and case["stdout"] == "" and not (
                        guard in _FAIL_CLOSED and case["exit"] == 2):
                    self.assertIn(cid, self.known.get(guard, {}))

    def test_load_known_diffs_reads_the_table(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-known-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "KNOWN_DIFFS.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write("# Known\n\nText | with a bar.\n\n| Guard | Case id | Reason |\n|---|---|---|\n"
                    "| `g1` | `a: b` | old crashed |\n| `g2` | `c` |  |\n")
        self.assertEqual(replay.load_known_diffs(path), {"g1": {"a: b": "old crashed"}, "g2": {"c": ""}})


class CaseIdTest(unittest.TestCase):
    def test_corpus_case_ids_are_unique(self):
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                ids = replay.case_ids(_corpus(guard))
                self.assertEqual(len(ids), len(_corpus(guard)))
                self.assertEqual(len(set(ids)), len(ids))
                self.assertNotIn("", ids)

    def test_a_unique_tool_use_id_is_kept_and_a_repeated_one_is_numbered(self):
        cases = [_case("", 0, label) for label in ("a", "b", "a", "c", "a")]
        self.assertEqual(replay.case_ids(cases), ["a#1", "b", "a#2", "c", "a#3"])
        # Stable: the same corpus gives the same ids.
        self.assertEqual(replay.case_ids(cases), replay.case_ids(list(cases)))

    def test_missing_tool_use_ids_are_numbered(self):
        cases = [{"payload": {"tool_input": {}}, "stdout": "", "exit": 0},
                 {"payload": "not a dict", "stdout": "", "exit": 0}]
        self.assertEqual(replay.case_ids(cases), ["#1", "#2"])

    def test_a_suffix_colliding_with_a_real_id_is_refused(self):
        with self.assertRaises(ValueError):
            replay.case_ids([_case("", 0, label) for label in ("a", "a", "a#1")])

    def test_outcomes_carry_the_case_id(self):
        guard = os.path.join(tempfile.mkdtemp(prefix="bp-core-ids-"), "g.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(guard), True)
        with open(guard, "w", encoding="utf-8") as f:
            f.write("import sys\nsys.stdin.read()\n")
        cases = [_case("", 0, "dup"), _case("", 0, "dup")]
        found = replay.outcomes(cases, guard, "", sys.executable, [], {})
        self.assertEqual([o.case_id for o in found], ["dup#1", "dup#2"])

    def test_known_diff_keys_on_the_case_id(self):
        # A KNOWN_DIFFS entry names one numbered case, not every case sharing its tool_use_id.
        known = {"dup#2": "the old guard crashed"}
        self.assertEqual(replay.compare(_case("", 1, "dup"), {"stdout": "", "exit": 0}, known, "dup#2"),
                         replay.KNOWN_DIFF)
        self.assertEqual(replay.compare(_case("", 1, "dup"), {"stdout": "", "exit": 0}, known, "dup#1"),
                         replay.MISMATCH)


# A fake self_kill policy. It finds the corpus case for the command it is given
# and writes that case's recorded deny, with the placeholders filled in from the
# live process table ("right") or with a wrong pid or process ("wrong-*").
_FAKE_SELF_KILL = r"""
import json, os, subprocess, sys
corpus, mode = sys.argv[1], sys.argv[2]
PS = next(p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p))
def ps(pid):
    return subprocess.run([PS, "-o", "command=", "-p", str(pid)],
                          capture_output=True, text=True).stdout.strip()
def text(s):
    return json.dumps(s)[1:-1]
me, parent = os.getpid(), os.getppid()
command = json.loads(sys.stdin.buffer.read().decode("utf-8"))["tool_input"]["command"]
pids = {"{SELF_PID}": str(me), "{PARENT_PID}": str(parent), "{FOREIGN_PID}": "999999"}
tokens = dict(pids, **{"{PARENT_NAME}": os.path.basename(ps(parent).split()[0])})
for line in open(corpus, encoding="utf-8"):
    case = json.loads(line)
    recorded = case["payload"]["tool_input"].get("command")
    if not isinstance(recorded, str):
        continue
    for k, v in tokens.items():
        recorded = recorded.replace(k, v)
    if recorded == command:
        break
else:
    sys.exit(0)
fill = {"{SELF_COMMAND}": ps(me)[:60], "{PARENT_COMMAND}": ps(parent)[:60],
        "{PARENT_ARGV0}": ps(parent).split()[0][:60], "<ANCESTRY>": "1(launchd)"}
if mode in ("wrong-pid", "wrong-both"):
    pids = {k: "1" for k in pids}
if mode == "swapped":
    pids = dict(pids, **{"{SELF_PID}": str(parent), "{PARENT_PID}": str(me)})
if mode in ("wrong-command", "wrong-both"):
    fill = dict(fill, **{k: "/sbin/launchd WRONG-PROCESS" for k in fill if k != "<ANCESTRY>"})
out = case["stdout"]
if mode == "wrong-both":
    out = out.replace("`$PPID` is the parent of the shell running this command: this session's "
                      "own process", "PID 1 is this session's own process (/sbin/launchd WRONG-PROCESS)")
for k, v in list(pids.items()) + list(fill.items()) + [("{PARENT_NAME}", tokens["{PARENT_NAME}"])]:
    out = out.replace(k, text(v))
sys.stdout.write(out)
"""


class WrongProcessTest(unittest.TestCase):
    """A deny naming the wrong pid or process must not score identical."""

    # command -> the fake modes that change what that case's deny names
    CASES = {
        "kill {PARENT_PID}": {"wrong-pid", "wrong-command", "wrong-both", "swapped"},
        "kill {SELF_PID}": {"wrong-pid", "wrong-command", "wrong-both", "swapped"},
        "kill -9 -{PARENT_PID}": {"wrong-pid", "wrong-both", "swapped"},
        "pkill -x '{PARENT_NAME}'": {"wrong-pid", "wrong-command", "wrong-both", "swapped"},
        "kill -9 $PPID": {"wrong-both"},
    }

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bp-core-wrong-")
        cls.entry = os.path.join(cls.tmp, "fake_self_kill.py")
        with open(cls.entry, "w", encoding="utf-8") as f:
            f.write(_FAKE_SELF_KILL)
        cls.corpus = os.path.join(_GOLDEN, "claude_code", "self_kill_guard", "cases.jsonl")
        cases = _corpus("self_kill_guard")
        cls.cases = [next(c for c in cases if c["payload"]["tool_input"].get("command") == command)
                     for command in cls.CASES]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def _statuses(self, mode):
        found = replay.outcomes(self.cases, self.entry, "", sys.executable, [self.corpus, mode], {})
        return {command: o.status for command, o in zip(self.CASES, found)}

    def test_the_right_pids_and_processes_score_identical(self):
        self.assertEqual(self._statuses("right"), {c: replay.IDENTICAL for c in self.CASES})

    def test_a_wrong_pid_or_process_is_a_mismatch(self):
        for mode in ("wrong-pid", "wrong-command", "wrong-both", "swapped"):
            with self.subTest(mode=mode):
                expected = {c: replay.MISMATCH if mode in modes else replay.IDENTICAL
                            for c, modes in self.CASES.items()}
                self.assertEqual(self._statuses(mode), expected)


def _alive(pid):
    """Whether ``pid`` is a live (not zombie) process."""
    ps = next(p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p))
    stat = subprocess.run([ps, "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
    return bool(stat.strip()) and not stat.strip().startswith("Z")


def _wait_gone(pids, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not any(_alive(p) for p in pids):
            return True
        time.sleep(0.05)
    return not any(_alive(p) for p in pids)


# Writes "<own pid> <runner pid>" to the file named in argv, then sleeps.
_SLEEPY_GUARD = """
import os, sys, time
with open(sys.argv[1] + ".tmp", "w") as f:
    f.write("%d %d" % (os.getpid(), os.getppid()))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(60)
"""

_CALLER = """
import sys
sys.path.insert(0, sys.argv[1])
import replay
replay.run_cases([{"payload": {"tool_input": {"command": "x"}}, "stdout": "", "exit": 0}],
                 sys.argv[2], sys.executable, [sys.argv[3]])
"""


class RunnerLifetimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-lifeline-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.guard = os.path.join(self.tmp, "sleepy_guard.py")
        with open(self.guard, "w", encoding="utf-8") as f:
            f.write(_SLEEPY_GUARD)
        self.marker = os.path.join(self.tmp, "pids")

    def _wait_marker(self):
        deadline = time.monotonic() + 30
        while not os.path.exists(self.marker):
            self.assertLess(time.monotonic(), deadline, "the guard never started")
            time.sleep(0.05)
        with open(self.marker, encoding="utf-8") as f:
            guard_pid, runner_pid = (int(x) for x in f.read().split())
        self.addCleanup(self._kill, guard_pid, runner_pid)
        return guard_pid, runner_pid

    @staticmethod
    def _kill(*pids):
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def test_runner_dies_with_its_caller(self):
        caller_path = os.path.join(self.tmp, "caller.py")
        with open(caller_path, "w", encoding="utf-8") as f:
            f.write(_CALLER)
        caller = subprocess.Popen([sys.executable, "-I", caller_path, _TOOLS, self.guard, self.marker],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self._kill, caller.pid)
        guard_pid, runner_pid = self._wait_marker()
        self.assertNotEqual(runner_pid, caller.pid)
        self.assertTrue(_alive(runner_pid))
        caller.send_signal(signal.SIGKILL)
        caller.wait(timeout=10)
        self.assertTrue(_wait_gone([runner_pid, guard_pid], 5),
                        "runner %d or guard %d outlived its caller" % (runner_pid, guard_pid))

    def test_timeout_kills_the_runner(self):
        found = {}

        def watch():
            found["pids"] = self._wait_marker()

        import threading
        watcher = threading.Thread(target=watch)
        watcher.start()
        with self.assertRaises(RuntimeError) as raised:
            replay.run_cases([_case("", 0)], self.guard, sys.executable, [self.marker], timeout=3)
        watcher.join(30)
        self.assertIn("timed out", str(raised.exception))
        self.assertTrue(_wait_gone(list(found["pids"]), 5))


class CliTest(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(_TOOLS, "replay.py")] + list(args),
                              capture_output=True, text=True, timeout=600)

    def test_core_with_every_case_pending_exits_3(self):
        proc = self._run("--guard", "self_kill_guard", "--core", "--policy", "not_ported_policy")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("pending=37", proc.stdout)
        self.assertIn("all pending: no policy ported", proc.stdout)

    def test_help_documents_the_exit_codes(self):
        proc = self._run("--help")
        self.assertEqual(proc.returncode, 0)
        text = " ".join(proc.stdout.split())
        for code in ("0 ", "1 ", "2 ", "3 "):
            self.assertIn(code, text)
        self.assertIn("all pending", text)
        self.assertIn("mismatch", text)

    def test_orphan_known_diff_is_rejected(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-orphan-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "KNOWN_DIFFS.md")
        with open(os.path.join(_GOLDEN, "KNOWN_DIFFS.md"), encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.rstrip("\n") + "\n| `self_kill_guard` | `no-such-case#7` | stale |\n")
        proc = self._run("--guard", "self_kill_guard", "--core", "--known-diffs", path)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("no-such-case#7", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_guard_in_known_diffs_is_rejected(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-orphan-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "KNOWN_DIFFS.md")
        with open(os.path.join(_GOLDEN, "KNOWN_DIFFS.md"), encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.rstrip("\n") + "\n| `self_kil_guard` | `review-focus-3: list command` | typo |\n")
        for guard in ("self_kill_guard", "secret_output_guard"):
            with self.subTest(guard=guard):
                proc = self._run("--guard", guard, "--core", "--known-diffs", path)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("self_kil_guard", proc.stderr)
                self.assertEqual(proc.stdout, "")


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-replay-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _guard(self, source, name="stub_guard.py"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(source)
        return path

    def test_runner_detaches_from_the_caller(self):
        # The guard's ancestry is the runner and init (or a subreaper), never
        # this test process: no claude ancestor, whatever runs the tests.
        guard = self._guard(_STUB_GUARD)
        results, run = replay.run_cases([_case("", 0)], guard, sys.executable, [])
        (seen,) = [json.loads(r["stdout"]) for r in results]
        self.assertEqual(seen["command"], "x")
        self.assertNotIn(os.getpid(), seen["chain"])
        self.assertEqual(seen["chain"][1], seen["ppid"])
        self.assertNotEqual(seen["ppid"], os.getpid())
        self.assertEqual(run["runner_pid"], seen["ppid"])
        self.assertTrue(run["parent_name"])

    def test_runner_substitutes_parent_pid_with_the_runner(self):
        guard = self._guard(_STUB_GUARD)
        case = {"payload": _bash("kill {PARENT_PID}"), "stdout": "", "exit": 0}
        results, _ = replay.run_cases([case], guard, sys.executable, [])
        seen = json.loads(results[0]["stdout"])
        self.assertEqual(seen["command"], "kill %d" % seen["ppid"])

    def test_replay_of_an_unchanged_guard_is_clean_and_a_changed_one_is_not(self):
        old = self._guard(_PLAIN_GUARD.replace("MARK", '""'), "old_guard.py")
        new = self._guard(_PLAIN_GUARD.replace("MARK", '"!" if cmd == "b" else ""'), "new_guard.py")
        payloads = [_bash(c, "case-%s" % c) for c in ("a", "b", "3")]
        cases = list(record_golden.record(old, payloads, sys.executable, {}))
        self.assertEqual(replay.replay(cases, old, "", sys.executable, []), [])
        mismatches = replay.replay(cases, new, "", sys.executable, [])
        self.assertEqual([(m.case_index, m.expected_stdout, m.actual_stdout) for m in mismatches],
                         [(1, "seen b\n", "seen b!\n")])
        self.assertEqual(cases[2]["exit"], 3)

    def test_extra_args_reach_the_entry(self):
        guard = self._guard("import sys\nsys.stdin.read()\nprint(sys.argv[1:])\n")
        results, _ = replay.run_cases([_case("", 0)], guard, sys.executable, ["pol", "--x", "y"])
        self.assertEqual(results[0]["stdout"], "['pol', '--x', 'y']\n")


class CoreReplayTest(unittest.TestCase):
    def test_core_replay_reports_every_case_pending(self):
        # A policy that is not ported never counts as a pass: every case is pending.
        known = replay.load_known_diffs(os.path.join(_GOLDEN, "KNOWN_DIFFS.md"))
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                self.assertFalse(replay.is_ported("not_ported_policy"))
                cases = _replayable(guard)
                outcomes = replay.replay_core(cases, "not_ported_policy", sys.executable,
                                              known.get(guard, {}), "",
                                              replay.FIXTURE_HARNESS.get(guard, ""))
                self.assertEqual(len(outcomes), len(cases))
                self.assertEqual({o.status for o in outcomes}, {replay.PENDING})
                # The core ran every case: unknown policy, so a silent pass.
                self.assertEqual({(o.actual_stdout, o.actual_exit) for o in outcomes}, {("", 0)})

    def test_ported_guards_replay_with_zero_unlisted_differences(self):
        known = replay.load_known_diffs(os.path.join(_GOLDEN, "KNOWN_DIFFS.md"))
        ported = [g for g in _GUARDS if replay.is_ported(g)]
        self.assertEqual(ported, ["self_kill_guard", "secret_output_guard", "credential_write_guard",
                                  "destructive_action_guard", "install_gate_guard"])
        # Policies check only that the redactor exists; the corpus scrubs its path.
        tmp = tempfile.mkdtemp(prefix="bp-core-redactor-")
        self.addCleanup(shutil.rmtree, tmp, True)
        redactor = os.path.join(tmp, "redact-secrets.py")
        with open(redactor, "w", encoding="utf-8") as f:
            f.write("import sys\nsys.stdout.write(sys.stdin.read())\n")
        for guard in ported:
            with self.subTest(guard=guard):
                outcomes = replay.replay_core(_replayable(guard), guard, sys.executable,
                                              known.get(guard, {}), redactor,
                                              replay.FIXTURE_HARNESS.get(guard, ""))
                self.assertLessEqual({o.status for o in outcomes}, {replay.IDENTICAL, replay.KNOWN_DIFF})
                listed = {o.case_id for o in outcomes if o.status == replay.KNOWN_DIFF}
                self.assertEqual(listed, set(known.get(guard, {})))

    def test_summary_counts(self):
        outcomes = [replay.Outcome(0, "a", replay.IDENTICAL, "", "", 0, 0),
                    replay.Outcome(1, "b", replay.PENDING, "", "", 0, 0),
                    replay.Outcome(2, "c", replay.PENDING, "", "", 0, 0)]
        self.assertEqual(replay.summarise(outcomes),
                         {"identical": 1, "known_diff": 0, "pending": 2, "mismatch": 0})


class InstallGateCorpusTest(unittest.TestCase):
    """The install gate's corpus is whole: a fixture replay compares every case's files."""

    def setUp(self):
        self.cases = _corpus("install_gate_guard")
        self.payloads = record_golden.read_jsonl(
            os.path.join(_GOLDEN, "claude_code", "install_gate_guard", "payloads.jsonl"))

    def test_every_payload_was_recorded_once_in_order(self):
        self.assertGreaterEqual(len(self.payloads), 690)
        self.assertEqual([c["payload"] for c in self.cases], self.payloads)

    def test_every_case_carries_its_files_and_two_run_cases_their_first_run(self):
        for case in self.cases:
            approver = case["payload"].get("_fixture", {}).get("approver")
            two_runs = isinstance(approver, dict) and bool(approver.get("pre"))
            self.assertIsInstance(case.get("side_files"), dict)
            self.assertEqual("prime" in case, two_runs, case["payload"]["tool_use_id"])

    def test_the_cases_that_block_are_exactly_the_unreadable_inputs(self):
        blocked = {c["payload"]["tool_use_id"] for c in self.cases if c["exit"] == 2}
        self.assertEqual(blocked, {"malformed stdin %d" % i for i in range(7)})
        self.assertTrue(all(c["stdout"] == "" for c in self.cases if c["exit"] == 2))
        self.assertEqual({c["exit"] for c in self.cases}, {0, 2})

    def test_a_case_without_its_files_cannot_pass(self):
        case = {"stdout": "", "exit": 0}
        actual = {"stdout": "", "exit": 0, "side_files": {}}
        self.assertEqual(replay.compare(case, actual, {}), replay.MISMATCH)
        self.assertEqual(replay.compare(dict(case, side_files={}), actual, {}), replay.IDENTICAL)
        self.assertEqual(replay.compare(dict(case, side_files={}, prime={"stdout": "", "exit": 0}),
                                        actual, {}), replay.MISMATCH)


@unittest.skipUnless(os.environ.get(_BASELINE_ENV),
                     "set %s to <governance checkout at the baseline tag>/guards" % _BASELINE_ENV)
class BaselineSelfCheckTest(unittest.TestCase):
    def test_replay_old_vs_old_is_clean(self):
        guards_dir = os.environ[_BASELINE_ENV]
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                cases = _replayable(guard)
                harness = replay.FIXTURE_HARNESS.get(guard, "")
                entry, entry_args = record_golden.guard_entry(guards_dir, guard)
                outcomes = replay.outcomes(cases, entry, "", sys.executable, entry_args, {},
                                           harness=harness,
                                           web_approval=os.path.join(guards_dir, "web_approval.py")
                                           if harness else "")
                self.assertEqual(len(outcomes), len(cases))
                bad = [(o.case_index, o.case_id) for o in outcomes if o.status != replay.IDENTICAL]
                self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
