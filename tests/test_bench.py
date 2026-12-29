"""The hook latency bench, its budget check and the recorded baseline.

The live budget test runs the governance guards. Point
``BULLETPROOF_GOVERNANCE_GUARDS`` at a checkout's ``guards`` directory at the
baseline tag to run it; without it that test is skipped and says so.
"""

import getpass
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_TOOLS = os.path.join(_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import bench_hooks  # noqa: E402

_GUARDS = ("self_kill_guard", "secret_output_guard")
_BASELINE_ENV = "BULLETPROOF_GOVERNANCE_GUARDS"
_RECORD = os.path.join(_ROOT, "bench", "baseline.json")

# The plan's budget is 1.10 x (enforced from H5). A shared CI runner is noisy,
# so the live test only catches a gross regression; the record keeps the
# measured numbers.
_LOADED_MACHINE_CEILING = 3.0


def _bash(command):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}}


class CheckTest(unittest.TestCase):
    def test_check_flags_over_budget(self):
        self.assertEqual(bench_hooks.check({"g": {"p95_ms": 10}}, {"g": {"p95_ms": 11.5}}), ["g"])
        self.assertEqual(bench_hooks.check({"g": {"p95_ms": 10}}, {"g": {"p95_ms": 10.9}}), [])

    def test_check_uses_the_factor(self):
        self.assertEqual(bench_hooks.check({"g": {"p95_ms": 10}}, {"g": {"p95_ms": 25}}, factor=3.0), [])
        self.assertEqual(bench_hooks.check({"g": {"p95_ms": 10}}, {"g": {"p95_ms": 31}}, factor=3.0), ["g"])

    def test_a_guard_not_measured_is_flagged(self):
        # A guard with no measurement cannot be shown to be within budget.
        self.assertEqual(bench_hooks.check({"a": {"p95_ms": 10}, "b": {"p95_ms": 10}},
                                           {"a": {"p95_ms": 9}}), ["b"])


class PercentileTest(unittest.TestCase):
    def test_nearest_rank(self):
        values = [float(v) for v in range(1, 101)]
        self.assertEqual(bench_hooks.percentile(values, 0.50), 50.0)
        self.assertEqual(bench_hooks.percentile(values, 0.95), 95.0)
        self.assertEqual(bench_hooks.percentile([3.0, 1.0, 2.0], 0.95), 3.0)
        self.assertEqual(bench_hooks.percentile([7.0], 0.5), 7.0)

    def test_no_samples_is_an_error(self):
        with self.assertRaises(ValueError):
            bench_hooks.percentile([], 0.5)


class BenchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bp-core-bench-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _entry(self, source):
        path = os.path.join(self.tmp, "entry.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(source)
        return path

    def test_bench_reports_percentiles_and_run_count(self):
        entry = self._entry("import sys\nsys.stdin.read()\n")
        result = bench_hooks.bench(entry, [], [_bash("ls")], sys.executable, runs=7)
        self.assertEqual(set(result), {"p50_ms", "p95_ms", "n"})
        self.assertEqual(result["n"], 7)
        self.assertGreater(result["p50_ms"], 0)
        self.assertLessEqual(result["p50_ms"], result["p95_ms"])

    def test_bench_cycles_payloads_and_substitutes_tokens(self):
        seen = os.path.join(self.tmp, "seen")
        entry = self._entry(
            "import json, os, sys\n"
            "p = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
            "with open(%r, 'a') as f:\n"
            "    f.write('%%s %%s %%d %%d\\n' %% (sys.argv[1], p['tool_input']['command'],"
            " os.getpid(), os.getppid()))\n" % seen)
        bench_hooks.bench(entry, ["pol"], [_bash("a {SELF_PID}"), _bash("b {PARENT_PID}")],
                          sys.executable, runs=5)
        with open(seen, encoding="utf-8") as f:
            lines = [line.split() for line in f]
        self.assertEqual([line[1] for line in lines], ["a", "b", "a", "b", "a"])
        self.assertEqual({line[0] for line in lines}, {"pol"})
        for _, kind, value, pid, ppid in lines:
            self.assertEqual(value, pid if kind == "a" else ppid)

    def test_interleaved_entries_each_get_every_run(self):
        a = self._entry("import sys\nsys.stdin.read()\n")
        results = bench_hooks.bench_interleaved([(a, []), (a, ["x"])], [_bash("ls")],
                                                sys.executable, runs=4)
        self.assertEqual([r["n"] for r in results], [4, 4])

    def test_rounds_discard_warmup_and_report_median_and_spread(self):
        seen = os.path.join(self.tmp, "seen")
        entry = self._entry("import sys\nsys.stdin.read()\nopen(%r, 'a').write('x')\n" % seen)
        loads = []
        (result,) = bench_hooks.bench_rounds([(entry, [])], [_bash("ls")], sys.executable,
                                             runs=4, rounds=3, warmup=2, loads=loads)
        self.assertEqual(len(loads), 3)
        for sample in loads:
            self.assertEqual(set(sample), {"start", "end"})
            self.assertEqual(len(sample["start"]), 3)
        with open(seen, encoding="utf-8") as f:
            self.assertEqual(len(f.read()), 2 + 3 * 4)
        self.assertEqual(result["n"], 4)
        self.assertEqual(len(result["rounds"]), 3)
        p95s = sorted(r["p95_ms"] for r in result["rounds"])
        self.assertEqual(result["p95_ms"], p95s[1])
        self.assertEqual(result["p50_ms"], sorted(r["p50_ms"] for r in result["rounds"])[1])
        self.assertEqual((result["p95_min_ms"], result["p95_max_ms"]), (p95s[0], p95s[-1]))

    def test_median(self):
        self.assertEqual(bench_hooks.median([3.0, 1.0, 2.0]), 2.0)
        self.assertEqual(bench_hooks.median([4.0, 1.0, 2.0, 3.0]), 2.5)

    def test_the_lookup_only_name_is_never_a_registered_policy(self):
        # If it were registered, the "lookup only" rows would silently become full runs.
        from bulletproof_core.policies import get_policy, policy_names
        self.assertNotIn(bench_hooks.LOOKUP_ONLY_POLICY, policy_names())
        with self.assertRaises(KeyError):
            get_policy(bench_hooks.LOOKUP_ONLY_POLICY)

    def test_import_breakdown_names_the_watched_modules(self):
        found = bench_hooks.import_breakdown(sys.executable, bench_hooks.LOOKUP_ONLY_POLICY, repeats=2)
        self.assertEqual(set(found), set(bench_hooks.IMPORT_WATCH))
        for module, ms in found.items():
            self.assertIsInstance(ms, float, module)
            self.assertGreaterEqual(ms, 0.0)

    def test_parse_importtime(self):
        text = ("import time: self [us] | cumulative | imported package\n"
                "import time:       300 |        700 |   inspect\n"
                "import time:       100 |       1500 | dataclasses\n"
                "import time:        50 |         50 | dataclasses\n")
        self.assertEqual(bench_hooks.parse_importtime(text), {"inspect": 0.7, "dataclasses": 1.5})

    def test_budget_gap_is_stated_only_when_core_overhead_exceeds_the_budget(self):
        # Only the full path counts: a lookup-only figure under budget does not hide a gap.
        rows = [{"python": "CPython 3.9.6", "old": {"p95_ms": 60.0},
                 "core_full_path": {"p95_ms": 98.0}, "core_lookup_only": {"p95_ms": 50.0}},
                {"python": "CPython 3.14.7", "old": {"p95_ms": 60.0},
                 "core_full_path": {"p95_ms": 30.0}, "core_lookup_only": {"p95_ms": 99.0}}]
        gap = bench_hooks.budget_gap(rows)
        self.assertIn("CPython 3.9.6", gap)
        self.assertIn("98.00", gap)
        self.assertIn("66.00", gap)
        self.assertNotIn("3.14.7", gap)
        self.assertIsNone(bench_hooks.budget_gap(rows[1:]))

    def test_headroom_is_the_budget_minus_the_full_path_p95(self):
        row = {"old": {"p95_ms": 60.0}, "core_full_path": {"p95_ms": 63.5},
               "core_lookup_only": {"p95_ms": 61.0}}
        self.assertEqual(bench_hooks.headroom(row), 2.5)

    def test_loaded_when_any_1_minute_load_is_above_half_the_cores(self):
        quiet = [{"start": [7.9, 12.0, 12.0], "end": [8.0, 12.0, 12.0]}]
        self.assertFalse(bench_hooks.is_loaded(quiet, 16))
        self.assertTrue(bench_hooks.is_loaded(quiet + [{"start": [3.0, 1, 1], "end": [8.1, 1, 1]}], 16))
        self.assertFalse(bench_hooks.is_loaded([{"start": None, "end": None}], 16))

    def test_noop_wrapper_runs_the_full_path_and_allows(self):
        # A profile hook records whether any evaluate() ran: the wrapper's no-op policy
        # does, the lookup-only entry stops at the lookup.
        tmp = tempfile.mkdtemp(prefix="bp-core-bench-")
        self.addCleanup(shutil.rmtree, tmp, True)
        wrapper = bench_hooks.write_noop_wrapper(tmp)
        stdin = json.dumps(_bash("ls")).encode("utf-8")
        probe = ("import io, runpy, sys\n"
                 "seen, stderr, sys.stderr = [], sys.stderr, io.StringIO()\n"
                 "sys.setprofile(lambda f, e, a: seen.append(1) if e == 'call' and f.f_code.co_name == 'evaluate' else None)\n"
                 "sys.argv, code = sys.argv[1:], None\n"
                 "try:\n"
                 "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
                 "except SystemExit as exc:\n"
                 "    code = exc.code\n"
                 "finally:\n"
                 "    sys.setprofile(None)\n"
                 "    notes, sys.stderr = sys.stderr.getvalue(), stderr\n"
                 "sys.stderr.write('EVALUATED %s EXIT %s NOTES %r\\n' % (bool(seen), code, notes))\n")
        for entry, args, runs_policy in ((wrapper, [bench_hooks.NOOP_POLICY], True),
                                         (bench_hooks.HOOK, [bench_hooks.LOOKUP_ONLY_POLICY], False)):
            with self.subTest(entry=os.path.basename(entry)):
                proc = subprocess.run([sys.executable, "-I", "-c", probe, entry] + args,
                                      input=stdin, capture_output=True, timeout=60)
                self.assertEqual((proc.stdout, proc.returncode), (b"", 0))
                stderr = proc.stderr.decode("utf-8", "replace")
                if runs_policy:   # evaluate ran and returned: the hook noted nothing
                    self.assertIn("EVALUATED True EXIT 0 NOTES ''", stderr)
                else:
                    self.assertRegex(stderr, r"EVALUATED False EXIT 0 NOTES .*unknown policy")

    def test_runs_must_be_positive(self):
        entry = self._entry("import sys\nsys.stdin.read()\n")
        with self.assertRaises(ValueError):
            bench_hooks.bench(entry, [], [_bash("ls")], sys.executable, runs=0)
        with self.assertRaises(ValueError):
            bench_hooks.bench(entry, [], [], sys.executable, runs=3)

    def test_load_payloads_drops_oversized(self):
        path = os.path.join(self.tmp, "payloads.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            for command in ("ls", "x" * 2000, "pwd"):
                f.write(json.dumps(_bash(command)) + "\n")
        got = bench_hooks.load_payloads(path, max_bytes=1000)
        self.assertEqual([p["tool_input"]["command"] for p in got], ["ls", "pwd"])

    def test_machine_class_is_cpu_and_cores_only(self):
        machine = bench_hooks.machine_class()
        self.assertTrue(machine.endswith("%d cores" % os.cpu_count()), machine)
        for private in (socket.gethostname(), getpass.getuser()):
            if private:
                self.assertNotIn(private, machine)


class RecordTest(unittest.TestCase):
    def setUp(self):
        with open(_RECORD, encoding="utf-8") as f:
            self.text = f.read()
        self.record = json.loads(self.text)

    def test_record_has_the_plan_fields_for_both_guards(self):
        self.assertEqual(sorted(self.record), sorted(_GUARDS))
        for guard in _GUARDS:
            entry = self.record[guard]
            with self.subTest(guard=guard):
                for key in ("p50_ms", "p95_ms", "n", "python", "machine", "baseline_tag"):
                    self.assertIn(key, entry)
                self.assertGreaterEqual(entry["rounds"], 5)
                self.assertGreaterEqual(entry["warmup"], 20)
                self.assertEqual(entry["baseline_tag"], "governance--v0.5.0")
                self.assertGreaterEqual(entry["n"], 200)
                self.assertLessEqual(entry["p50_ms"], entry["p95_ms"])
                self.assertRegex(entry["date"], r"^\d{4}-\d{2}-\d{2}$")
                self.assertRegex(entry["machine"], r", \d+ cores$")

    def test_record_has_old_and_core_per_interpreter_and_an_empty_after_port(self):
        for guard in _GUARDS:
            entry = self.record[guard]
            with self.subTest(guard=guard):
                rows = entry["by_python"]
                self.assertGreaterEqual(len(rows), 2)
                self.assertEqual(len({r["python"] for r in rows}), len(rows))
                for row in rows:
                    self.assertRegex(row["python"], r"^CPython \d+\.\d+\.\d+$")
                    for side in ("old", "core_full_path", "core_lookup_only"):
                        fig = row[side]
                        self.assertEqual(fig["n"], entry["n"])
                        self.assertEqual(len(fig["rounds"]), entry["rounds"])
                        p95s = sorted(r["p95_ms"] for r in fig["rounds"])
                        self.assertEqual(fig["p95_ms"], bench_hooks.median(p95s))
                        self.assertEqual((fig["p95_min_ms"], fig["p95_max_ms"]), (p95s[0], p95s[-1]))
                        self.assertLessEqual(fig["p50_ms"], fig["p95_ms"])
                    self.assertNotIn("core", row)
                    self.assertEqual(row["headroom_ms"], bench_hooks.headroom(row))
                    load = row["load"]
                    self.assertEqual(load["cores"], int(entry["machine"].rsplit(", ", 1)[1].split()[0]))
                    self.assertEqual(len(load["rounds"]), entry["rounds"])
                    self.assertEqual(load["loaded"], bench_hooks.is_loaded(load["rounds"], load["cores"]))
                    self.assertNotIn("writes_bytecode", row)
                    self.assertEqual(set(row["core_imports"]["cumulative_ms"]),
                                     set(bench_hooks.IMPORT_WATCH))
                    self.assertIn("measured", row["core_imports"]["method"])
                    self.assertIn("after_port", row)
                    self.assertIsNone(row["after_port"])
                # The plan's top-level figures are the first interpreter's old guard.
                self.assertEqual({k: entry[k] for k in ("p50_ms", "p95_ms", "n")},
                                 {k: rows[0]["old"][k] for k in ("p50_ms", "p95_ms", "n")})
                self.assertEqual(entry["python"], rows[0]["python"])

    def test_record_says_the_core_measures_overhead_only(self):
        for guard in _GUARDS:
            note = self.record[guard]["core_note"]
            self.assertIn("No policy is ported", note)
            self.assertIn("overhead", note)
            self.assertIn("core_full_path", note)

    def test_committed_record_was_measured_on_a_quiet_machine(self):
        for guard in _GUARDS:
            entry = self.record[guard]
            self.assertIs(entry["loaded"], False, guard)
            self.assertEqual(entry["loaded"], any(r["load"]["loaded"] for r in entry["by_python"]))

    def test_record_makes_no_compile_claim(self):
        self.assertNotIn("compiled", self.text)
        self.assertNotIn("writes_bytecode", self.text)

    def test_record_states_the_budget_gap_where_overhead_exceeds_it(self):
        for guard in _GUARDS:
            entry = self.record[guard]
            self.assertEqual(entry["budget_gap"], bench_hooks.budget_gap(entry["by_python"]))

    def test_record_holds_nothing_operator_specific(self):
        for marker in ("/Users/", "/home/", "/opt/", "/Library/", "/private/", "/var/folders/"):
            self.assertNotIn(marker, self.text)
        for private in (socket.gethostname(), getpass.getuser()):
            if private:
                self.assertNotIn(private, self.text)


class StabilityTest(unittest.TestCase):
    # Max/min of the round p95s within one measurement above this: too noisy to judge.
    NOISY = 2.0

    def test_interleaved_measurements_agree_on_the_median_p95(self):
        cores = os.cpu_count() or 1
        load = bench_hooks.load_sample()
        if load is not None and load[0] > cores / 2.0:
            self.skipTest("machine loaded: 1-minute load %.2f > half of %d cores" % (load[0], cores))
        guards_dir = os.environ.get(_BASELINE_ENV)
        if guards_dir:
            entry, args = os.path.join(guards_dir, "secret_output_guard.py"), []
        else:
            entry, args = bench_hooks.HOOK, ["secret_output_guard"]
        payloads = bench_hooks.load_payloads(bench_hooks.corpus_payloads("secret_output_guard"))
        # The same entry twice in one call: both see every load change, so a shift
        # between them cannot fail the comparison.
        first, second = bench_hooks.bench_rounds([(entry, args), (entry, args)], payloads,
                                                 sys.executable, runs=20, rounds=3, warmup=5)
        for result in (first, second):
            if result["p95_max_ms"] > self.NOISY * result["p95_min_ms"]:
                self.skipTest("machine too noisy: round p95 %.1f..%.1f ms"
                              % (result["p95_min_ms"], result["p95_max_ms"]))
        a, b = first["p95_ms"], second["p95_ms"]
        self.assertLessEqual(abs(a - b), 0.25 * min(a, b), "median p95 %.2f vs %.2f ms" % (a, b))


@unittest.skipUnless(os.environ.get(_BASELINE_ENV),
                     "set %s to <governance checkout at the baseline tag>/guards" % _BASELINE_ENV)
class LiveBudgetTest(unittest.TestCase):
    def test_core_within_a_generous_ceiling_of_the_old_guard(self):
        guards_dir = os.environ[_BASELINE_ENV]
        for guard in _GUARDS:
            with self.subTest(guard=guard):
                payloads = bench_hooks.load_payloads(bench_hooks.corpus_payloads(guard))
                old, core = bench_hooks.bench_interleaved(
                    [(os.path.join(guards_dir, guard + ".py"), []), (bench_hooks.HOOK, [guard])],
                    payloads, sys.executable, runs=30)
                self.assertEqual(bench_hooks.check({guard: old}, {guard: core},
                                                   factor=_LOADED_MACHINE_CEILING), [],
                                 "old %r core %r" % (old, core))


if __name__ == "__main__":
    unittest.main()
