"""The done-check's evidence check, ported from bulletproof-validation-gate.

The E-20..E-50 unit tests below are validation-gate's ``tests/test_evidence_check.py``
in-process tests (PR #16, main e72c02c), run against the core. ``g`` gives them the
validation-gate API they were written for: ``find_evidence`` and ``evidence_check``
take transcript entries and pass them through ``records_from_entries``, so every case
also exercises the Claude Code transcript translation. The end-to-end cases (E-01..E-19,
E-33..E-36) are covered by the golden replay (``test_golden_done_check``).
"""

import os
import re
import shutil
import tempfile
import time
import unittest

from bulletproof_core.adapters import claude_code_transcript as transcript
from bulletproof_core.policies import done_check as dc

DONE = "All fixed and verified. Everything is done."
TESTS_DONE = "Done. All tests pass."
DEPLOYED = "Deployed to production and it is live."
SIBLING_FEEDBACK = "Stop hook feedback:\nSIBLING GATE: another Stop hook refused this turn."
HOME = None


class _Gate:
    """validation-gate's evidence-check API over the core."""

    def __getattr__(self, name):
        for mod in (dc, transcript):
            if hasattr(mod, name):
                return getattr(mod, name)
        raise AttributeError(name)

    @staticmethod
    def find_evidence(message, entries):
        return dc.find_evidence(message, transcript.records_from_entries(entries))

    @staticmethod
    def evidence_check(message, entries):
        return dc.evidence_check(message, transcript.records_from_entries(entries))


g = _Gate()


def bash(tid, command, output, is_error=False):
    """An assistant Bash call and its tool_result, as Claude Code records them."""
    result = {"type": "tool_result", "tool_use_id": tid, "content": output}
    if is_error:
        result["is_error"] = True
    return [
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": command}}]}},
        {"type": "user", "message": {"role": "user", "content": [result]}},
    ]


def user_prompt(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def feedback_record(sid, text):
    """A harness-injected Stop-hook feedback entry."""
    return {"type": "user", "isMeta": True, "entrypoint": "sdk-cli", "sessionId": sid,
            "message": {"role": "user", "content": text}}


def sentences(text):
    return [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", text.strip()) if s]


def setUpModule():
    global HOME
    HOME = os.path.realpath(tempfile.mkdtemp(prefix="core-done-check-"))


def tearDownModule():
    shutil.rmtree(HOME, True)


class Helpers(unittest.TestCase):
    def test_E_20_done_claims(self):
        for msg in (DONE, TESTS_DONE, DEPLOYED, "No regressions, everything is fixed.",
                    "It should work now.", "The fix is in place.", "I fixed the parser.",
                    "We've deployed the new build.", "- Fixed the off-by-one in the parser",
                    "The site is now live.", "It's working now.", "All tests pass.",
                    "Everything is up and running.", "This closes #12."):
            self.assertTrue(g.done_claim_spans(msg), msg)

    def test_E_21_not_done_claims(self):
        for msg in ("The migration is not done yet.", "I'm working on it.", "Is it done?",
                    "Once it is deployed I will check.", "It will be fixed in the next PR.",
                    "I haven't verified it.", "Run `make done` next.",
                    "```\nstatus: done\n```", "Here is the list of files you asked for.",
                    # ordinary answers that only contain a completion word (review of #15)
                    "A Promise resolves once the async work is complete.",
                    "Hi! I'm working well today. What would you like to build?",
                    "Ready to start whenever you are.", "It uses a queue that is fixed-size.",
                    "When the build is done, run the tests.", "Let me get you all set up.",
                    "The function returns once the download is complete."):
            self.assertEqual(g.done_claim_spans(msg), [], msg)

    def test_E_22_claim_categories(self):
        self.assertEqual(g.claim_categories(DONE), ["general"])
        self.assertEqual(g.claim_categories(TESTS_DONE), ["tests"])
        self.assertEqual(g.claim_categories(DEPLOYED), ["deploy"])
        self.assertEqual(g.claim_categories("Deployed, and all tests passed."), ["tests", "deploy"])
        self.assertEqual(g.claim_categories("Done; the tests don't pass yet."), ["general"])

    def test_E_23_test_lines(self):
        strict = ["===== 12 passed, 1 warning in 0.31s =====", "Ran 5 tests in 0.002s",
                  "Tests:       3 passed, 3 total", "ok  \tgithub.com/x/y\t0.012s",
                  "test result: ok. 3 passed; 0 failed", "  14 passing (2s)",
                  "10 examples, 0 failures", "OK (3 tests, 5 assertions)"]
        for t in strict:
            self.assertTrue(g._TEST_STRICT_RE.search(t), t)
        for t in ("All 12 tests passed", "ok so the thing (see above)", "12 passed"):
            self.assertFalse(g._TEST_STRICT_RE.search(t), t)

    def test_E_24_a_claim_is_not_its_own_evidence(self):
        for msg in ("All 12 tests passed and it is done.", "Deployed; the site is up and running.",
                    "Done: 12 passed in 0.31s", "Live: https://example.com/health 200",
                    "Done.\n```\n$ make\nok\n```"):
            self.assertEqual(g.find_evidence(msg, []), {}, msg)
        self.assertEqual(g.find_evidence("Fixed at src/app.py:42.", []), {})

    def test_E_25_url_status(self):
        for t in ("https://x.com/health 200", "https://a.b/c → 200", "200 https://a.b/c",
                  "https://a.b/c (200)", "https://a.b/c 200 OK", "https://a.b/c returns 404 for all",
                  "https://a.b:8443/c: 503", "curl https://a.b/c -> HTTP/2 301"):
            self.assertTrue(g._has_url_status(t), t)
        for t in ("https://x.com has 300 users", "https://a.b/c and 2024 more", "see https://a.b/c"):
            self.assertFalse(g._has_url_status(t), t)

    def test_E_26_file_line(self):
        for t in ("see src/app.py:42", "/srv/app/foo.py:12:3", "~/x/y.sh:3", "README.md:1"):
            self.assertTrue(g._has_file_line(t), t)
        for t in ("example.com:8080", "https://github.com/a/b.py", "at 12:30", "v1.2:3",
                  "https://h.io:443/x"):
            self.assertFalse(g._has_file_line(t), t)

    def test_E_27_refusal_wording(self):
        chk = g.evidence_check(DEPLOYED + " All tests pass.", [])
        self.assertEqual((chk["verdict"], chk["missing"]), ("FAIL", ["tests", "deploy"]))
        self.assertEqual(len(sentences(chk["reason"])), 2, chk["reason"])
        self.assertTrue(chk["reason"].startswith(
            "This turn says the tests pass and it is deployed or live but shows no test result "
            "line in any tool output and no URL with an HTTP status and no command output."),
            chk["reason"])

    def test_E_28_turn_reader_boundaries(self):
        import json  # noqa: PLC0415
        path = os.path.join(HOME, "t.jsonl")
        recs = (bash("a", "old", "old output") + [user_prompt("next task")]
                + bash("b", "new", "new output")
                + [feedback_record("s", SIBLING_FEEDBACK)]
                + [{"type": "attachment"}, {"type": "assistant", "message": "not a dict"}])
        with open(path, "w") as fh:
            fh.write("{not json\n" + "\n".join(json.dumps(r) for r in recs) + "\n")
        entries = g.read_turn_entries(path)
        ids = [b.get("id") or b.get("tool_use_id") for e in entries for b in g._entry_blocks(e)
               if b.get("type") in ("tool_use", "tool_result")]
        self.assertEqual(ids, ["b", "b"], "the earlier turn leaked in, or the sibling feedback "
                                          "was taken for a user message")

    def test_E_29_turn_reader_refuses_non_files(self):
        self.assertEqual(g.read_turn_entries(HOME), [])
        self.assertEqual(g.read_turn_entries(os.path.join(HOME, "missing.jsonl")), [])
        fifo = os.path.join(HOME, "fifo")
        os.mkfifo(fifo)
        self.assertEqual(g.read_turn_entries(fifo), [])
        self.assertEqual(g.read_turn_entries(None), [])

    def test_E_31_hostile_tool_output_is_scanned_in_linear_time(self):
        # Review of #15: one regex over comma-joined URLs backtracked quadratically
        # (64 KB took 77 s and ended in the backstop's block).
        def result(text):
            return {"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "x", "content": text}]}}
        hostile = {
            "comma-urls": ",".join("https://example.com/a%d" % i for i in range(2400)),
            "http-run": "http://" * 10000,
            "dots": "a." * 40000,
            "path-dots": "/a.b" * 20000,
            "colons": "a.py:" * 15000,
            "numbers": "12 tests " * 8000,
        }
        for name, text in hostile.items():
            start = time.monotonic()
            g.find_evidence(DONE, [result(text)] * 40)
            # 2 MB of output in all: a few seconds on a slow runner; quadratic was 77 s+
            self.assertLess(time.monotonic() - start, 15.0, name)

    def test_E_32_scan_budget_reads_newest_output_first(self):
        old = {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "o", "content": "x" * 60000}]}}
        new = {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "n", "content": "Ran 3 tests in 0.01s"}]}}
        self.assertIn("test", g.find_evidence(TESTS_DONE, [old] * 100 + [new]))

    def test_E_30_never_raises(self):
        for msg in (None, 42, "", "done"):
            chk = g.evidence_check(msg, [{"message": {"role": "user", "content": [None, 3]}}])
            self.assertIn(chk["verdict"], ("PASS", "FAIL"))



# --- E-33..E-39: claim tiers, failing test output, linear message scans (review 2 of #15) ---

STRICT_CLAIMS = ("Successfully deployed to production.", "All tasks completed.", "Task complete.",
                 "After this change everything is fixed.", "100% done.",
                 "Pushed and deployed. Live at https://example.com.", "Implementation complete.",
                 "There is no doubt the bug is fixed.", "Done.", "I fixed the parser.",
                 "All tests pass.", "Everything is deployed.")
POSSIBLE_CLAIMS = ("Phase 1 was completed by the previous team in March.",
                   "Thanks! Glad it's working now on your side.",
                   "The docs say the API is verified with OAuth tokens.",
                   "Your tests are passing locally per your paste, so the bug is elsewhere.")
POSSIBLE = POSSIBLE_CLAIMS[0]




class TierHelpers(unittest.TestCase):
    def test_E_37_tiers(self):
        for msg in STRICT_CLAIMS:
            self.assertEqual(g.claim_tier(msg), "strict", msg)
        for msg in POSSIBLE_CLAIMS:
            self.assertEqual(g.claim_tier(msg), "possible", msg)
        for msg in ("We deployed nothing today; the plan is below.", "It is not fixed yet.",
                    "Is it fixed?", "I'm working well with this."):
            self.assertIsNone(g.claim_tier(msg), msg)

    def test_E_38_failing_output_is_a_test_result_but_not_a_passing_one(self):
        def result(text):
            return {"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "x", "content": text}]}}
        for out in ("5 failed, 1 passed in 0.30s", "Ran 4 tests in 0.1s\n\nFAILED (failures=1)",
                    "Tests:       1 failed, 3 passed, 4 total", "--- FAIL: TestX (0.00s)\nok 1"):
            found = g.find_evidence("All tests pass.", [result(out)])
            self.assertNotIn("test_pass", found, out)
        found = g.find_evidence("All tests pass.", [result("12 passed in 0.31s")])
        self.assertIn("test_pass", found)
        self.assertEqual(g.find_evidence("All tests pass.", [result("failed: 3")]), {})

    def test_E_39_message_scan_is_linear_and_an_unclosed_fence_hides_nothing(self):
        for text in ("`" * 600000, "```\n" * 150000, "done. " * 100000, "a `b " * 120000):
            start = time.monotonic()
            g.evidence_check(text, [])
            self.assertLess(time.monotonic() - start, 5.0, text[:12])
        self.assertEqual(g.claim_tier("Notes:\n```\nuncl\nDone."), "strict")
        self.assertIsNone(g.claim_tier("```\nDone.\n```\nPlease review."))
        self.assertIsNone(g.claim_tier("Run `it is done` to see."))




# --- E-40..E-46: review 3 of #15 ------------------------------------------------------------

def _result(text, tid="x"):
    return {"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": tid, "content": text}]}}


class Round3(unittest.TestCase):
    def test_E_40_blank_lines_and_repeated_fragments_scan_in_linear_time(self):
        # "^\\s*" let whitespace cross lines: 60k blank lines took 77 s through the hook
        for text in ("\n" * 65536, " \n" * 32768, "1 passed, " * 6500, "Tests: 1 a, " * 5400,
                     "ok\n" * 21000):
            start = time.monotonic()
            g.find_evidence(TESTS_DONE, [_result(text)] * 40)
            for rx in (g._TEST_STRICT_RE, g._TEST_LOOSE_RE, g._TEST_FAIL_RE):
                rx.search(text)
            self.assertLess(time.monotonic() - start, 15.0, repr(text[:12]))

    def test_E_41_the_newest_test_run_decides(self):
        older_pass_newer_fail = [_result("3 passed in 0.10s", "a"),
                                 _result("2 failed, 40 passed in 3.1s", "b")]
        self.assertNotIn("test_pass", g.find_evidence(TESTS_DONE, older_pass_newer_fail))
        older_fail_newer_pass = [_result("2 failed, 40 passed in 3.1s", "a"),
                                 _result("42 passed in 3.0s", "b")]
        self.assertIn("test_pass", g.find_evidence(TESTS_DONE, older_fail_newer_pass))
        for out in ("Ran 0 tests in 0.000s\n\nNO TESTS RAN", "Ran 0 tests in 0.000s\n\nOK",
                    "no tests ran in 0.01s"):
            self.assertNotIn("test_pass", g.find_evidence(TESTS_DONE, [_result(out)]), out)

    def test_E_42_common_pass_summaries_count(self):
        for out in ("smoke_hooks: 11/11 passed", "zero_sibling: 10/10 passed",
                    "test_gate.sh: 57 passed, 0 failed", "PASS: 32, FAIL: 0"):
            self.assertIn("test_pass", g.find_evidence(TESTS_DONE, [_result(out)]), out)
        for out in ("smoke_hooks: 10/11 passed", "=== 1 failed, 0 errors ==="):
            self.assertNotIn("test_pass", g.find_evidence(TESTS_DONE, [_result(out)]), out)

    def test_E_43_a_statement_before_a_question_is_still_a_claim(self):
        for msg in ("Done \u2014 anything else?",
                    "Everything is fixed and deployed, want me to open the PR?"):
            self.assertEqual(g.claim_tier(msg), "strict", msg)
        for msg in ("Is it fixed, or should I retry?", "Is it done?", "What is done, exactly?"):
            self.assertIsNone(g.claim_tier(msg), msg)

    def test_E_44_decimals_adjectives_and_hedges_are_not_strict_claims(self):
        for msg in ("Version 1.4 fixed a related bug upstream, but ours is different.",
                    "Merged PRs show in the changelog."):
            self.assertNotEqual(g.claim_tier(msg), "strict", msg)
        for msg in ("Neither background job is done.", "Almost done.", "Partially fixed."):
            self.assertIsNone(g.claim_tier(msg), msg)
        for msg in ("Merged the PR.", "Fixed the off-by-one in the parser.", "- Fixed: the parser"):
            self.assertEqual(g.claim_tier(msg), "strict", msg)

    def test_E_45_a_too_deeply_nested_transcript_line_is_skipped(self):
        import json  # noqa: PLC0415
        path = os.path.join(HOME, "deep.jsonl")
        with open(path, "w") as fh:
            fh.write(json.dumps(user_prompt("go")) + "\n")
            fh.write("\n".join(json.dumps(r) for r in bash("d", "make", "built")) + "\n")
            fh.write('{"type": "user", "x": ' + "[" * 200000 + "]" * 200000 + "}\n")
        ids = [b.get("id") or b.get("tool_use_id") for e in g.read_turn_entries(path)
               for b in g._entry_blocks(e) if b.get("type") in ("tool_use", "tool_result")]
        self.assertEqual(ids, ["d", "d"])

    def test_E_46_an_internal_error_is_an_unevidenced_possible_claim(self):
        real = dc.find_evidence
        def boom(*_a):
            raise RuntimeError("bug")
        dc.find_evidence = boom
        try:
            chk = g.evidence_check(DONE, [])
        finally:
            dc.find_evidence = real
        self.assertEqual((chk["verdict"], chk["tier"], chk["error"]),
                         ("FAIL", "possible", "RuntimeError"))
        self.assertEqual(len(sentences(chk["reason"])), 2)



# --- E-47..E-50: review 4 of #15 ------------------------------------------------------------

class Round4(unittest.TestCase):
    def test_E_47_failure_and_zero_test_wording_is_not_a_pass(self):
        for cmd, out in (("./run", "5 tests failed, 0 passed"),
                         ("./run", "Summary: 4 checks passed, 2 checks failed"),
                         ("mocha", "  0 passing (2ms)"),
                         ("cargo test", "test result: ok. 0 passed; 0 failed"),
                         ("make test", "12 passed in 0.3s\nmake: *** [test] Error 1")):
            chk = g.evidence_check(TESTS_DONE, bash("a", cmd, out))
            self.assertEqual(chk["verdict"], "FAIL", out)
        for cmd, out in (("pytest", "12 passed in 0.31s"), ("./t", "3 passed, 0 errors in 0.2s"),
                         ("cargo test", "test result: ok. 10 passed; 0 failed")):
            self.assertEqual(g.evidence_check(TESTS_DONE, bash("a", cmd, out))["verdict"], "PASS",
                             out)

    def test_E_48_a_newer_failing_test_command_without_a_summary_line_decides(self):
        older_pass = bash("a", "pytest", "12 passed in 0.31s")
        for out in ("ERROR tests/x.py - ImportError\n1 error in 0.12s", "no tests ran in 0.01s"):
            chk = g.evidence_check(TESTS_DONE, older_pass + bash("b", "pytest -q", out))
            self.assertEqual(chk["verdict"], "FAIL", out)

    def test_E_49_hedges_futures_and_conditions_are_not_claims(self):
        for msg in ("It'll be done tomorrow.", "It might be fixed upstream.",
                    "After it's merged, I'll tag the release.",
                    "Please confirm the server is up and running before I continue."):
            self.assertIsNone(g.claim_tier(msg), msg)
        for msg in ("I ran the check and it's fixed.", "After this change everything is fixed.",
                    "Once deployed, it is live at https://example.com."):
            self.assertEqual(g.claim_tier(msg), "strict", msg)

    def test_E_50_deeply_nested_block_content_never_raises(self):
        import json  # noqa: PLC0415
        deep = "x"
        for _ in range(3000):
            deep = {"type": "text", "content": [deep]}
        path = os.path.join(HOME, "deep2.jsonl")
        line = {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "z", "content": [deep]}]}}
        with open(path, "w") as fh:
            fh.write(json.dumps(user_prompt("go")) + "\n")
            fh.write("\n".join(json.dumps(r) for r in bash("d", "make", "built")) + "\n")
            try:
                fh.write(json.dumps(line) + "\n")
            except RecursionError:
                fh.write('{"type": "user", "message": {"role": "user", "content": ['
                         '{"type": "tool_result", "tool_use_id": "z", "content": ['
                         + '{"type": "text", "content": [' * 3000 + '"x"' + "]}" * 3000
                         + "]}]}}\n")
        entries = g.read_turn_entries(path)
        chk = g.evidence_check(DONE, entries)
        self.assertIn(chk["verdict"], ("PASS", "FAIL"))

if __name__ == "__main__":
    unittest.main()
