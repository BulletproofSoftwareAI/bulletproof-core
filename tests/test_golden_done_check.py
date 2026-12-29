"""Golden replay of the done-check (``tools/done_check_golden.py``).

The core replay always runs: every recorded case through ``claude_code_hook.py
done_check`` must match byte for byte or differ only as ``KNOWN_DIFFS.md`` lists.
The baseline self-check needs a validation-gate checkout at the recorded commit:
point ``BULLETPROOF_VALIDATION_GATE`` at its ``completion_claim_gate.py`` to run it;
without it that test is skipped and says so.
"""

import json
import os
import subprocess
import sys
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_TOOLS = os.path.join(_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

import done_check_golden as golden  # noqa: E402

_GATE_ENV = "BULLETPROOF_VALIDATION_GATE"
_HEAD = "COMPLETION-CLAIM GATE refused this turn's done-claim: evidence is missing."


def _block(reason):
    return json.dumps({"decision": "block", "reason": reason}) + "\n"


def _case(stdout, prompt=None, exit=0):
    return {"id": "x", "stdout": stdout, "exit": exit, "prompt": prompt}


class Compare(unittest.TestCase):
    def test_identical(self):
        self.assertEqual(golden.compare(_case("{}\n"), _case("{}\n"), core=True), "identical")

    def test_pass_through_is_listed_for_the_core_only(self):
        self.assertEqual(golden.compare(_case("{}\n"), _case(""), core=True), "stop-pass-through")
        self.assertEqual(golden.compare(_case("{}\n"), _case(""), core=False), "mismatch")

    def test_judge_error_keeps_its_head_line(self):
        want = _block(golden.ERROR_HEAD + "\nVerifier (m) did not answer: x\nhint A")
        self.assertEqual(golden.compare(_case(want), _case(_block(golden.ERROR_HEAD + "\nother")), True),
                         "judge-error-hint")
        self.assertEqual(golden.compare(_case(want), _case(_block("COMPLETION-CLAIM GATE other\n")), True),
                         "mismatch")
        self.assertEqual(golden.compare(_case(want), _case(""), True), "mismatch")

    def test_judge_error_hint_needs_a_block_on_both_sides(self):
        want = _block(golden.ERROR_HEAD + "\nVerifier (m) did not answer: x\nhint A")
        unblocked = json.dumps({"reason": golden.ERROR_HEAD + "\nother"}) + "\n"
        allowed = json.dumps({"decision": "approve", "reason": golden.ERROR_HEAD}) + "\n"
        extra = json.dumps({"decision": "block", "reason": golden.ERROR_HEAD + "\nx",
                            "continue": False}) + "\n"
        for actual in (unblocked, allowed, extra):
            self.assertEqual(golden.compare(_case(want), _case(actual), True), "mismatch", actual)
        self.assertEqual(golden.compare(_case(unblocked), _case(_block(golden.ERROR_HEAD + "\nx")),
                                        True), "mismatch")

    def test_any_other_difference_is_a_mismatch(self):
        want = _block(_HEAD + "\nThis turn says the work is done.")
        for actual in (_case(_block(_HEAD + "\nThis turn says the work is done!")),
                       _case(""), _case("{}\n"), _case(want, exit=1), _case(want, prompt="p")):
            self.assertEqual(golden.compare(_case(want), actual, core=True), "mismatch", actual)
        self.assertEqual(golden.compare(_case("", prompt="a"), _case("", prompt="b"), True), "mismatch")

    def test_normalise_touches_only_home_and_the_prompt_nonce(self):
        text = "x <<<0123456789abcdef_BEGIN>>> 0123456789abcdef /h/home/a /h/home"
        nonce = golden.prompt_nonce(text)
        self.assertEqual(nonce, "0123456789abcdef")
        self.assertEqual(golden.normalise(text, "/h/home", nonce),
                         "x <<<<NONCE>_BEGIN>>> <NONCE> <HOME>/a <HOME>")
        self.assertEqual(golden.normalise("plain 0123456789abcdef", "/h"), "plain 0123456789abcdef")
        # Nonce-shaped text in the output is not a nonce unless the prompt generated it.
        self.assertEqual(golden.normalise(text, "/h/home"),
                         "x <<<0123456789abcdef_BEGIN>>> 0123456789abcdef <HOME>/a <HOME>")
        self.assertIsNone(golden.prompt_nonce(None))

    def test_fake_judge_keeps_every_prompt(self):
        case = {"id": "x", "transcript": [], "message": "m", "judge": "{}"}
        r = golden._Run(case)
        try:
            judge_env = r.env(case, raw=True)
            for prompt in ("first", "second"):
                subprocess.run([r.judge], input=prompt.encode(), env=judge_env,
                               capture_output=True, check=True, timeout=30)
            with open(r.prompt_out, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "firstsecond")
        finally:
            r.close()


class Corpus(unittest.TestCase):
    def test_every_payload_has_one_recorded_case(self):
        ids = [p["id"] for p in golden.load(golden.PAYLOADS)]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual([c["id"] for c in golden.load(golden.CASES)], ids)

    def test_corpus_covers_both_stages(self):
        cases = golden.load(golden.CASES)
        heads = {json.loads(c["stdout"])["reason"].split("\n")[0] if c["stdout"] != "{}\n" else "pass"
                 for c in cases}
        self.assertEqual(heads, {"pass", _HEAD, "COMPLETION-CLAIM GATE refused this turn's done-claim.",
                                 golden.ERROR_HEAD})
        self.assertTrue(any(c["prompt"] for c in cases))
        self.assertFalse(any("/" in (c["stdout"] or "") and "<HOME>" not in c["stdout"]
                             and "/Users/" in c["stdout"] for c in cases))


class Replay(unittest.TestCase):
    def test_core_replay_matches(self):
        counts, bad = golden.replay(golden.load(golden.CASES), golden.load(golden.PAYLOADS),
                                    lambda c: golden.run_core(_ROOT, c, sys.executable), True)
        self.assertEqual(bad, [])
        self.assertGreater(counts.get("identical", 0), 0)
        self.assertLessEqual(set(counts), {"identical", "stop-pass-through", "judge-error-hint"})

    @unittest.skipUnless(os.environ.get(_GATE_ENV), "set %s to a validation-gate "
                         "completion_claim_gate.py to run the baseline self-check" % _GATE_ENV)
    def test_baseline_gate_replays_identically(self):
        counts, bad = golden.replay(golden.load(golden.CASES), golden.load(golden.PAYLOADS),
                                    lambda c: golden.run_gate(os.environ[_GATE_ENV], c), False)
        self.assertEqual(bad, [])
        self.assertEqual(set(counts), {"identical"})


if __name__ == "__main__":
    unittest.main()
