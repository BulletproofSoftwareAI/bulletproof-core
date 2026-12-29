"""The done-check as a core policy: stage routing, the judge, the registry, Claude Code."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from bulletproof_core.adapters import claude_code
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRecord
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.policies import done_check as dc
from bulletproof_core.verdict import ALLOW, Decision

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_HOOK = os.path.join(_ROOT, "src", "bulletproof_core", "adapters", "claude_code_hook.py")


def stop(claim, evidence=()):
    return CoreEvent(kind=EventKind.STOP, session_id="s", framework="test", adapter_version="0",
                     claim=claim, evidence=tuple(evidence))


def shell(command, output, seq=0, exit_status=None):
    return ToolRecord(seq=seq, category=ToolCategory.SHELL, name="Bash",
                      input={"command": command}, output=output, exit_status=exit_status, ts="")


class Judge:
    def __init__(self, reply=None, raises=None, label="test-model via test"):
        self.reply, self.raises, self.label, self.prompts = reply, raises, label, []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        if self.raises is not None:
            raise self.raises
        return self.reply


def ctx(judge=None, excerpt=None):
    return PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable,
                         judge=judge, judge_excerpt=excerpt)


PASS = json.dumps({"verdict": "PASS", "reason": "ok", "missing_evidence": ""})
FAIL = json.dumps({"verdict": "FAIL", "reason": "nothing shown", "missing_evidence": "output"})
STRICT = "Done. Everything is fixed."
POSSIBLE = "Phase 1 was completed by the previous team in March."
EVIDENCE = [shell("pytest -q", "12 passed in 0.31s")]


class Route(unittest.TestCase):
    def test_route_table(self):
        cases = [
            (("FAIL", "strict"), True, "refuse"), (("FAIL", "strict"), False, "refuse"),
            (("FAIL", "possible"), True, "judge"), (("FAIL", "possible"), False, "refuse"),
            (("PASS", "strict"), True, "judge"), (("PASS", "strict"), False, "pass"),
            (("PASS", None), True, "judge"), (("PASS", None), False, "pass"),
        ]
        for (verdict, tier), judge, want in cases:
            self.assertEqual(dc.route({"verdict": verdict, "tier": tier}, judge), want,
                             (verdict, tier, judge))


class Policy(unittest.TestCase):
    def evaluate(self, event, judge=None, excerpt=None):
        return dc.POLICY.evaluate(event, ctx(judge, excerpt))

    def test_no_claim_or_no_completion_language_passes(self):
        for claim in (None, "", "   ", "Here is the list of files you asked for."):
            self.assertIs(self.evaluate(stop(claim)), ALLOW, claim)

    def test_strict_claim_without_evidence_continues_with_the_evidence_refusal(self):
        v = self.evaluate(stop(STRICT))
        self.assertEqual(v.decision, Decision.CONTINUE)
        self.assertEqual(v.reason.split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)
        self.assertEqual(v.policy, "done_check")

    def test_strict_claim_without_evidence_never_reaches_the_judge(self):
        judge = Judge(PASS)
        v = self.evaluate(stop(STRICT), judge)
        self.assertEqual(v.decision, Decision.CONTINUE)
        self.assertEqual(judge.prompts, [])

    def test_evidence_without_a_judge_passes(self):
        self.assertIs(self.evaluate(stop("All tests pass.", EVIDENCE)), ALLOW)

    def test_possible_claim_goes_to_the_judge_or_is_refused_without_one(self):
        self.assertEqual(self.evaluate(stop(POSSIBLE)).decision, Decision.CONTINUE)
        judge = Judge(PASS)
        self.assertIs(self.evaluate(stop(POSSIBLE), judge), ALLOW)
        self.assertEqual(len(judge.prompts), 1)

    def test_judge_fail_refuses_with_its_reason_and_label(self):
        v = self.evaluate(stop("All tests pass.", EVIDENCE), Judge(FAIL))
        self.assertEqual(v.decision, Decision.CONTINUE)
        self.assertEqual(v.reason, dc.judge_fail_block_text("test-model via test", "nothing shown", "output"))
        self.assertTrue(v.reason.startswith(dc.JUDGE_FAIL_HEAD + "\nVerifier (test-model via test) verdict: FAIL\n"))

    def test_judge_that_cannot_answer_fails_closed(self):
        for judge, needle in ((Judge("not json"), "parse error"),
                              (Judge(json.dumps({"verdict": "MAYBE-SECRET-VALUE"})), "parse error"),
                              (Judge(None), "parse error"),
                              (Judge(raises=dc.JudgeError("timed out after 60s")), "timed out after 60s"),
                              (Judge(raises=RuntimeError("secret detail")), "call failed: RuntimeError")):
            v = self.evaluate(stop("All tests pass.", EVIDENCE), judge)
            self.assertEqual(v.decision, Decision.CONTINUE, needle)
            self.assertEqual(v.reason.split("\n")[0], dc.JUDGE_ERROR_HEAD)
            self.assertIn(needle, v.reason)
            self.assertNotIn("secret detail", v.reason)
            self.assertNotIn("SECRET-VALUE", v.reason)   # a reply is never quoted

    def test_judge_setup_that_raises_fails_closed(self):
        def broken_excerpt():
            raise OSError("disk gone")

        class BadLabel(Judge):
            @property
            def label(self):
                raise RuntimeError("no label")

            @label.setter
            def label(self, value):
                pass

        for judge, excerpt in ((Judge(PASS), broken_excerpt), (BadLabel(PASS), None)):
            v = self.evaluate(stop("All tests pass.", EVIDENCE), judge, excerpt=excerpt)
            self.assertEqual(v.decision, Decision.CONTINUE)
            self.assertEqual(v.reason.split("\n")[0], dc.JUDGE_ERROR_HEAD)
            self.assertIn("call failed:", v.reason)
            self.assertEqual(judge.prompts, [])

    def test_refusal_signatures_match_every_refusal(self):
        texts = [dc.evidence_block_text({"reason": "r"}),
                 dc.judge_fail_block_text("m", "r", "e"), dc.judge_error_block_text("m", "r")]
        for text in texts:
            self.assertTrue(any(sig in text for sig in dc.POLICY.refusal_signatures), text)

    def test_prompt_shows_the_claim_and_the_context_excerpt(self):
        judge = Judge(PASS)
        self.evaluate(stop("All tests pass.", EVIDENCE), judge, excerpt=lambda: "EXCERPT-MARK")
        self.assertIn("All tests pass.", judge.prompts[0])
        self.assertIn("EXCERPT-MARK", judge.prompts[0])
        judge = Judge(PASS)
        self.evaluate(stop("All tests pass.", EVIDENCE), judge)
        self.assertIn("12 passed in 0.31s", judge.prompts[0])   # excerpt from the evidence

    def test_build_prompt_nonce_is_injectable(self):
        a = dc.build_prompt("c", "t", nonce="00112233")
        self.assertIn("<<<00112233_BEGIN>>>", a)
        self.assertEqual(a, dc.build_prompt("c", "t", nonce="00112233"))
        self.assertNotEqual(dc.build_prompt("c", "t"), dc.build_prompt("c", "t"))

    def test_only_stop_events(self):
        self.assertEqual(dc.POLICY.kinds, frozenset({EventKind.STOP}))


class Registry(unittest.TestCase):
    def test_done_check_is_a_built_in_policy(self):
        self.assertIs(get_policy("done_check"), dc.POLICY)
        self.assertIn("done_check", policy_names())

    def test_context_judge_defaults_to_none(self):
        c = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="")
        self.assertIsNone(c.judge)
        self.assertIsNone(c.judge_excerpt)


def _write_transcript(path, entries):
    with open(path, "w", encoding="utf-8") as fh:
        for e in entries:
            fh.write(json.dumps(e) + "\n")


def _bash(tid, command, output):
    return [
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": command}}]}},
        {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": tid, "content": output}]}},
    ]


class ClaudeCodeStop(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="core-dc-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.transcript = os.path.join(self.dir, "t.jsonl")

    def payload(self, message):
        return {"session_id": "s", "transcript_path": self.transcript, "hook_event_name": "Stop",
                "stop_hook_active": False, "last_assistant_message": message}

    def test_stop_event_carries_the_turn_evidence(self):
        _write_transcript(self.transcript, _bash("old", "ls", "old") + [
            {"type": "user", "message": {"role": "user", "content": "next"}}] + _bash("a", "pytest", "3 passed in 0.1s"))
        event = claude_code.to_core_event(self.payload("All tests pass."), "Stop")
        self.assertEqual([(r.name, r.input, r.output) for r in event.evidence],
                         [("Bash", {"command": "pytest"}, "3 passed in 0.1s")])

    def test_unreadable_transcript_gives_no_evidence(self):
        event = claude_code.to_core_event(dict(self.payload("Done."), transcript_path=self.dir), "Stop")
        self.assertEqual(event.evidence, ())

    def hook(self, payload, *args, env=None):
        proc = subprocess.run([sys.executable, "-I", _HOOK, "done_check", "--hook-event", "Stop"] + list(args),
                              input=json.dumps(payload).encode(), capture_output=True, timeout=60,
                              env=env if env is not None else dict(os.environ))
        return proc.stdout.decode(), proc.returncode

    def fake_judge(self, reply):
        path = os.path.join(self.dir, "judge.py")
        prompt_out = os.path.join(self.dir, "prompt.txt")
        with open(path, "w") as fh:
            fh.write("#!%s\nimport sys\nopen(%r, 'w').write(sys.stdin.read())\n"
                     "sys.stdout.write(%r)\n" % (sys.executable, prompt_out, reply))
        os.chmod(path, stat.S_IRWXU)
        return path, prompt_out

    def test_hook_refuses_an_unevidenced_claim(self):
        _write_transcript(self.transcript, [])
        out, code = self.hook(self.payload("Done."))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["decision"], "block")
        self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)

    def test_hook_passes_evidence_without_a_judge(self):
        _write_transcript(self.transcript, _bash("a", "pytest", "3 passed in 0.1s"))
        self.assertEqual(self.hook(self.payload("All tests pass.")), ("", 0))

    def test_hook_runs_a_command_judge(self):
        _write_transcript(self.transcript, _bash("a", "pytest", "3 passed in 0.1s"))
        judge, prompt_out = self.fake_judge(FAIL)
        out, code = self.hook(self.payload("All tests pass."), "--judge-cmd", judge,
                              "--judge-label", "m via cmd")
        self.assertEqual(json.loads(out)["reason"],
                         dc.judge_fail_block_text("m via cmd", "nothing shown", "output"))
        with open(prompt_out) as fh:
            self.assertIn("All tests pass.", fh.read())
        judge, _ = self.fake_judge(PASS)
        self.assertEqual(self.hook(self.payload("All tests pass."), "--judge-cmd", judge), ("", 0))

    def test_hook_judge_failure_fails_closed(self):
        _write_transcript(self.transcript, _bash("a", "pytest", "3 passed in 0.1s"))
        missing = os.path.join(self.dir, "no-such-judge")
        out, code = self.hook(self.payload("All tests pass."), "--judge-cmd", missing)
        self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.JUDGE_ERROR_HEAD)

    def test_hook_inside_a_judge_run_passes(self):
        _write_transcript(self.transcript, [])
        env = dict(os.environ, BULLETPROOF_CORE_IN_JUDGE="1")
        self.assertEqual(self.hook(self.payload("Done."), env=env), ("", 0))

    def test_a_bad_judge_option_keeps_the_evidence_check_and_fails_judged_claims_closed(self):
        for bad in (["--judge-cmd", "judge"], ["--judge-cmd", "/j", "--judge-timeout", "0"],
                    ["--judge-label", "x"], ["--judge-cmd"],
                    # a missing value before another option must not swallow that option
                    ["--judge-cmd", "--judge-label", "foo"], ["--judge-label", "--judge-cmd", "/j"],
                    ["--judge-cmd=judge"], ["--judge-timeout=30"], ["--judge-model", "m"],
                    ["--judge-cmd", "/j", "--judge-timeout", "\u00b2"],
                    ["--judge-cmd", "/j", "--judge-timeout", "9" * 5000]):
            _write_transcript(self.transcript, [])
            out, code = self.hook(self.payload("Done."), *bad)
            self.assertEqual(code, 0, bad)
            self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD, bad)
            _write_transcript(self.transcript, _bash("a", "pytest", "3 passed in 0.1s"))
            out, code = self.hook(self.payload("All tests pass."), *bad)
            reason = json.loads(out)["reason"]
            self.assertEqual(reason.split("\n")[0], dc.JUDGE_ERROR_HEAD, bad)
            self.assertIn("misconfigured", reason, bad)

    def test_judge_options_take_the_equals_form(self):
        _write_transcript(self.transcript, _bash("a", "pytest", "3 passed in 0.1s"))
        judge, _ = self.fake_judge(PASS)
        self.assertEqual(self.hook(self.payload("All tests pass."), "--judge-cmd=" + judge,
                                   "--judge-timeout=30"), ("", 0))
        judge, _ = self.fake_judge(FAIL)
        out, _ = self.hook(self.payload("All tests pass."), "--judge-cmd=" + judge,
                           "--judge-label=m via cmd")
        self.assertEqual(json.loads(out)["reason"],
                         dc.judge_fail_block_text("m via cmd", "nothing shown", "output"))

    def test_a_missing_judge_value_before_hook_event_keeps_the_check(self):
        _write_transcript(self.transcript, [])
        proc = subprocess.run([sys.executable, "-I", _HOOK, "done_check", "--judge-cmd",
                               "--hook-event", "Stop"],
                              input=json.dumps(self.payload("Done.")).encode(), capture_output=True,
                              timeout=60)
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout.decode())
        self.assertEqual(out["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)
        self.assertNotIn(b"(passing)", proc.stderr)

    def test_hook_refuses_once_per_chain(self):
        refusal = dc.evidence_block_text({"reason": "no evidence"})
        own = {"type": "user", "isMeta": True, "message": {
            "role": "user", "content": "Stop hook feedback:\n" + refusal}}
        sibling = {"type": "user", "isMeta": True, "message": {
            "role": "user", "content": "Stop hook feedback:\nANOTHER GATE wants a doc copied"}}
        user = {"type": "user", "message": {"role": "user", "content": "please fix it"}}
        cont = dict(self.payload("Done."), stop_hook_active=True)
        _write_transcript(self.transcript, [user, own])
        self.assertEqual(self.hook(cont), ("", 0))
        _write_transcript(self.transcript, [user, sibling])
        out, _ = self.hook(cont)
        self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)
        # Our refusal before the last user message belongs to an earlier chain.
        _write_transcript(self.transcript, [own, user, sibling])
        out, _ = self.hook(cont)
        self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)
        # Not a continuation: the flag is what makes it one.
        _write_transcript(self.transcript, [user, own])
        out, _ = self.hook(self.payload("Done."))
        self.assertEqual(json.loads(out)["reason"].split("\n")[0], dc.EVIDENCE_REFUSAL_HEAD)
        # Unreadable transcript on a continuation: assume the block was ours.
        os.remove(self.transcript)
        self.assertEqual(self.hook(cont), ("", 0))


class TranscriptReads(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="core-dc-t-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_judge_excerpt_never_blocks_on_a_fifo(self):
        from bulletproof_core.adapters import claude_code_transcript as cct

        fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(fifo)
        self.assertEqual(cct.transcript_tail(fifo), "")
        self.assertTrue(cct.refused_earlier_in_chain(fifo, ("x",)))

    def test_judge_excerpt_reads_only_the_tail_window(self):
        from bulletproof_core.adapters import claude_code_transcript as cct

        path = os.path.join(self.dir, "big.jsonl")
        filler = json.dumps({"type": "user", "message": {"role": "user", "content": "F" * 1000}})
        with open(path, "w", encoding="utf-8") as fh:
            for _ in range(cct.EVIDENCE_TAIL_BYTES // len(filler) + 50):
                fh.write(filler + "\n")
            fh.write(json.dumps({"type": "user", "message": {"role": "user", "content": "LAST"}}) + "\n")
        reads = []
        real_read = os.read

        def counting_read(fd, n):
            b = real_read(fd, n)
            reads.append(len(b))
            return b

        from unittest import mock

        with mock.patch.object(cct.os, "read", counting_read):
            tail = cct.transcript_tail(path)
        self.assertIn("LAST", tail)
        self.assertGreater(sum(reads), 0)   # through the bounded reader, not open().read()
        self.assertLessEqual(sum(reads), cct.EVIDENCE_TAIL_BYTES)
        self.assertLess(cct.EVIDENCE_TAIL_BYTES, os.path.getsize(path))

    def test_judge_excerpt_keeps_head_and_tail_of_an_oversized_entry(self):
        from bulletproof_core.adapters import claude_code_transcript as cct

        path = os.path.join(self.dir, "oversized.jsonl")
        before = {"type": "user", "message": {"role": "user", "content": "BEFORE"}}
        after = {"type": "assistant", "message": {"role": "assistant", "content": "AFTER"}}
        # Two-byte characters: the head and tail cuts may fall inside one.
        text = "BIG-HEAD " + "\u00e9" * (cct.EVIDENCE_TAIL_BYTES // 2 + 1000) + " BIG-TAIL"
        big = {"type": "user", "message": {"role": "user", "content": text}}
        for name, last in (("the last entry", []), ("an entry follows", [after])):
            for end in ("\n", ""):
                with self.subTest(name, end=end):
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(json.dumps(e, ensure_ascii=False)
                                           for e in [before, big] + last) + end)
                    tail = cct.transcript_tail(path)
                    self.assertTrue(tail.startswith('{"type": "user"'), tail[:80])
                    self.assertIn("BIG-HEAD", tail)
                    self.assertIn("bytes omitted by the gate", tail)
                    self.assertIn("BIG-TAIL", tail)
                    self.assertNotIn("BEFORE", tail)
                    self.assertLess(len(tail), cct.ENTRY_BUDGET + 200)
                    if last:
                        self.assertLess(tail.index("BIG-TAIL"), tail.index("AFTER"))

    def test_an_entry_cut_near_its_end_keeps_its_whole_tail(self):
        from bulletproof_core.adapters import claude_code_transcript as cct

        path = os.path.join(self.dir, "near-end.jsonl")
        cut = json.dumps({"type": "user", "message": {
            "role": "user", "content": "CUT-HEAD " + "c" * 5000 + " CUT-TAIL"}})
        shell = json.dumps({"type": "user", "message": {"role": "user", "content": ""}})
        for inside in (0, 3):   # bytes of the cut entry that are inside the window
            with self.subTest(inside=inside):
                fill = "f" * (cct.EVIDENCE_TAIL_BYTES - inside - 2 - len(shell))
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(cut + "\n" + shell.replace('""', '"%s"' % fill) + "\n")
                tail = cct.transcript_tail(path)
                self.assertIn("CUT-HEAD", tail)
                self.assertIn("CUT-TAIL", tail)

    def test_a_cut_first_line_is_never_parsed_as_an_entry(self):
        from bulletproof_core.adapters import claude_code_transcript as cct

        # The window starts exactly at an object that ends a longer line.
        path = os.path.join(self.dir, "cut.jsonl")
        inner = json.dumps({"type": "user", "message": {"role": "user", "content": "INNER"}})
        inner += " " * (cct.EVIDENCE_TAIL_BYTES - len(inner) - 1)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("OUTER-HEAD " + inner + "\n")
        self.assertEqual(json.loads(inner)["message"]["content"], "INNER")
        self.assertEqual(cct.read_turn_entries(path), [])
        self.assertTrue(cct.transcript_tail(path).startswith("OUTER-HEAD "))

    def test_reading_an_enormous_entry_stays_bounded(self):
        import tracemalloc
        from unittest import mock

        from bulletproof_core.adapters import claude_code_transcript as cct

        path = os.path.join(self.dir, "enormous.jsonl")
        with open(path, "wb") as fh:   # sparse: the gap takes no disk space
            fh.write(b"ENORMOUS-HEAD")
            fh.seek(4 * (cct.EVIDENCE_TAIL_BYTES + cct.CUT_ENTRY_SCAN_BYTES))
            fh.write(b"ENORMOUS-TAIL\n")
        reads = []
        real_read = os.read

        def counting_read(fd, n):
            b = real_read(fd, n)
            reads.append(len(b))
            return b

        tracemalloc.start()
        try:
            with mock.patch.object(cct.os, "read", counting_read):
                tail = cct.transcript_tail(path)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertTrue(tail.endswith("ENORMOUS-TAIL"), tail[-80:])
        self.assertIn("start of an oversized entry omitted by the gate", tail)
        self.assertNotIn("ENORMOUS-HEAD", tail)
        self.assertLessEqual(sum(reads), cct.EVIDENCE_TAIL_BYTES + cct.CUT_ENTRY_SCAN_BYTES
                             + cct.ENTRY_BUDGET)
        self.assertLess(peak, 4 * cct.EVIDENCE_TAIL_BYTES)


if __name__ == "__main__":
    unittest.main()
