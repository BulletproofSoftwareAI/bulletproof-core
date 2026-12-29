"""Golden corpus for the done-check: record it from validation-gate, replay it.

The corpus is ``tests/golden/claude_code/done_check/``:

- ``payloads.jsonl``: one case per line, ``{"id", "message", "transcript", "judge"}``.
  ``message`` is the final assistant message (any JSON value, as a payload may carry
  one), ``transcript`` the session's entries (the turn reader takes the current turn
  from them), and ``judge`` the judge's recorded reply text, or null for no judge.
- ``cases.jsonl``: what the baseline gate did, ``{"id", "stdout", "exit", "prompt"}``.
  ``prompt`` is the judge prompt it sent (normalised), or null when it asked no judge.

Recording runs validation-gate's ``completion_claim_gate.py`` the way Claude Code runs
a Stop hook, once per case, in a fresh temporary HOME with nothing configured. A case
with a judge selects the claude-cli backend and points it at a fake ``claude`` that
records the prompt and answers with the case's reply; a case without one leaves the
judge on ``auto`` with no Ollama answering (a closed port) and no ``claude`` on PATH.
No case reaches a model or the network.

Replaying runs the same cases through an entry and compares, after ``normalise``:

- ``--gate PATH``: another validation-gate ``completion_claim_gate.py`` (the baseline
  itself, as a self-check, or a version that vendors the core). Every byte must match.
- ``--core ROOT``: the core's Claude Code hook, ``claude_code_hook.py done_check
  --hook-event Stop``, with a ``--judge-cmd`` fake that answers with the recorded reply.
  Two differences are allowed, both listed in ``tests/golden/KNOWN_DIFFS.md``:
  ``stop-pass-through`` (the gate prints ``{}`` when it lets a stop through, the core
  prints nothing; Claude Code reads both as no decision) and ``judge-error-hint`` (when
  the judge cannot answer, both refuse with the same head line, but the fix hint after
  it names validation-gate's own backends and settings). Everything else, including
  the judge prompt, must match byte for byte.

``normalise`` replaces the run's temporary HOME with ``<HOME>`` and the prompt's random
fence nonce with ``<NONCE>``; nothing else.

Usage::

    python tools/done_check_golden.py record --gate <vg>/completion_claim_gate.py
    python tools/done_check_golden.py replay --gate <vg>/completion_claim_gate.py
    python tools/done_check_golden.py replay --core .

Exit status of ``replay``: 0 when every case matches or differs only as listed, 1 on
any other difference.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "tests", "golden", "claude_code", "done_check")
PAYLOADS = os.path.join(CORPUS, "payloads.jsonl")
CASES = os.path.join(CORPUS, "cases.jsonl")

RECORD_PYTHON = "/usr/bin/python3"
CORE_JUDGE_LABEL = "haiku via claude-cli"   # the gate's label for its claude-cli default
CLOSED_OLLAMA = "http://127.0.0.1:9/api/generate"   # the discard port: nothing answers
ERROR_HEAD = "COMPLETION-CLAIM GATE could not verify this turn's done-claim."
TIMEOUT_S = 120

# The fake judge. As `claude` (the gate's claude-cli backend) it prints the --output-format
# json result object; with FAKE_JUDGE_RAW=1 (the core's --judge-cmd) it prints the reply as
# is. Either way it appends the prompt it was given to the capture file, so a second
# judge call shows up in the recorded prompt instead of replacing the first.
FAKE_JUDGE = r'''
import json, os, sys
if "auth" in sys.argv[1:2]:
    sys.stdout.write(json.dumps({"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty"}))
    sys.exit(0)
prompt = sys.stdin.read()
with open(os.environ["FAKE_JUDGE_PROMPT_OUT"], "a", encoding="utf-8") as fh:
    fh.write(prompt)
with open(os.environ["FAKE_JUDGE_ANSWER_FILE"], encoding="utf-8") as fh:
    answer = fh.read()
if os.environ.get("FAKE_JUDGE_RAW") == "1":
    sys.stdout.write(answer)
else:
    sys.stdout.write(json.dumps({"type": "result", "subtype": "success", "is_error": False,
                                 "result": answer}))
'''

_NONCE_RE = re.compile(r"<<<([0-9a-f]{16})_BEGIN>>>")


def prompt_nonce(prompt):
    """The fence nonce of the judge prompt the gate generated, or None."""
    m = _NONCE_RE.search(prompt) if prompt else None
    return m.group(1) if m else None


def normalise(text, home, nonce=None):
    """``home`` -> ``<HOME>``; ``nonce`` (the generated prompt's fence nonce, found in the
    prompt only, never in the text being normalised) -> ``<NONCE>``. Nothing else."""
    if text is None:
        return None
    text = text.replace(home, "<HOME>")
    if nonce:
        text = text.replace(nonce, "<NONCE>")
    return text


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class _Run:
    """One case's sandbox: a temporary HOME holding the transcript and the fake judge."""

    def __init__(self, case):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="dc-golden-"))
        self.work = os.path.join(self.home, "work")
        os.mkdir(self.work)
        self.transcript = os.path.join(self.home, "transcript.jsonl")
        with open(self.transcript, "w", encoding="utf-8") as fh:
            for entry in case["transcript"]:
                fh.write(json.dumps(entry) + "\n")
        self.prompt_out = os.path.join(self.home, "prompt.txt")
        self.answer = os.path.join(self.home, "answer.txt")
        self.judge = os.path.join(self.home, "claude")
        with open(self.judge, "w", encoding="utf-8") as fh:
            fh.write("#!%s -I\n%s" % (RECORD_PYTHON, FAKE_JUDGE))
        os.chmod(self.judge, stat.S_IRWXU)
        if case["judge"] is not None:
            with open(self.answer, "w", encoding="utf-8") as fh:
                fh.write(case["judge"])
        self.payload = {"session_id": "golden-%s" % case["id"], "transcript_path": self.transcript,
                        "cwd": self.work, "hook_event_name": "Stop", "stop_hook_active": False,
                        "last_assistant_message": case["message"]}

    def env(self, case, raw):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8",
               "OLLAMA_URL": CLOSED_OLLAMA, "FAKE_JUDGE_PROMPT_OUT": self.prompt_out,
               "FAKE_JUDGE_ANSWER_FILE": self.answer}
        if raw:
            env["FAKE_JUDGE_RAW"] = "1"
        elif case["judge"] is not None:
            env["VALIDATION_GATE_JUDGE"] = "claude-cli"
            env["VALIDATION_GATE_CLAUDE_CLI_CMD"] = self.judge
        else:
            env["VALIDATION_GATE_JUDGE"] = "auto"
        return env

    def run(self, argv, case, raw):
        proc = subprocess.run(argv, input=json.dumps(self.payload).encode("utf-8"),
                              capture_output=True, cwd=self.work, env=self.env(case, raw),
                              timeout=TIMEOUT_S)
        prompt = None
        if os.path.exists(self.prompt_out):
            with open(self.prompt_out, encoding="utf-8") as fh:
                prompt = fh.read()
        nonce = prompt_nonce(prompt)
        return {"id": case["id"], "stdout": normalise(proc.stdout.decode("utf-8"), self.home, nonce),
                "exit": proc.returncode, "prompt": normalise(prompt, self.home, nonce)}

    def close(self):
        shutil.rmtree(self.home, True)


def run_gate(gate, case):
    r = _Run(case)
    try:
        return r.run([RECORD_PYTHON, gate], case, raw=False)
    finally:
        r.close()


def run_core(core_root, case, python=RECORD_PYTHON):
    r = _Run(case)
    try:
        hook = os.path.join(core_root, "src", "bulletproof_core", "adapters", "claude_code_hook.py")
        argv = [python, "-I", hook, "done_check", "--hook-event", "Stop"]
        if case["judge"] is not None:
            argv += ["--judge-cmd", r.judge, "--judge-label", CORE_JUDGE_LABEL]
        return r.run(argv, case, raw=True)
    finally:
        r.close()


def _reason_head(stdout):
    """The first line of a blocking Stop response's reason; None for anything else."""
    try:
        out = json.loads(stdout)
        if set(out) != {"decision", "reason"} or out["decision"] != "block":
            return None
        return out["reason"].split("\n")[0]
    except Exception:
        return None


def compare(expected, actual, core):
    """``"identical"``, a listed difference's name, or ``"mismatch"``."""
    if expected["exit"] != actual["exit"] or expected["prompt"] != actual["prompt"]:
        return "mismatch"
    if expected["stdout"] == actual["stdout"]:
        return "identical"
    if not core:
        return "mismatch"
    if expected["stdout"] == "{}\n" and actual["stdout"] == "":
        return "stop-pass-through"
    head = _reason_head(expected["stdout"])
    if head == ERROR_HEAD and _reason_head(actual["stdout"]) == head:
        return "judge-error-hint"
    return "mismatch"


def replay(cases, payloads, runner, core):
    """``(counts, mismatches)`` over every recorded case."""
    by_id = {p["id"]: p for p in payloads}
    counts, bad = {}, []
    for expected in cases:
        actual = runner(by_id[expected["id"]])
        outcome = compare(expected, actual, core)
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome == "mismatch":
            bad.append((expected, actual))
    return counts, bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--gate", required=True)
    rep = sub.add_parser("replay")
    which = rep.add_mutually_exclusive_group(required=True)
    which.add_argument("--gate")
    which.add_argument("--core")
    rep.add_argument("--python", default=RECORD_PYTHON)
    args = ap.parse_args(argv)
    payloads = load(PAYLOADS)
    if args.cmd == "record":
        gate = os.path.abspath(args.gate)
        if not os.path.isfile(gate):
            ap.error("no gate at %s" % gate)
        recorded = [run_gate(gate, case) for case in payloads]
        failed = [r["id"] for r in recorded if r["exit"] != 0]
        if failed:   # the gate always exits 0; anything else is a broken recording
            print("refusing to record: the gate exited non-zero for %s" % ", ".join(failed))
            return 1
        with open(CASES, "w", encoding="utf-8") as fh:
            for r in recorded:
                fh.write(json.dumps(r) + "\n")
        print("recorded %d cases into %s" % (len(payloads), CASES))
        return 0
    cases = load(CASES)
    if args.core:
        core_root = os.path.abspath(args.core)
        counts, bad = replay(cases, payloads, lambda c: run_core(core_root, c, args.python), True)
    else:
        gate = os.path.abspath(args.gate)
        counts, bad = replay(cases, payloads, lambda c: run_gate(gate, c), False)
    for expected, actual in bad:
        print("MISMATCH %s\n  expected: %r\n  actual:   %r" % (
            expected["id"], {k: expected[k] for k in ("stdout", "exit")},
            {k: actual[k] for k in ("stdout", "exit")}))
        if expected["prompt"] != actual["prompt"]:
            print("  (judge prompt differs)")
    print("replayed %d cases: %s" % (len(cases), ", ".join(
        "%s=%d" % (k, counts[k]) for k in sorted(counts))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
