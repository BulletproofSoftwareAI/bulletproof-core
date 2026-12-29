"""Replay the golden corpus through an entry point and compare with the recording.

Usage::

    # Self-check: the baseline guard against its own recording.
    python tools/replay.py --guard self_kill_guard --guards-dir <governance checkout>/guards

    # The core hook. A policy not yet ported reports every case as pending.
    python tools/replay.py --guard self_kill_guard --core [--guards-dir DIR] [--policy NAME]

``--cases`` defaults to ``tests/golden/claude_code/<guard>/cases.jsonl`` and
``--known-diffs`` to ``tests/golden/KNOWN_DIFFS.md``; ``--python`` (the
interpreter the entry runs under) to the one running this tool. It prints one
summary line, then one line per mismatch. Exit codes are in ``EXIT_CODES``
(and ``--help``): 0 parity, 1 any mismatch, 2 bad usage or a KNOWN_DIFFS
entry naming an unknown guard or no case in the corpus, 3 every case pending
(no policy ported).

Each case runs through ``record_golden.record_with_identity``, as it was recorded, but from
a detached runner: a process that forks, lets its parent exit and waits until
init (or the nearest subreaper) has adopted it. The entry's ancestry is then
itself, the runner and init, never the process that called the replay, so a
``claude`` process running the tests is not in it. ``pkill -f claude`` and the
``{PARENT_NAME}`` cases come out the same inside and outside Claude Code. The
replay refuses to compare when the runner did not detach or still has a
``claude`` process in its ancestry. The runner holds the read end of a pipe
whose write end only the caller has; when the caller exits, is killed or gives
up after its timeout, the runner kills its own process group (itself and the
entry it is running).

Both sides then go through ``normalise``, which is ``record_golden.scrub``
with the same literals the recorder used, including the case's own pids and
process commands, and ``compare``. For a core policy in ``REWORDED``, the listed
sentences of the recorded text are first replaced by the policy's own; everything else
must still match. A difference is accepted only when
``KNOWN_DIFFS.md`` lists the case's ``case_id`` with a reason and the entry
passed silently (empty stdout, exit 0).

A guard in ``FIXTURE_HARNESS`` (``install_gate_guard``) runs inside a fixture world
(a registry, a policy directory, an approver, a clock): each case goes through its
harness, which runs the entry and reports its stdout, exit code and the files it left
(``side_files``); a recorded case's ``side_files`` must then match too, byte for byte.
``--guards-dir`` also gives the harness that checkout's ``web_approval.py``; without
it, the corpus's recorded copy.
"""

import os
import sys

_TOOLS = os.path.dirname(os.path.realpath(__file__))
_REPO = os.path.dirname(_TOOLS)
_SRC = os.path.join(_REPO, "src")
for _path in (_SRC, _TOOLS):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import argparse  # noqa: E402
import json  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from typing import Dict, Iterable, List, Optional, Sequence, Tuple  # noqa: E402

from bulletproof_core.adapters.claude_code_hook import ancestry  # noqa: E402
from bulletproof_core.policies import policy_names  # noqa: E402
from record_golden import (  # noqa: E402
    _executable,
    _parent_name,
    case_literals,
    guard_entry,
    read_jsonl,
    record_with_identity,
    scrub,
)

HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
# Guards whose cases run inside a fixture world: guard -> its harness (module docstring).
FIXTURE_HARNESS = {"install_gate_guard": os.path.join(_TOOLS, "install_gate_fixture.py")}
GOLDEN = os.path.join(_REPO, "tests", "golden")
KNOWN_DIFFS = os.path.join(GOLDEN, "KNOWN_DIFFS.md")

IDENTICAL = "identical"
KNOWN_DIFF = "known_diff"
# Sentences a core policy words differently on purpose: (recorded, the policy's). They are
# replaced in the recorded text only, and only when the core policy is replayed.
REWORDED = {"credential_write_guard": (
    ("Put the secret in the Infisical vault (use the `infisical-vault` skill; vault.example.com), then",
     "Put the secret in your secret manager, then"),
    ("embedded into Qdrant, mirrored to the Postgres COLD tier and the Memgraph graph, and recalled",
     "stored, copied and recalled"),
)}
PENDING = "pending"
MISMATCH = "mismatch"
STATUSES = (IDENTICAL, KNOWN_DIFF, PENDING, MISMATCH)

RUNNER_FLAG = "--detached-runner"
DETACH_TIMEOUT_S = 10
RUN_TIMEOUT_S = 900
DRAIN_TIMEOUT_S = 30

EXIT_PARITY = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2
EXIT_ALL_PENDING = 3
EXIT_CODES = (
    (EXIT_PARITY, "every case identical or a listed known difference"),
    (EXIT_MISMATCH, "at least one mismatch"),
    (EXIT_USAGE, "bad arguments, or a KNOWN_DIFFS entry whose guard has no corpus or whose "
                 "case id is not in the corpus"),
    (EXIT_ALL_PENDING, "all pending: the core has no such policy ported, so nothing was compared"),
)


@dataclass
class Mismatch:
    case_index: int
    expected_stdout: str
    actual_stdout: str
    expected_exit: int
    actual_exit: int


@dataclass
class Outcome:
    case_index: int
    case_id: str
    status: str
    expected_stdout: str
    actual_stdout: str
    expected_exit: int
    actual_exit: int


def normalise(stdout: str, literals: Optional[Dict[str, str]] = None) -> str:
    """``record_golden.scrub``: the only transformation, applied to both sides."""
    return scrub(stdout, literals or {})


def _tool_use_id(case: dict) -> str:
    payload = case.get("payload")
    value = payload.get("tool_use_id") if isinstance(payload, dict) else None
    return value if isinstance(value, str) else ""


def case_ids(cases: Sequence[dict]) -> List[str]:
    """Each case's id, unique and stable within one guard's corpus.

    A payload's ``tool_use_id`` is the id when no other case shares it;
    cases sharing one get ``#1``, ``#2``, ... after it, in corpus order.
    Raises ``ValueError`` if that still leaves two cases with one id.
    """
    raw = [_tool_use_id(c) for c in cases]
    counts: Dict[str, int] = {}
    for value in raw:
        counts[value] = counts.get(value, 0) + 1
    seen: Dict[str, int] = {}
    ids = []
    for value in raw:
        if counts[value] == 1 and value:
            ids.append(value)
        else:
            seen[value] = seen.get(value, 0) + 1
            ids.append("%s#%d" % (value, seen[value]))
    if len(set(ids)) != len(ids):
        raise ValueError("case ids are not unique: %r" % sorted({i for i in ids if ids.count(i) > 1}))
    return ids


def compare(expected: dict, actual: dict, known_diffs: Dict[str, str],
            cid: Optional[str] = None) -> str:
    """``IDENTICAL``, ``KNOWN_DIFF`` or ``MISMATCH`` for normalised ``expected`` and ``actual``.

    Both carry ``stdout`` and ``exit``. A difference is ``KNOWN_DIFF`` only
    when ``known_diffs`` gives the case (``cid``, from ``case_ids``; the
    payload's ``tool_use_id`` when not given) a non-blank reason and
    ``actual`` is a silent pass; any other difference, down to one byte, is
    a mismatch. When either carries ``side_files`` or ``prime`` (a fixture guard: the
    files a run left, the first run of a two-run case), the other must carry the same, or
    the case is a mismatch: a recorded case without ``side_files`` cannot pass a fixture
    replay.
    """
    for key in ("side_files", "prime"):
        if (key in expected) != (key in actual) or expected.get(key) != actual.get(key):
            return MISMATCH
    if expected["stdout"] == actual["stdout"] and expected["exit"] == actual["exit"]:
        return IDENTICAL
    if cid is None:
        cid = _tool_use_id(expected)
    reason = known_diffs.get(cid, "") if cid else ""
    if isinstance(reason, str) and reason.strip() and actual["stdout"] == "" and actual["exit"] == 0:
        return KNOWN_DIFF
    return MISMATCH


def load_known_diffs(path: str) -> Dict[str, Dict[str, str]]:
    """``{guard: {case_id: reason}}`` from the ``| Guard | Case id | Reason |`` table rows."""
    known: Dict[str, Dict[str, str]] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) != 3 or cells[0].lower() == "guard" or not cells[0].strip("-: "):
                continue
            guard, cid, reason = cells[0].strip("`"), cells[1].strip("`"), cells[2]
            if guard and cid:
                known.setdefault(guard, {})[cid] = reason
    return known


def is_ported(policy: str) -> bool:
    """Whether the core registers ``policy``; until it does, its cases are pending."""
    return policy in policy_names()


def _die_with_caller(lifeline: int) -> None:
    """Block until the caller's end of ``lifeline`` closes, then kill this process group."""
    try:
        while os.read(lifeline, 1):
            pass
    except OSError:
        pass
    os.killpg(os.getpgrp(), signal.SIGKILL)


def _runner(argv: Sequence[str]) -> int:
    """The detached runner: run the job on stdin through ``record_with_identity``; print the results.

    ``argv`` is the read end of the caller's lifeline pipe. The runner starts
    a session, so its process group is itself and the entries it starts.
    """
    lifeline = int(argv[0])
    first = os.getpid()
    if os.fork():
        os._exit(0)
    os.setsid()
    threading.Thread(target=_die_with_caller, args=(lifeline,), daemon=True).start()
    deadline = time.monotonic() + DETACH_TIMEOUT_S
    while os.getppid() == first:
        if time.monotonic() > deadline:
            sys.stderr.write("replay runner: not adopted after %ds\n" % DETACH_TIMEOUT_S)
            return 3
        time.sleep(0.001)
    job = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    lines = [json.dumps({"runner_pid": os.getpid(), "parent_name": _parent_name(),
                         "ancestry": ancestry()})]
    for case, identity in record_with_identity(job["entry"], job["payloads"], job["python"], {},
                                               job["args"]):
        lines.append(json.dumps({"stdout": case["stdout"], "exit": case["exit"],
                                 "identity": identity}))
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def run_cases(cases: Sequence[dict], entry: str, python: str, args: Sequence[str],
              timeout: float = RUN_TIMEOUT_S) -> Tuple[List[dict], dict]:
    """Run ``python -I entry *args`` on every case's payload from a detached runner.

    Returns the raw ``{"stdout", "exit", "identity"}`` results in case order
    and the runner's ``{"runner_pid", "parent_name", "ancestry"}``. Raises
    ``RuntimeError`` when the runner fails, times out (after ``timeout``
    seconds; the runner and its entry are then killed), did not detach, or
    has a ``claude`` process in its ancestry.
    """
    job = {"entry": os.path.abspath(entry), "python": python, "args": list(args),
           "payloads": [c["payload"] for c in cases]}
    lifeline_r, lifeline_w = os.pipe()
    try:
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.realpath(__file__), RUNNER_FLAG, str(lifeline_r)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(lifeline_r,),
            )
        finally:
            os.close(lifeline_r)
        try:
            out, err = proc.communicate(json.dumps(job).encode("utf-8"), timeout=timeout)
        except subprocess.TimeoutExpired:
            os.close(lifeline_w)  # the runner kills its process group on EOF
            lifeline_w = -1
            proc.communicate(timeout=DRAIN_TIMEOUT_S)
            raise RuntimeError("replay runner timed out after %ss and was killed" % timeout)
    finally:
        if lifeline_w >= 0:
            os.close(lifeline_w)
    lines = out.decode("utf-8").splitlines()
    if len(lines) != len(cases) + 1:
        raise RuntimeError("replay runner failed: %s" % err.decode("utf-8", "replace")[-2000:])
    run = json.loads(lines[0])
    chain = run["ancestry"]
    if not chain or chain[0][0] != run["runner_pid"] or any(p == os.getpid() for p, _ in chain):
        raise RuntimeError("replay runner did not detach from the caller")
    for _, command in chain:
        argv0 = command.split()[0] if command else ""
        if "claude" in argv0:
            raise RuntimeError("a claude process is in the runner's ancestry (%s); the corpus "
                               "was recorded without one" % os.path.basename(argv0))
    return [json.loads(line) for line in lines[1:]], run


def _machine_literals(entry: str, args: Sequence[str], python: str) -> Dict[str, str]:
    """The recorder's ``<REDACTOR>`` and ``<PYTHON>`` for this entry and interpreter."""
    args = list(args)
    if "--redactor" in args[:-1]:
        redactor = args[args.index("--redactor") + 1]
    else:
        redactor = os.path.join(os.path.dirname(os.path.abspath(entry)), "redact-secrets.py")
    return {"<REDACTOR>": redactor, "<PYTHON>": _executable(python)}


def outcomes(cases: Sequence[dict], entry: str, policy: str, python: str,
             extra_args: Sequence[str], known_diffs: Optional[Dict[str, str]] = None,
             pending: bool = False, harness: str = "", web_approval: str = "") -> List[Outcome]:
    """Replay every case through ``entry`` and classify it.

    ``entry`` gets ``policy`` (when non-empty) and then ``extra_args``. With
    ``pending`` every case runs but is reported ``PENDING``, never a pass.
    With ``harness`` (``FIXTURE_HARNESS``), each case runs through it instead: the
    core hook when ``policy`` is given, else ``entry`` as the baseline guard, with
    ``web_approval`` as the approver module when given.
    """
    stem = os.path.splitext(os.path.basename(entry))[0]
    if not harness and (policy in FIXTURE_HARNESS or stem in FIXTURE_HARNESS or any(
            "side_files" in c or (isinstance(c.get("payload"), dict) and "_fixture" in c["payload"])
            for c in cases)):
        # Without its harness a fixture case would run against this machine's own policy
        # directories and logs.
        raise ValueError("fixture cases replay only through their harness (FIXTURE_HARNESS)")
    args = ([policy] if policy else []) + list(extra_args)
    if harness and extra_args:
        # The harness runs its own fixed invocation: arguments it would drop must not be
        # reported as replayed.
        raise ValueError("a fixture harness replays no extra arguments: %r" % (list(extra_args),))
    if harness:
        args = (["--entry-core", entry, "--policy", policy] if policy
                else ["--entry-baseline", entry]) + (["--web-approval", web_approval]
                                                     if web_approval else [])
        entry = harness
    ids = case_ids(cases)
    results, run = run_cases(cases, entry, python, args)
    machine = _machine_literals(entry, args, python)
    found = []
    for index, (case, result) in enumerate(zip(cases, results)):
        if harness:
            from install_gate_fixture import decode  # noqa: PLC0415 - the one fixture harness

            result = dict(result, **decode(result["stdout"], result["exit"]))
        literals = case_literals(case["payload"], machine, run["parent_name"], result["identity"])
        expected = dict(case, stdout=normalise(case["stdout"], literals))
        for recorded, own in REWORDED.get(policy, ()):
            expected["stdout"] = expected["stdout"].replace(recorded, own)
        actual = {"stdout": normalise(result["stdout"], literals), "exit": result["exit"]}
        if harness:
            actual["side_files"] = result["side_files"]
            if "prime" in result:
                actual["prime"] = result["prime"]
        status = PENDING if pending else compare(expected, actual, known_diffs or {}, ids[index])
        found.append(Outcome(index, ids[index], status, expected["stdout"], actual["stdout"],
                             expected["exit"], actual["exit"]))
    return found


def replay(cases: Iterable[dict], entry: str, policy: str, python: str,
           extra_args: List[str], known_diffs: Optional[Dict[str, str]] = None) -> List[Mismatch]:
    """The mismatches from replaying ``cases`` through ``entry``; none means parity.

    A fixture policy's cases (``FIXTURE_HARNESS``) are replayed only through
    ``replay_core`` or ``outcomes`` with its harness: here they would run against this
    machine's own policy directories and logs, so they are refused."""
    cases = list(cases)   # outcomes() refuses fixture cases given without their harness
    return [Mismatch(o.case_index, o.expected_stdout, o.actual_stdout, o.expected_exit, o.actual_exit)
            for o in outcomes(cases, entry, policy, python, extra_args, known_diffs)
            if o.status == MISMATCH]


def replay_core(cases: Sequence[dict], policy: str, python: str,
                known_diffs: Optional[Dict[str, str]] = None, redactor: str = "",
                harness: Optional[str] = None, web_approval: str = "") -> List[Outcome]:
    """Replay through the core hook; every case is pending while ``policy`` is not ported.

    ``harness`` defaults to the policy's ``FIXTURE_HARNESS`` entry, so a fixture guard is
    never replayed against this machine's own policy directories and logs."""
    if harness is None:
        harness = FIXTURE_HARNESS.get(policy, "")
    # A fixture harness runs the hook with its own fixed arguments (no redactor: the
    # policies it replays do not use one).
    extra = ["--redactor", redactor] if redactor and not harness else []
    return outcomes(cases, HOOK, policy, python, extra, known_diffs, pending=not is_ported(policy),
                    harness=harness, web_approval=web_approval)


def summarise(found: Iterable[Outcome]) -> Dict[str, int]:
    counts = {status: 0 for status in STATUSES}
    for outcome in found:
        counts[outcome.status] += 1
    return counts


def _first_difference(a: str, b: str) -> int:
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == [RUNNER_FLAG]:
        return _runner(argv[1:])
    parser = argparse.ArgumentParser(
        description="Replay one guard's golden corpus.",
        epilog="exit codes: " + "; ".join("%d %s" % kv for kv in EXIT_CODES))
    parser.add_argument("--guard", required=True)
    parser.add_argument("--cases")
    parser.add_argument("--guards-dir", help="governance checkout's guards/ at the baseline tag")
    parser.add_argument("--core", action="store_true", help="replay through the core hook")
    parser.add_argument("--policy", help="core policy name (default: --guard)")
    parser.add_argument("--known-diffs", default=KNOWN_DIFFS)
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args(argv)

    cases = read_jsonl(args.cases or os.path.join(GOLDEN, "claude_code", args.guard, "cases.jsonl"))
    all_known = load_known_diffs(args.known_diffs)
    corpora = os.path.join(GOLDEN, "claude_code")
    unknown = sorted(g for g in all_known if not os.path.isfile(os.path.join(corpora, g, "cases.jsonl")))
    if unknown:
        parser.error("%s lists guards with no golden corpus: %s" % (
            args.known_diffs, ", ".join(repr(g) for g in unknown)))
    known = all_known.get(args.guard, {})
    orphans = sorted(set(known) - set(case_ids(cases)))
    if orphans:
        parser.error("%s lists case ids not in the %s corpus: %s" % (
            args.known_diffs, args.guard, ", ".join(repr(o) for o in orphans)))
    guards_dir = os.path.abspath(args.guards_dir) if args.guards_dir else ""
    harness = FIXTURE_HARNESS.get(args.guard, "")
    web_approval = os.path.join(guards_dir, "web_approval.py") if harness and guards_dir else ""
    if args.core:
        policy = args.policy or args.guard
        if harness != FIXTURE_HARNESS.get(policy, ""):
            parser.error("--policy %s cannot replay the %s corpus: a fixture policy replays only "
                         "its own corpus" % (policy, args.guard))
        redactor = os.path.join(guards_dir, "redact-secrets.py") if guards_dir else ""
        found = replay_core(cases, policy, args.python, known, redactor, harness, web_approval)
        label = "core policy %s%s" % (policy, "" if is_ported(policy) else " (not ported)")
    else:
        if not guards_dir:
            parser.error("--guards-dir is required unless --core is given")
        if not os.path.isfile(os.path.join(guards_dir, args.guard + ".py")):
            parser.error("no guard at %s" % os.path.join(guards_dir, args.guard + ".py"))
        entry, entry_args = guard_entry(guards_dir, args.guard)
        found = outcomes(cases, entry, "", args.python, entry_args, known, harness=harness,
                         web_approval=web_approval)
        label = "baseline guard" + (" (plugin-armed)" if entry_args else "")
    counts = summarise(found)
    sys.stdout.write("%s via %s: %d cases: %s\n" % (
        args.guard, label, len(found), " ".join("%s=%d" % kv for kv in counts.items())))
    for o in found:
        if o.status != MISMATCH:
            continue
        if o.expected_stdout == o.actual_stdout and o.expected_exit == o.actual_exit:
            sys.stdout.write("  mismatch %d (%s): stdout and exit identical; the files the run "
                             "left or its first run differ\n" % (o.case_index, o.case_id))
        else:
            sys.stdout.write("  mismatch %d (%s): exit %d -> %d, stdout differs at offset %d\n" % (
                o.case_index, o.case_id, o.expected_exit, o.actual_exit,
                _first_difference(o.expected_stdout, o.actual_stdout)))
    if not found:
        sys.stdout.write("no cases: nothing was compared\n")
        return EXIT_MISMATCH
    if counts[MISMATCH]:
        return EXIT_MISMATCH
    if found and counts[PENDING] == len(found):
        sys.stdout.write("all pending: no policy ported\n")
        return EXIT_ALL_PENDING
    return EXIT_PARITY


if __name__ == "__main__":
    sys.exit(main())
