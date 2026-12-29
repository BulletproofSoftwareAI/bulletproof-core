"""Golden corpus for the outbound surface: record it from governance, replay it.

The corpus is ``tests/golden/claude_code/outbound_surface/``:

- ``payloads.jsonl``: one case per line, ``{"id", "kind", ...}``:
  - ``"call"``: ``tool_name`` and, optionally, ``tool_input`` (any JSON value). The
    module answers ``is_outbound(tool_name, tool_input)``, ``category_of(tool_name)``
    and ``enforcement_tier(tool_name)``, and ``bash_is_egress(command)`` when
    ``tool_input`` is an object holding a string ``command``. A call that raises is
    recorded as ``{"raises": <exception type name>}``.
  - ``"surface"``: the definition itself: every category's patterns, both tiers, the
    Artifact read actions, the Bash egress pattern and its flags. Any edit to the
    surface changes this case.
  - ``"cli"``: ``argv``; the stdout and exit code of running the module as a script
    with those arguments (its manual-inspection table).
- ``cases.jsonl``: what the baseline module gave, ``{"id", "result"}`` for ``call`` and
  ``surface`` (the answers as JSON), ``{"id", "stdout", "stderr", "exit"}`` for ``cli``.

The ``call`` and ``surface`` cases run in one fresh ``python -I`` process per replay,
which loads the module from its file (``importlib``), so the baseline and the core copy
are read the same way and nothing from the environment picks the code; the module keeps
no state between calls. Each ``cli`` case runs in its own process, and its stderr is
compared too. Nothing is normalised: the answers hold no paths,
pids or times, so every byte must match.

Usage::

    python tools/outbound_surface_golden.py record --module <governance>/guards/outbound_surface.py
    python tools/outbound_surface_golden.py replay --module <governance>/guards/outbound_surface.py
    python tools/outbound_surface_golden.py replay --core .

Exit status of ``replay``: 0 when every case is identical, 1 on any difference, 2
when ``cases.jsonl`` does not hold exactly one case per payload, in order. Answers are
compared as canonical JSON text, so ``true`` and ``1`` differ.
There are no listed differences for this corpus.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "tests", "golden", "claude_code", "outbound_surface")
PAYLOADS = os.path.join(CORPUS, "payloads.jsonl")
CASES = os.path.join(CORPUS, "cases.jsonl")
CORE_MODULE = os.path.join("src", "bulletproof_core", "policies", "outbound_surface.py")
TIMEOUT_S = 120

# Loads the module named on argv[1] from its file and answers every call/surface case
# read from stdin, one JSON line each.
PROBE = r'''
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("outbound_surface_under_test", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def answer(fn, *args):
    try:
        return fn(*args)
    except Exception as exc:
        return {"raises": type(exc).__name__}
out = []
for line in sys.stdin.read().splitlines():
    case = json.loads(line)
    if case["kind"] == "surface":
        result = {
            "categories": {k: list(v) for k, v in m.ALL_CATEGORIES.items()},
            "tier_enforce": list(m.TIER_ENFORCE),
            "tier_observe": list(m.TIER_OBSERVE),
            "artifact_inbound": sorted(m.ARTIFACT_INBOUND),
            "bash_egress_pattern": m.BASH_EGRESS_RE.pattern,
            "bash_egress_flags": int(m.BASH_EGRESS_RE.flags),
            "outbound_pattern": m.OUTBOUND_RE.pattern,
            "outbound_flags": int(m.OUTBOUND_RE.flags),
            "category_flags": {k: int(v.flags) for k, v in m._CATEGORY_RES.items()},
            "category_patterns": {k: v.pattern for k, v in m._CATEGORY_RES.items()},
        }
    else:
        name = case["tool_name"]
        args = (name, case["tool_input"]) if "tool_input" in case else (name,)
        result = {"is_outbound": answer(m.is_outbound, *args), "category": answer(m.category_of, name),
                  "tier": answer(m.enforcement_tier, name)}
        ti = case.get("tool_input")
        if isinstance(ti, dict) and isinstance(ti.get("command"), str):
            result["bash_egress"] = answer(m.bash_is_egress, ti["command"])
    out.append(json.dumps({"id": case["id"], "result": result}, sort_keys=True))
sys.stdout.write("\n".join(out) + "\n")
'''


_PYCACHE = []


def pycache_dir():
    """A bytecode cache directory used only by this run (``-X pycache_prefix``), so an
    entry is always compiled from its source as it is now: a stale ``.pyc`` left by an
    earlier run (a source edited and restored within one second, at the same size) can
    never stand in for it. Removed when this process exits."""
    if not _PYCACHE:
        import atexit
        d = tempfile.mkdtemp(prefix="golden-pycache-")
        atexit.register(shutil.rmtree, d, True)
        _PYCACHE.append(d)
    return _PYCACHE[0]


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def run_module(module, payloads, python=None):
    """The answers of ``module`` (a file path) for every case, in corpus order."""
    python = python or sys.executable
    calls = [p for p in payloads if p["kind"] in ("call", "surface")]
    answers = {}
    if not calls:
        proc = None
    else:
        proc = subprocess.run([python, "-I", "-X", "pycache_prefix=" + pycache_dir(), "-c", PROBE, module],
                              input="\n".join(json.dumps(p) for p in calls).encode("utf-8"),
                              capture_output=True, timeout=TIMEOUT_S)
    if proc is not None:
        if proc.returncode != 0 or proc.stderr:
            raise RuntimeError("the probe failed on %s: %s" % (module, proc.stderr.decode("utf-8", "replace")))
        for line in proc.stdout.decode("utf-8").splitlines():
            row = json.loads(line)
            answers[row["id"]] = {"id": row["id"], "result": row["result"]}
    out = []
    for p in payloads:
        if p["kind"] == "cli":
            cli = subprocess.run([python, "-I", "-X", "pycache_prefix=" + pycache_dir(), module]
                                 + list(p["argv"]), capture_output=True,
                                 timeout=TIMEOUT_S)
            out.append({"id": p["id"], "stdout": cli.stdout.decode("utf-8"),
                        "stderr": cli.stderr.decode("utf-8", "surrogateescape"), "exit": cli.returncode})
        else:
            out.append(answers[p["id"]])
    return out


def check_ids(cases, payloads):
    """Refuse a corpus whose recorded cases are not exactly the payloads, one each, in
    order: an empty, truncated, reordered or duplicated ``cases.jsonl`` must never
    replay as a pass. Raises ``ValueError``."""
    want = [p["id"] for p in payloads]
    got = [c.get("id") for c in cases]
    if not want:
        raise ValueError("no payloads")
    if got != want:
        raise ValueError("cases.jsonl does not hold exactly one recorded case per payload, "
                         "in order (%d cases, %d payloads)" % (len(got), len(want)))


def replay(cases, actual):
    """``(counts, mismatches)``: each recorded case against the same id in ``actual``."""
    by_id = {a["id"]: a for a in actual}
    counts, bad = {}, []
    for expected in cases:
        got = by_id.get(expected["id"])
        # Compared as canonical JSON text, not as Python values: True and 1 differ.
        same = got is not None and (json.dumps(got, sort_keys=True) == json.dumps(expected, sort_keys=True))
        outcome = "identical" if same else "mismatch"
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome == "mismatch":
            bad.append((expected, got))
    return counts, bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--module", required=True)
    rep = sub.add_parser("replay")
    which = rep.add_mutually_exclusive_group(required=True)
    which.add_argument("--module")
    which.add_argument("--core")
    for p in (rec, rep):
        p.add_argument("--python", default=sys.executable)
    args = ap.parse_args(argv)
    payloads = load(PAYLOADS)
    ids = [p["id"] for p in payloads]
    if len(set(ids)) != len(ids):
        ap.error("duplicate case ids in %s" % PAYLOADS)
    if args.cmd == "record":
        module = os.path.abspath(args.module)
        if not os.path.isfile(module):
            ap.error("no module at %s" % module)
        recorded = run_module(module, payloads, args.python)
        with open(CASES, "w", encoding="utf-8") as fh:
            for r in recorded:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        print("recorded %d cases into %s" % (len(recorded), CASES))
        return 0
    module = (os.path.join(os.path.abspath(args.core), CORE_MODULE) if args.core
              else os.path.abspath(args.module))
    cases = load(CASES)
    try:
        check_ids(cases, payloads)
    except ValueError as exc:
        print("refusing to replay: %s" % exc)
        return 2
    counts, bad = replay(cases, run_module(module, payloads, args.python))
    for expected, actual in bad:
        print("MISMATCH %s\n  expected: %s\n  actual:   %s" % (
            expected["id"], json.dumps(expected, sort_keys=True), json.dumps(actual, sort_keys=True)))
    label = "core outbound_surface" if args.core else "module %s" % module
    print("outbound_surface via %s: %d cases: %s" % (label, len(cases), " ".join(
        "%s=%d" % (k, counts.get(k, 0)) for k in ("identical", "mismatch"))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
