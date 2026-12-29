"""Hook latency: the governance guards against the core hook, one subprocess per invocation.

Usage::

    python tools/bench_hooks.py --guards-dir <governance checkout at the tag>/guards \\
        --python /usr/bin/python3 --python python3 [--runs 200] --out bench/baseline.json

For each guard, under each ``--python`` in turn, three entries alternate one
run of each, so all see the same machine load: the old guard
(``<python> -I <guards-dir>/<guard>.py``), the core hook over its full path
(``core_full_path``) and the core hook stopping at the policy lookup
(``core_lookup_only``). ``--warmup`` runs (default 20) are discarded, then
``--rounds`` rounds (default 5) of ``--runs`` runs (default 200). Each round's p50 and p95 are kept; the figure is the median across
rounds, with the min and max round p95 as its spread. A run is one
hook invocation: start the process, write one payload to its stdin, wait for
it to exit. The payloads are the guard's committed golden payloads up to
``--max-payload-bytes`` (default 64 KiB), cycled in order, with the
recorder's ``{SELF_PID}``, ``{PARENT_PID}``, ``{FOREIGN_PID}`` and
``{PARENT_NAME}`` tokens filled in.

The record holds, per guard, the plan's fields (``p50_ms``, ``p95_ms``,
``n``, ``python``, ``machine``, ``baseline_tag``: the first interpreter's old
guard) and a ``by_python`` row per interpreter with ``old``,
``core_full_path``, ``core_lookup_only``, ``headroom_ms``, ``load``, an empty
``after_port`` for the H5/H6 re-measurement, and ``core_imports``: the
measured ``-X importtime`` cumulative times of the core hook's own imports
(median of repeated runs, lookup-only path). The budget, ``headroom_ms``
(``1.10 x old p95 - core_full_path p95``) and ``budget_gap`` (stated, with
numbers, where the full path alone is already over the budget) come from
``core_full_path`` only. Percentiles are nearest rank. ``machine`` is the
CPU model and core count only.

No policy is ported yet. ``core_full_path`` runs the hook with a registered
no-op policy that allows everything (``NOOP_POLICY``): stdin read, JSON
parse, ``to_core_event``, the lazy imports, the stdout guard, ``evaluate``
and ``render``, everything but a guard's own work. A generated wrapper
registers it and then executes the hook's source as ``__main__``, compiled
from source as ``python -I claude_code_hook.py`` would. ``core_lookup_only``
runs the hook with a policy name that is never registered
(``LOOKUP_ONLY_POLICY``), so it exits at the policy lookup before reading
stdin; it is kept for comparison only. (It used the guard's own name until
the guards were ported, which made it a full run.)

``load`` records ``os.getloadavg()`` at the start and end of every round and
the core count. When any 1-minute load is above half the core count, the
bench warns on stderr and marks the row and the guard ``"loaded": true``: its
figures are not a quiet-machine baseline.

``check`` compares two such records with the plan's budget (new p95 at most
1.10 x the baseline p95, per guard), enforced from H5.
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
import datetime  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import platform  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from typing import Dict, List, Optional, Sequence, Tuple  # noqa: E402

from bulletproof_core.adapters.claude_code_hook import ancestry  # noqa: E402
from record_golden import FOREIGN_PID, TIMEOUT_S, _parent_name, _substitute, read_jsonl  # noqa: E402

HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
GOLDEN = os.path.join(_REPO, "tests", "golden", "claude_code")
GUARDS = ("self_kill_guard", "secret_output_guard")
BASELINE_TAG = "governance--v0.5.0"
BUDGET_FACTOR = 1.10
DEFAULT_RUNS = 200
DEFAULT_ROUNDS = 5
DEFAULT_WARMUP = 20
IMPORT_REPEATS = 7
# The core hook's own imports, and what they pull in, as -X importtime names them.
IMPORT_WATCH = ("bulletproof_core.adapters.claude_code", "bulletproof_core.events", "dataclasses",
                "inspect", "subprocess", "json", "contextlib", "typing")
DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024

CORE_NOTE = (
    "No policy is ported yet (H5 ports the guards). core_full_path ran the core hook with a "
    "registered no-op allow policy: stdin read, parse, to_core_event, lazy imports, stdout "
    "guard, evaluate and render, so its figures are the hook's own overhead on the full path, "
    "not a guard's work; the budget and headroom_ms come from it. core_lookup_only ran the hook "
    "with a policy name that is not registered, so it exits at the policy lookup before "
    "reading stdin; it is kept for comparison only. H5/H6 re-measure the ported policy into "
    "after_port."
)

NOOP_POLICY = "_bench_noop_allow"
LOOKUP_ONLY_POLICY = "_bench_unregistered"   # never registered: the hook stops at the lookup

_NOOP_WRAPPER = '''"""Bench only: run the core hook as a script with a no-op allow policy registered."""
import sys

sys.path.insert(0, {src!r})

from bulletproof_core import policies
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import ALLOW


class NoopAllow:
    name = {name!r}
    kinds = frozenset(EventKind)

    def evaluate(self, event, ctx):
        return ALLOW


# Direct write, not policies.register(): register() loads inspect, and this process measures the hook path.
policies._POLICIES[NoopAllow.name] = NoopAllow()
with open({hook!r}, "rb") as f:
    code = compile(f.read(), {hook!r}, "exec")
exec(code, {{"__name__": "__main__", "__file__": {hook!r}}})
'''


def write_noop_wrapper(directory: str) -> str:
    """Write the full-path wrapper (registers ``NOOP_POLICY``, then runs the hook) into ``directory``."""
    path = os.path.join(directory, "core_hook_noop_allow.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(_NOOP_WRAPPER.format(src=_SRC, name=NOOP_POLICY, hook=HOOK))
    return path


def load_sample() -> Optional[List[float]]:
    """``os.getloadavg()`` (1, 5 and 15 minutes), rounded; None where it is unavailable."""
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):
        return None


def is_loaded(rounds_load: Sequence[dict], cores: int) -> bool:
    """Whether any round's start or end 1-minute load is above half of ``cores``."""
    return any(sample is not None and sample[0] > cores / 2.0
               for r in rounds_load for sample in (r["start"], r["end"]))


def percentile(values: Sequence[float], q: float) -> float:
    """The nearest-rank ``q`` percentile (0 < q <= 1) of ``values``."""
    if not values:
        raise ValueError("no samples")
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q * len(ordered))) - 1]


def median(values: Sequence[float]) -> float:
    """The median of ``values``: the middle one, or the mean of the middle two."""
    if not values:
        raise ValueError("no samples")
    ordered, mid = sorted(values), len(values) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def _summary(samples: Sequence[float]) -> Dict[str, float]:
    return {"p50_ms": round(percentile(samples, 0.50), 2),
            "p95_ms": round(percentile(samples, 0.95), 2), "n": len(samples)}


def _invoke(entry: str, args: Sequence[str], payload: dict, python: str,
            defaults: Dict[str, str]) -> float:
    """Milliseconds for one ``python -I entry *args`` invocation with ``payload`` on stdin."""
    start = time.perf_counter()
    proc = subprocess.Popen([python, "-I", entry] + list(args), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    values = dict(defaults, SELF_PID=str(proc.pid))
    stdin = json.dumps(_substitute(payload, values), ensure_ascii=False).encode("utf-8")
    try:
        proc.communicate(stdin, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    return (time.perf_counter() - start) * 1000.0


def _samples(entries: Sequence[Tuple[str, Sequence[str]]], payloads: Sequence[dict],
             python: str, runs: int) -> List[List[float]]:
    """Per entry, ``runs`` timings; run ``i`` gives every entry payload ``i mod len(payloads)``."""
    defaults = {"PARENT_PID": str(os.getpid()), "FOREIGN_PID": FOREIGN_PID,
                "PARENT_NAME": _parent_name()}
    samples: List[List[float]] = [[] for _ in entries]
    for i in range(runs):
        payload = payloads[i % len(payloads)]
        for k, (entry, args) in enumerate(entries):
            samples[k].append(_invoke(entry, args, payload, python, defaults))
    return samples


def bench_interleaved(entries: Sequence[Tuple[str, Sequence[str]]], payloads: Sequence[dict],
                      python: str, runs: int = DEFAULT_RUNS) -> List[Dict[str, float]]:
    """``bench`` for several entries at once, alternating one run of each.

    Run ``i`` gives every entry payload ``i mod len(payloads)``, so the
    entries see the same inputs and the same machine load.
    """
    if runs < 1 or not payloads:
        raise ValueError("need at least one run and one payload")
    return [_summary(s) for s in _samples(entries, payloads, python, runs)]


def bench_rounds(entries: Sequence[Tuple[str, Sequence[str]]], payloads: Sequence[dict],
                 python: str, runs: int = DEFAULT_RUNS, rounds: int = DEFAULT_ROUNDS,
                 warmup: int = DEFAULT_WARMUP, loads: Optional[List[dict]] = None) -> List[dict]:
    """``warmup`` discarded runs, then ``rounds`` rounds of ``bench_interleaved``.

    Per entry: ``p50_ms`` and ``p95_ms`` are the medians of the round
    figures, ``p95_min_ms``/``p95_max_ms`` the spread of the round p95s,
    ``n`` the runs per round and ``rounds`` each round's ``p50_ms``/``p95_ms``.
    When ``loads`` is a list, ``{"start", "end"}`` load samples
    (``load_sample``) are appended to it for every round.
    """
    if runs < 1 or rounds < 1 or warmup < 0 or not payloads:
        raise ValueError("need runs >= 1, rounds >= 1, warmup >= 0 and a payload")
    if warmup:
        _samples(entries, payloads, python, warmup)
    per_round = []
    for _ in range(rounds):
        start = load_sample()
        per_round.append(bench_interleaved(entries, payloads, python, runs))
        if loads is not None:
            loads.append({"start": start, "end": load_sample()})
    results = []
    for k in range(len(entries)):
        figures = [r[k] for r in per_round]
        p95s = [f["p95_ms"] for f in figures]
        results.append({
            "p50_ms": round(median([f["p50_ms"] for f in figures]), 2),
            "p95_ms": round(median(p95s), 2), "n": runs,
            "p95_min_ms": min(p95s), "p95_max_ms": max(p95s),
            "rounds": [{"p50_ms": f["p50_ms"], "p95_ms": f["p95_ms"]} for f in figures]})
    return results


def bench(entry: str, args: List[str], payloads: List[dict], python: str,
          runs: int = DEFAULT_RUNS) -> Dict[str, float]:
    """``{"p50_ms", "p95_ms", "n"}`` over ``runs`` invocations of ``python -I entry *args``."""
    return bench_interleaved([(entry, args)], payloads, python, runs)[0]


def check(baseline: dict, measured: dict, factor: float = BUDGET_FACTOR) -> List[str]:
    """The guards in ``baseline`` whose measured p95 exceeds ``factor`` x the baseline p95.

    A guard with no measurement is listed too: it is not shown to be within budget.
    """
    over = []
    for guard in sorted(baseline):
        if guard not in measured or measured[guard]["p95_ms"] > factor * baseline[guard]["p95_ms"]:
            over.append(guard)
    return over


def load_payloads(path: str, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES) -> List[dict]:
    """The payloads in ``path`` whose JSON is at most ``max_bytes`` of UTF-8."""
    return [p for p in read_jsonl(path)
            if len(json.dumps(p, ensure_ascii=False).encode("utf-8")) <= max_bytes]


def corpus_payloads(guard: str) -> str:
    """The committed golden payloads file for ``guard``."""
    return os.path.join(GOLDEN, guard, "payloads.jsonl")


def machine_class() -> str:
    """``"<CPU model>, <n> cores"``: no host name, user or path."""
    model = ""
    try:
        if sys.platform == "darwin":
            model = subprocess.run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],
                                   capture_output=True, text=True, timeout=5).stdout.strip()
        elif os.path.isfile("/proc/cpuinfo"):
            with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        model = line.split(":", 1)[1].strip()
                        break
    except Exception:
        model = ""
    return "%s, %d cores" % (model or platform.machine() or "unknown CPU", os.cpu_count() or 0)


def interpreter(python: str) -> str:
    """``"CPython 3.9.6"`` for ``python``."""
    return subprocess.run(
        [python, "-I", "-c", "import platform, sys; "
         "sys.stdout.write(platform.python_implementation() + ' ' + platform.python_version())"],
        capture_output=True, text=True, timeout=30, check=True).stdout


def parse_importtime(text: str) -> Dict[str, float]:
    """``{module: cumulative ms}`` from ``-X importtime`` output (first import of each)."""
    found: Dict[str, float] = {}
    for line in text.splitlines():
        if not line.startswith("import time:") or "|" not in line:
            continue
        parts = line[len("import time:"):].split("|")
        if len(parts) != 3 or not parts[1].strip().isdigit():
            continue
        found.setdefault(parts[2].strip(), int(parts[1].strip()) / 1000.0)
    return found


def import_breakdown(python: str, policy: str, repeats: int = IMPORT_REPEATS) -> Dict[str, float]:
    """Median cumulative ms of each ``IMPORT_WATCH`` module in the core hook, over ``repeats`` runs.

    Cumulative times nest (``inspect`` is inside ``dataclasses``) and a
    shared dependency counts towards whichever module imports it first.
    A module the hook did not import counts 0.
    """
    runs = []
    for _ in range(repeats):
        proc = subprocess.run([python, "-I", "-X", "importtime", HOOK, policy], input=b"{}",
                              capture_output=True, timeout=60)
        runs.append(parse_importtime(proc.stderr.decode("utf-8", "replace")))
    return {m: round(median([r.get(m, 0.0) for r in runs]), 2) for m in IMPORT_WATCH}


def headroom(row: dict, factor: float = BUDGET_FACTOR) -> float:
    """ms of p95 left for a policy's own work: ``factor`` x old p95 minus the full-path core p95."""
    return round(factor * row["old"]["p95_ms"] - row["core_full_path"]["p95_ms"], 2)


def budget_gap(rows: Sequence[dict], factor: float = BUDGET_FACTOR) -> Optional[str]:
    """Where the core's full-path overhead alone is over ``factor`` x old p95, with numbers; else None."""
    over = ["%s: core full-path overhead p95 %.2f ms > budget %.2f x old p95 %.2f = %.2f ms" % (
        row["python"], row["core_full_path"]["p95_ms"], factor, row["old"]["p95_ms"],
        factor * row["old"]["p95_ms"])
        for row in rows if row["core_full_path"]["p95_ms"] > factor * row["old"]["p95_ms"]]
    if not over:
        return None
    return ("; ".join(over) + ". With a no-op policy, the hook alone is over budget, so the H5 "
            "port of this guard cannot meet it until the hook's own overhead is cut (see "
            "core_imports).")


def measure(guards_dir: str, pythons: Sequence[str], runs: int, max_bytes: int,
            baseline_tag: str = BASELINE_TAG, rounds: int = DEFAULT_ROUNDS,
            warmup: int = DEFAULT_WARMUP) -> dict:
    """The baseline record for every guard, measured under every interpreter in ``pythons``."""
    machine, date = machine_class(), datetime.date.today().isoformat()
    versions = [interpreter(p) for p in pythons]
    cores = os.cpu_count() or 0
    record = {}
    with tempfile.TemporaryDirectory(prefix="bp-core-bench-") as tmp:
        wrapper = write_noop_wrapper(tmp)
        for guard in GUARDS:
            payloads = load_payloads(corpus_payloads(guard), max_bytes)
            rows = []
            for python, version in zip(pythons, versions):
                loads: List[dict] = []
                old, full, lookup = bench_rounds(
                    [(os.path.join(guards_dir, guard + ".py"), []), (wrapper, [NOOP_POLICY]),
                     (HOOK, [LOOKUP_ONLY_POLICY])],
                    payloads, python, runs, rounds, warmup, loads)
                imports = {
                    "method": "measured %s with %s -X importtime, median of %d runs; cumulative "
                              "ms, nested and first-importer-pays; lookup-only path"
                              % (date, version, IMPORT_REPEATS),
                    "cumulative_ms": import_breakdown(python, LOOKUP_ONLY_POLICY)}
                load = {"cores": cores, "threshold_1min": cores / 2.0, "rounds": loads,
                        "loaded": is_loaded(loads, cores)}
                if load["loaded"]:
                    sys.stderr.write("warning: %s %s: 1-minute load above %.1f (half of %d cores) "
                                     "during the run; the record is marked loaded\n"
                                     % (guard, version, cores / 2.0, cores))
                row = {"python": version, "old": old, "core_full_path": full,
                       "core_lookup_only": lookup}
                row.update(headroom_ms=headroom(row), load=load, core_imports=imports,
                           after_port=None)
                rows.append(row)
            headline = {k: rows[0]["old"][k] for k in ("p50_ms", "p95_ms", "n")}
            record[guard] = dict(
                headline, python=rows[0]["python"], machine=machine, baseline_tag=baseline_tag,
                date=date, rounds=rounds, warmup=warmup, payloads=len(payloads),
                max_payload_bytes=max_bytes,
                ancestry_depth=len(ancestry()),
                budget="after_port p95 <= %.2f x old p95, same interpreter (enforced from H5)"
                       % BUDGET_FACTOR,
                core_note=CORE_NOTE, loaded=any(r["load"]["loaded"] for r in rows),
                budget_gap=budget_gap(rows), by_python=rows)
    return record


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure hook latency: old guards vs the core hook.")
    parser.add_argument("--guards-dir", required=True,
                        help="governance checkout's guards/ at the baseline tag")
    parser.add_argument("--python", action="append", dest="pythons",
                        help="interpreter to measure under (repeatable; the first gives the "
                             "plan's top-level figures; default: this one)")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="runs per round")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="discarded runs")
    parser.add_argument("--max-payload-bytes", type=int, default=DEFAULT_MAX_PAYLOAD_BYTES)
    parser.add_argument("--baseline-tag", default=BASELINE_TAG)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    guards_dir = os.path.abspath(args.guards_dir)
    for guard in GUARDS:
        if not os.path.isfile(os.path.join(guards_dir, guard + ".py")):
            parser.error("no %s.py in %s" % (guard, guards_dir))
    if args.runs < 1 or args.rounds < 1 or args.warmup < 0:
        parser.error("--runs and --rounds must be at least 1, --warmup at least 0")
    record = measure(guards_dir, args.pythons or [sys.executable], args.runs,
                     args.max_payload_bytes, args.baseline_tag, args.rounds, args.warmup)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(record, indent=2) + "\n")
    for guard, entry in record.items():
        for row in entry["by_python"]:
            old, full, lookup = row["old"], row["core_full_path"], row["core_lookup_only"]
            sys.stdout.write(
                "%s %s: old p50 %.2f p95 %.2f [%.2f..%.2f] | core full path p50 %.2f p95 %.2f "
                "[%.2f..%.2f] | lookup only p50 %.2f p95 %.2f ms | headroom %.2f ms | 1-min load "
                "%s | loaded %s (median of %d rounds, n=%d each)\n" % (
                    guard, row["python"], old["p50_ms"], old["p95_ms"], old["p95_min_ms"],
                    old["p95_max_ms"], full["p50_ms"], full["p95_ms"], full["p95_min_ms"],
                    full["p95_max_ms"], lookup["p50_ms"], lookup["p95_ms"], row["headroom_ms"],
                    " ".join("%s-%s" % (r["start"] and r["start"][0], r["end"] and r["end"][0])
                             for r in row["load"]["rounds"]),
                    row["load"]["loaded"], entry["rounds"], old["n"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
