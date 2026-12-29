"""Golden corpus for policy_engine: record governance's PreToolUse hook, replay it.

governance--v0.5.0 decides with ``governance/lib/policy_engine.py`` inside
``hooks/pre_tool_check.py``, a hook that also resolves the agent's manifest, reads the
tool-tier and conductor-state files and writes audit rows and a pending-gate record. So
a case is one hook call in a sandbox, and what is compared is the hook's stdout, stderr
and exit code, every audit row it wrote and every other file in the sandbox.

The corpus is ``tests/golden/claude_code/policy_engine/``:

- ``payloads.jsonl``: one case per line::

      {"id": ..., "env": {name: value}, "files": {path: spec}, "stdin": <payload>}

  ``stdin`` is the hook payload, sent as ``json.dumps`` of it; ``stdin_text`` instead
  sends that text as it is (malformed input). ``env`` adds variables from ``ENV_NAMES``
  to the hook's environment. ``files`` writes fixtures before the call, each path
  relative to ``<ROOT>``: a string is the file's text, ``{"json": value}`` its JSON,
  ``{"dir": true}`` a directory. The token ``{ROOT}`` in ``env`` values and fixture
  text is the sandbox directory.
- ``cases.jsonl``: what the hook did, ``{"id", "stdout", "stderr", "exit", "calls",
  "audit", "files", "engine"}``. ``calls`` is each audit-bus call the hook made, in
  order (``emit`` or ``emit_nowait``, event type, outcome; ``RUNNER``), ``audit`` the
  audit_events rows (``audit_rows``), ``files`` every other file and directory
  (``snapshot``), and ``engine`` the inputs the engine was called with (``record``
  only; null when it was not reached), which
  ``tests/test_policy_engine.py`` uses to check the core's decisions against the
  recording without a governance checkout.

The sandbox: ``HOME`` is ``<ROOT>/home``, ``GOVERNANCE_DATA_DIR`` ``<ROOT>/data`` (the
plugin seeds its shipped policy files there, as on a first run), the working directory
``<ROOT>/work`` (where ``conductor-state.json`` is read from by default),
``CLAUDE_PLUGIN_ROOT`` the governance checkout and ``GOVERNANCE_LEGACY_ROOTS`` empty.
Each call is a fresh ``python -I -X pycache_prefix=<private dir>``, so a stale ``.pyc``
never stands in for an edited source.

Normalisation, applied to both sides alike (``normalise``): the sandbox path becomes
``<ROOT>`` and the governance checkout ``<GOV>``; each distinct UUID becomes
``<UUID-n>``, numbered in the order met (stdout, stderr, audit rows, files), so a gate
id must still be the same in its audit row and in the pending-gate record; an ISO time
becomes ``<TS>``; a traceback's frames become ``<FRAMES>`` (its last line, the exception,
is kept); the trust broker's random ``delegation_token`` becomes ``<TOKEN>``, and in the
manifest registry it writes (``data/active-manifests.json``) a ``manifest_hash``, which
covers the derived manifest's ``derived_at`` time, becomes ``<HASH>``; a YAML
parser's message inside "does not parse (...)" becomes
``<PARSE_ERROR>`` (PyYAML and governance's own subset parser word it differently, and
which one runs depends on the interpreter, not on the policy); and CPython 3.13's
"argument of type 'X' is not a container or iterable" is read as 3.9's "... is not
iterable"; and macOS's real name for ``/tmp``, ``/private/tmp``, is read as ``/tmp`` in the
message that refuses it as a policy directory (the sandbox is always made under ``/tmp``,
because three cases record that refusal). Audit rows drop their
row id, event id, time and hash-chain columns, and a ``tool_invoked`` row (written by
the bus's background queue, so its place in the chain is a race) is moved to the end.

Usage::

    python tools/policy_engine_golden.py record --gov <governance at the tag> [--python P]
    python tools/policy_engine_golden.py replay --gov <governance at the tag> [--python P]
    python tools/policy_engine_golden.py replay --gov <governance at the tag> --core [--python P]

``--core`` runs ``tools/policy_engine_launcher.py``: the same hook with the policy
engine's decisions made by this checkout's ``bulletproof_core``. ``--plain`` runs the
entry without the observing runner and compares everything but ``calls``: evidence that
the runner changes nothing. Exit status of
``replay``: 0 when every case is identical, 1 otherwise, 2 when ``cases.jsonl`` does not
hold exactly one case per payload, in order. Nothing is listed in KNOWN_DIFFS.md for
this corpus.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "tests", "golden", "claude_code", "policy_engine")
PAYLOADS = os.path.join(CORPUS, "payloads.jsonl")
CASES = os.path.join(CORPUS, "cases.jsonl")
LAUNCHER = os.path.join(ROOT, "tools", "policy_engine_launcher.py")
HOOK = os.path.join("hooks", "pre_tool_check.py")
ENV_NAMES = ("CLAUDE_AGENT_ID", "CONDUCTOR_STATE_PATH", "GOVERNANCE_HUMAN_GATE_MODE",
             "GOVERNANCE_POLICY_DIR")
INLINE_MAX = 1024
TIMEOUT_S = 120
AUDIT_DB = os.path.join("data", "audit.db")
# Columns that differ on every run: identity, time and the hash chain over them.
VOLATILE_COLUMNS = ("id", "event_id", "timestamp", "chain_seq", "prev_hash", "row_hash")

# Runs the entry (the hook, or the launcher) with ``runpy``, as governance's own
# plugin_guard.py runs its guards, after wrapping two things that only observe:
# AuditBus.emit and AuditBus.emit_nowait append each call's method, event type and outcome
# to a log, in call order (the audit store's own order is a race for queued rows); and,
# when recording, PolicyEngine.evaluate saves the inputs it was given. Both then call the
# original unchanged; a failure to observe never stops it.
RUNNER = r'''
import json, os, runpy, sys
calls, engine, gov, entry = sys.argv[1:5]
rest = sys.argv[5:]
sys.path.insert(0, gov)
from governance.lib import audit_bus as _ab
def _wrap(name):
    orig = getattr(_ab.AuditBus, name)
    def call(self, event_type, *args, **kwargs):
        try:
            with open(calls, "a") as fh:
                outcome = args[1] if len(args) > 1 else kwargs.get("outcome", "allow")
                fh.write(json.dumps([name, getattr(event_type, "value", repr(event_type)),
                                     outcome]) + "\n")
        except Exception:
            pass
        return orig(self, event_type, *args, **kwargs)
    setattr(_ab.AuditBus, name, call)
_wrap("emit")
_wrap("emit_nowait")
if engine:
    from governance.lib import policy_engine as _pe
    _orig = _pe.PolicyEngine.evaluate
    def evaluate(self, manifest, tool_name, tool_input, conductor_tier):
        try:
            seen = {"manifest": manifest, "tool_name": tool_name, "tool_tiers": self.tool_tiers,
                    "conductor_tier": conductor_tier,
                    "human_gate_mode": os.environ.get("GOVERNANCE_HUMAN_GATE_MODE"),
                    "policy_mode": os.environ.get("GOVERNANCE_POLICY_DIR") is not None}
            try:
                text = json.dumps(seen, sort_keys=True)
                record = {"exact": json.loads(text) == seen, "inputs": json.loads(text)}
            except Exception:
                record = {"exact": False, "inputs": None}
            with open(engine, "w") as fh:
                fh.write(json.dumps(record))
        except Exception:
            pass
        return _orig(self, manifest, tool_name, tool_input, conductor_tier)
    _pe.PolicyEngine.evaluate = evaluate
sys.path.remove(gov)
sys.argv = [entry] + rest
runpy.run_path(entry, run_name="__main__")
'''

_PYCACHE = []


def pycache_dir():
    """A bytecode cache used only by this run (removed when it exits)."""
    if not _PYCACHE:
        import atexit
        d = tempfile.mkdtemp(prefix="pe-golden-pycache-")
        atexit.register(shutil.rmtree, d, True)
        _PYCACHE.append(d)
    return _PYCACHE[0]


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _subst(value, root):
    if isinstance(value, str):
        return value.replace("{ROOT}", root)
    if isinstance(value, list):
        return [_subst(v, root) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v, root) for k, v in value.items()}
    return value


def _inside(root, rel):
    """``root``/``rel``, refusing a fixture path that would leave the sandbox."""
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        raise ValueError("fixture path %r is not relative" % (rel,))
    if ".." in rel.split("/"):
        raise ValueError("fixture path %r has a '..' part" % (rel,))
    path = os.path.join(root, rel)
    parent = os.path.realpath(os.path.dirname(path))
    if parent != root and not parent.startswith(root + os.sep):
        raise ValueError("fixture path %r leaves the sandbox" % (rel,))
    return path


_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:\d\d|Z)?")
_TRACEBACK = re.compile(r"Traceback \(most recent call last\):\n(?:[ \t][^\n]*\n)+")
_PARSE_ERROR = re.compile(r"does not parse \(.*?\); ", re.DOTALL)  # PyYAML's runs over lines
_DELEGATION_TOKEN = re.compile(r'("delegation_token": ")[0-9a-f]+(")')
# CPython 3.13 reworded this TypeError; the corpus was recorded with 3.9.
_NOT_ITERABLE = re.compile(r"(argument of type '[^'\n]+' is not) a container or iterable")
# /tmp's real name on macOS, where the corpus was recorded, in the message that refuses it as a policy directory.
_MACOS_TMP = re.compile(r"(policy )/private(/tmp refused )")
_MANIFEST_HASH = re.compile(r'("manifest_hash": ")[0-9a-f]{64}(")')
# The trust broker registers a derived manifest whose hash covers its derived_at time.
REGISTRY = os.path.join("data", "active-manifests.json")


class Uuids:
    """Numbers each distinct UUID of one case ``<UUID-1>``, ``<UUID-2>``, ... in the order
    ``normalise`` meets them, so a value that must be the same in two places (a gate id
    in its audit row and in the pending-gate record) has to be."""

    def __init__(self):
        self.seen = {}

    def __call__(self, match):
        return self.seen.setdefault(match.group(0), "<UUID-%d>" % (len(self.seen) + 1))


def normalise(text, root, gov, uuids=None):
    """The replacements in the module docstring, for one text. ``uuids`` (a ``Uuids``)
    numbers the UUIDs; without it each becomes ``<UUID>``."""
    for path, token in ((root, "<ROOT>"), (gov, "<GOV>")):
        for variant in {path, os.path.realpath(path)}:
            text = text.replace(variant, token)
    text = _TRACEBACK.sub("Traceback (most recent call last):\n<FRAMES>\n", text)
    text = _PARSE_ERROR.sub("does not parse (<PARSE_ERROR>); ", text)
    text = _MACOS_TMP.sub(r"\g<1>\g<2>", text)
    text = _NOT_ITERABLE.sub(r"\g<1> iterable", text)
    text = _DELEGATION_TOKEN.sub(r"\g<1><TOKEN>\g<2>", text)
    text = _UUID.sub(uuids if uuids is not None else "<UUID>", text)
    return _TS.sub("<TS>", text)


def audit_rows(db, root, gov, uuids=None):
    """The audit_events rows in chain order, without ``VOLATILE_COLUMNS``, text
    normalised, ``tool_invoked`` rows last (``calls`` pins the order the hook asked
    for); plus the row count of every other table."""
    if not os.path.isfile(db):
        return None
    conn = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
    try:
        cur = conn.execute("SELECT * FROM audit_events ORDER BY id")
        names = [d[0] for d in cur.description]
        rows = []
        for raw in cur.fetchall():
            rows.append({name: value for name, value in zip(names, raw)
                         if name not in VOLATILE_COLUMNS})
        tables = sorted(r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"))
        counts = {t: conn.execute('SELECT COUNT(*) FROM "%s"' % t.replace('"', '""')).fetchone()[0]
                  for t in tables if t not in ("audit_events", "sqlite_sequence")}
    finally:
        conn.close()
    rows = ([r for r in rows if r.get("event_type") != "tool_invoked"]
            + [r for r in rows if r.get("event_type") == "tool_invoked"])
    rows = [{k: normalise(v, root, gov, uuids) if isinstance(v, str) else v for k, v in r.items()}
            for r in rows]
    return {"rows": rows, "tables": counts}


def snapshot(root, gov, uuids=None):
    """Every directory and file under ``root`` but the audit database (``audit_rows``)
    and SQLite's journal files: a file as its normalised text, or the sha256 of its
    normalised bytes when longer than ``INLINE_MAX`` characters or not UTF-8."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if rel == AUDIT_DB or rel.startswith(AUDIT_DB + "-"):
                continue
            if os.path.islink(path):
                out[rel] = {"type": "link", "target": normalise(os.readlink(path), root, gov, uuids)}
            elif name in dirnames:
                out[rel] = {"type": "dir"}
            else:
                with open(path, "rb") as fh:
                    data = fh.read()
                try:
                    text = normalise(data.decode("utf-8"), root, gov, uuids)
                except UnicodeDecodeError:
                    text = None
                if text is not None and rel == REGISTRY:
                    text = _MANIFEST_HASH.sub(r"\g<1><HASH>\g<2>", text)
                if text is not None and len(text) <= INLINE_MAX:
                    out[rel] = {"type": "file", "text": text}
                else:
                    blob = text.encode("utf-8") if text is not None else data
                    out[rel] = {"type": "file", "sha256": hashlib.sha256(blob).hexdigest()}
    return out


def _setup(root, case, gov):
    for d in ("home", "data", "work"):
        os.mkdir(os.path.join(root, d))
    env = {"HOME": os.path.join(root, "home"), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8",
           "GOVERNANCE_DATA_DIR": os.path.join(root, "data"), "CLAUDE_PLUGIN_ROOT": gov,
           "GOVERNANCE_LEGACY_ROOTS": ""}
    for name, value in sorted((case.get("env") or {}).items()):
        if name not in ENV_NAMES:
            raise ValueError("fixture env %r is not one of %s" % (name, ", ".join(ENV_NAMES)))
        if not isinstance(value, str):
            raise ValueError("fixture env %r is not a string" % name)
        env[name] = _subst(value, root)
    for rel, spec in sorted((case.get("files") or {}).items()):
        path = _inside(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(spec, dict) and spec.get("dir"):
            os.mkdir(path)
            continue
        text = json.dumps(spec["json"]) if isinstance(spec, dict) else spec
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_subst(text, root))
    return env


def run_case(case, python, gov, core=False, probe=False, plain=False):
    """Run one case in a fresh sandbox; return its recorded form. ``core`` runs the
    launcher instead of the hook; ``probe`` also saves the engine's inputs (record);
    ``plain`` runs the entry directly, without the observing runner (no ``calls``)."""
    # Under /tmp whatever TMPDIR says: the policy-mode cases record that the hook refuses the sandbox's parent
    # directory, with its owner and mode.
    root = os.path.realpath(tempfile.mkdtemp(prefix="pe-golden-", dir="/tmp"))
    side = tempfile.mkdtemp(prefix="pe-golden-side-")
    try:
        env = _setup(root, case, gov)
        base = [python, "-I", "-X", "pycache_prefix=" + pycache_dir()]
        entry = [LAUNCHER, gov] if core else [os.path.join(gov, HOOK)]
        calls = os.path.join(side, "calls.jsonl")
        engine = os.path.join(side, "engine.json") if probe else ""
        argv = base + (entry if plain else ["-c", RUNNER, calls, engine, gov] + entry)
        if "stdin_text" in case:
            stdin = case["stdin_text"].encode("utf-8")
        else:
            stdin = json.dumps(case["stdin"]).encode("utf-8")
        proc = subprocess.run(argv, input=stdin, capture_output=True, cwd=os.path.join(root, "work"),
                              env=env, timeout=TIMEOUT_S)
        uuids = Uuids()
        out = {"id": case["id"],
               "stdout": normalise(proc.stdout.decode("utf-8"), root, gov, uuids),
               "stderr": normalise(proc.stderr.decode("utf-8", "backslashreplace"), root, gov, uuids),
               "exit": proc.returncode}
        if not plain:
            out["calls"] = load(calls) if os.path.isfile(calls) else []
        out["audit"] = audit_rows(os.path.join(root, AUDIT_DB), root, gov, uuids)
        out["files"] = snapshot(root, gov, uuids)
        if probe:
            out["engine"] = None
            if os.path.isfile(engine):
                with open(engine, encoding="utf-8") as fh:
                    out["engine"] = json.loads(normalise(fh.read(), root, gov, uuids))
        return out
    finally:
        shutil.rmtree(root, True)
        shutil.rmtree(side, True)


def comparable(case, plain=False):
    """A case as compared: everything but the record-only ``engine`` inputs (and, for a
    ``plain`` run, the ``calls`` only the observing runner logs)."""
    return {k: v for k, v in case.items() if k != "engine" and not (plain and k == "calls")}


def check_ids(cases, payloads):
    """Refuse a corpus whose recorded cases are not exactly the payloads, in order."""
    want = [p["id"] for p in payloads]
    got = [c.get("id") for c in cases]
    if not want:
        raise ValueError("no payloads")
    if got != want:
        raise ValueError("cases.jsonl does not hold exactly one recorded case per payload, "
                         "in order (%d cases, %d payloads)" % (len(got), len(want)))


def _canon(value):
    return json.dumps(value, sort_keys=True)


def first_difference(expected, actual):
    for key in ("stdout", "stderr", "exit", "calls", "audit"):
        if key in actual and _canon(expected[key]) != _canon(actual[key]):
            return "%s: expected %s, got %s" % (key, _canon(expected[key])[:400],
                                                _canon(actual[key])[:400])
    names = sorted(set(expected["files"]) | set(actual["files"]))
    diff = [n for n in names if _canon(expected["files"].get(n)) != _canon(actual["files"].get(n))]
    return "files differ: %s" % ", ".join(diff)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rep = sub.add_parser("replay")
    rep.add_argument("--core", action="store_true",
                     help="decide with this checkout's core (tools/policy_engine_launcher.py)")
    rep.add_argument("--plain", action="store_true",
                     help="run the entry without the observing runner (compares all but calls)")
    for p in (rec, rep):
        p.add_argument("--gov", required=True, help="governance checkout at governance--v0.5.0")
        p.add_argument("--python", default=sys.executable)
    args = ap.parse_args(argv)
    # The hook runs with PATH=/usr/bin:/bin, so a bare name is resolved here, on this
    # process's PATH, and the interpreter that ran is named in the summary.
    python = shutil.which(args.python)
    if not python:
        ap.error("no interpreter %r" % args.python)
    args.python = os.path.abspath(python)
    version = subprocess.run([args.python, "-I", "-c", "import platform; print(platform.python_version())"],
                             capture_output=True, text=True, timeout=60).stdout.strip()
    gov = os.path.realpath(args.gov)
    if not os.path.isfile(os.path.join(gov, HOOK)):
        ap.error("no %s under %s" % (HOOK, gov))
    payloads = load(PAYLOADS)
    ids = [p["id"] for p in payloads]
    if len(set(ids)) != len(ids):
        ap.error("duplicate case ids in %s" % PAYLOADS)
    if args.cmd == "record":
        recorded = [run_case(c, args.python, gov, probe=True) for c in payloads]
        with open(CASES, "w", encoding="utf-8") as fh:
            for r in recorded:
                fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
        print("recorded %d cases into %s with Python %s" % (len(recorded), CASES, version))
        return 0
    cases = load(CASES)
    try:
        check_ids(cases, payloads)
    except ValueError as exc:
        print("refusing to replay: %s" % exc)
        return 2
    by_id = {p["id"]: p for p in payloads}
    counts = {"identical": 0, "mismatch": 0}
    for expected in cases:
        actual = run_case(by_id[expected["id"]], args.python, gov, core=args.core, plain=args.plain)
        if _canon(comparable(actual, args.plain)) == _canon(comparable(expected, args.plain)):
            counts["identical"] += 1
        else:
            counts["mismatch"] += 1
            print("MISMATCH %s: %s" % (expected["id"], first_difference(expected, actual)))
    label = "core policy policy_engine (launcher)" if args.core else "baseline hook"
    if args.plain:
        label += ", plain"
    print("policy_engine via %s on Python %s: %d cases: identical=%d mismatch=%d" % (
        label, version, len(cases), counts["identical"], counts["mismatch"]))
    return 1 if counts["mismatch"] else 0


if __name__ == "__main__":
    sys.exit(main())
