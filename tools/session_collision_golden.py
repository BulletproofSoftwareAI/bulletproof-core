"""Golden corpus for session_collision_guard: record it from governance, replay it.

The guard keeps state between calls (what each session read, every write, a shadow
log), so a case is a sequence of hook calls in one sandbox, and what is compared after
every call is the hook's stdout and exit code **and** every file in the sandbox.

The corpus is ``tests/golden/claude_code/session_collision_guard/``:

- ``payloads.jsonl``: one case per line::

      {"id": ..., "env": {name: value}, "state_env": true,
       "setup": {"files": {...}, "state": {...}, "state_is_file": false,
                 "writes_filler": {"count": N, "row": {...}}},
       "steps": [{"clock": T, "hook_event": "PreToolUse", "touch": {...}, "payload": {...}}]}

  ``env`` is added to the hook's environment. With ``state_env`` (the default) the
  environment also sets ``SESSION_COLLISION_STATE`` to ``<ROOT>/state``; without it the
  guard's default under ``$HOME`` applies (``HOME`` is ``<ROOT>/home``). ``files`` and a
  step's ``touch`` write files (``{"content", "mtime"}``, a path relative to ``<ROOT>``)
  before the case or the step; ``state`` writes raw state files into the state
  directory; ``state_is_file`` puts a regular file where the state directory goes;
  ``writes_filler`` writes ``count`` copies of a row into ``writes.jsonl``. The token
  ``{ROOT}`` in payloads, state text and ``env`` values is the sandbox's directory.
- ``cases.jsonl``: what the guard did, ``{"id", "steps": [{"stdout", "stderr", "exit", "files"}]}``.
  ``stderr`` is compared too, so a port that stops being silent is a mismatch.
  ``files`` is ``snapshot`` of the sandbox: every directory, link and file under
  ``<ROOT>`` by relative path, as a typed record (a file's UTF-8 text, or the sha256 of
  its bytes when it is longer than ``INLINE_MAX`` characters or not UTF-8).

Every call runs in a fresh ``python -I`` process whose ``time.time`` returns the step's
``clock``, set by a two-line runner before it runs the entry with ``runpy`` (as
governance's own ``plugin_guard.py`` runs its guards). File times are set with
``os.utime``. So the ages in the messages, the times in the state files and the window
and TTL decisions are the same on every run, on both sides. The only normalisation is
the sandbox directory, replaced with ``<ROOT>``.

Usage::

    python tools/session_collision_golden.py record --guard <governance>/guards/session_collision_guard.py
    python tools/session_collision_golden.py replay --guard <governance>/guards/session_collision_guard.py
    python tools/session_collision_golden.py replay --core .

``--core`` runs ``claude_code_hook.py session_collision_guard --hook-event <step's event>``.
Exit status of ``replay``: 0 when every step of every case is identical, 1 otherwise,
2 when ``cases.jsonl`` does not hold exactly one case per payload, in order. Fixture
paths and ``env`` are confined to the sandbox (a fixture that would leave it is refused),
and ``files`` records every directory and file under ``<ROOT>`` by its bytes.
There are no listed differences for this corpus.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "tests", "golden", "claude_code", "session_collision_guard")
PAYLOADS = os.path.join(CORPUS, "payloads.jsonl")
CASES = os.path.join(CORPUS, "cases.jsonl")
HOOK = os.path.join("src", "bulletproof_core", "adapters", "claude_code_hook.py")
INLINE_MAX = 4096
ENV_NAMES = ("SESSION_COLLISION_ENFORCE", "SESSION_COLLISION_WINDOW_S", "SESSION_COLLISION_STATE")
TIMEOUT_S = 120

RUNNER = r'''
import runpy, sys, time
_t = float(sys.argv[1])
time.time = lambda: _t
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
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


def _subst(value, root):
    """``{ROOT}`` replaced with ``root`` in every string inside ``value``."""
    if isinstance(value, str):
        return value.replace("{ROOT}", root)
    if isinstance(value, list):
        return [_subst(v, root) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v, root) for k, v in value.items()}
    return value


def _inside(root, rel):
    """``root``/``rel``, refusing a fixture path that would leave the sandbox: an
    absolute path, a ``..`` part, or a directory on the way that resolves (through a
    link) outside ``root``."""
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        raise ValueError("fixture path %r is not relative" % (rel,))
    if ".." in rel.replace("\\", "/").split("/"):
        raise ValueError("fixture path %r has a '..' part" % (rel,))
    path = os.path.join(root, rel)
    parent = os.path.realpath(os.path.dirname(path))
    if parent != root and not parent.startswith(root + os.sep):
        raise ValueError("fixture path %r leaves the sandbox" % (rel,))
    return path


def _check_payload_paths(root, payload):
    """A payload's string ``file_path`` / ``notebook_path`` must be relative (resolved
    in the sandbox's ``work`` directory) or ``{ROOT}/...`` with no ``..`` part, so a
    corpus case can never make the guard read or record a file outside the sandbox."""
    ti = payload.get("tool_input") if isinstance(payload, dict) else None
    if not isinstance(ti, dict):
        return
    for key in ("file_path", "notebook_path"):
        value = ti.get(key)
        if not isinstance(value, str) or not value:
            continue
        rel = value[len(root) + 1:] if value.startswith(root + os.sep) else value
        if os.path.isabs(rel) or ".." in rel.replace("\\", "/").split("/"):
            raise ValueError("payload %s %r leaves the sandbox" % (key, value))
        base = root if value.startswith(root + os.sep) else os.path.join(root, "work")
        real = os.path.realpath(os.path.join(base, rel))
        if not real.startswith(root + os.sep):
            raise ValueError("payload %s %r resolves outside the sandbox" % (key, value))


def _write_file(root, rel, spec):
    if "mtime" not in spec:   # a wall-clock mtime would be recorded by a Read: not reproducible
        raise ValueError("fixture file %r has no mtime" % (rel,))
    path = _inside(root, rel)
    if os.path.islink(path):
        raise ValueError("fixture file %r is a link" % (rel,))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(spec["content"])
    if "mtime" in spec:
        os.utime(path, (spec["mtime"], spec["mtime"]))


def snapshot(root):
    """Every entry under ``root``, by relative path, as a typed record:
    ``{"type": "dir"}``, ``{"type": "link", "target": ...}`` or, for a file, ``{"type":
    "file", "text": ...}`` when its bytes (``root`` replaced by ``<ROOT>``) are UTF-8 of
    at most ``INLINE_MAX`` characters, else ``{"type": "file", "sha256": ...}`` of those
    bytes. Link targets get the same replacement. Bytes are compared, never a lossy
    decoding, and a file can never stand in for a link or a digest."""
    out = {}
    marker = root.encode("utf-8")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                out[rel] = {"type": "link", "target": os.readlink(path).replace(root, "<ROOT>")}
                continue
            if name in dirnames:
                out[rel] = {"type": "dir"}
                continue
            with open(path, "rb") as fh:
                data = fh.read().replace(marker, b"<ROOT>")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            if text is not None and len(text) <= INLINE_MAX:
                out[rel] = {"type": "file", "text": text}
            else:
                out[rel] = {"type": "file", "sha256": hashlib.sha256(data).hexdigest()}
    return out


class Sandbox:
    def __init__(self, case):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="scg-golden-"))
        try:
            self._setup(case)
        except BaseException:
            self.close()
            raise

    def _setup(self, case):
        self.home = os.path.join(self.root, "home")
        self.work = os.path.join(self.root, "work")
        os.mkdir(self.home)
        os.mkdir(self.work)
        setup = case.get("setup") or {}
        # The environment first, so the state directory the fixture seeds is the one
        # the hook will use.
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
        self.state = os.path.join(self.root, "state")
        if not case.get("state_env", True):
            self.state = os.path.join(self.home, ".claude", "state", "session-collision")
        extra = dict(case.get("env") or {})
        for name in extra:
            if name not in ENV_NAMES:
                raise ValueError("fixture env %r is not one of %s" % (name, ", ".join(ENV_NAMES)))
            if not isinstance(extra[name], str):
                raise ValueError("fixture env %r is not a string" % name)
        if "SESSION_COLLISION_STATE" in extra:
            raw_state = extra.pop("SESSION_COLLISION_STATE")
            if not raw_state.startswith("{ROOT}/"):
                raise ValueError("fixture SESSION_COLLISION_STATE must be {ROOT}/<path>")
            self.state = _inside(self.root, raw_state[len("{ROOT}/"):])
            self.env["SESSION_COLLISION_STATE"] = self.state
        elif case.get("state_env", True):
            self.env["SESSION_COLLISION_STATE"] = self.state
        self.env.update(_subst(extra, self.root))
        for rel, spec in sorted((setup.get("files") or {}).items()):
            _write_file(self.root, rel, _subst(spec, self.root))
        if setup.get("state_is_file"):
            os.makedirs(os.path.dirname(self.state), exist_ok=True)
            with open(self.state, "w") as fh:
                fh.write("not a directory\n")
        if setup.get("state") or setup.get("writes_filler"):
            os.makedirs(self.state, exist_ok=True)
        for name, text in sorted((setup.get("state") or {}).items()):
            with open(_inside(self.state, name), "w", encoding="utf-8") as fh:
                fh.write(_subst(text, self.root))
        filler = setup.get("writes_filler")
        if filler:
            line = json.dumps(_subst(filler["row"], self.root)) + "\n"
            with open(os.path.join(self.state, "writes.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(line * int(filler["count"]))

    def step(self, python, entry_argv, step):
        for rel, spec in sorted((step.get("touch") or {}).items()):
            _write_file(self.root, rel, _subst(spec, self.root))
        payload = _subst(step["payload"], self.root)
        _check_payload_paths(self.root, payload)
        # The guard reads the event from the payload, the core hook from --hook-event:
        # a step must give both sides the same one.
        if not isinstance(payload, dict) or payload.get("hook_event_name") != step["hook_event"]:
            raise ValueError("step hook_event %r is not the payload's hook_event_name" % (step["hook_event"],))
        argv = ([python, "-I", "-X", "pycache_prefix=" + pycache_dir(), "-c", RUNNER,
                 repr(float(step["clock"]))] + entry_argv(step))
        proc = subprocess.run(argv, input=json.dumps(payload).encode("utf-8"), capture_output=True,
                              cwd=self.work, env=self.env, timeout=TIMEOUT_S)
        return {"stdout": proc.stdout.decode("utf-8").replace(self.root, "<ROOT>"),
                "stderr": proc.stderr.decode("utf-8", "surrogateescape").replace(self.root, "<ROOT>"),
                "exit": proc.returncode, "files": snapshot(self.root)}

    def close(self):
        shutil.rmtree(self.root, True)


def run_case(case, python, entry_argv):
    box = Sandbox(case)
    try:
        return {"id": case["id"], "steps": [box.step(python, entry_argv, s) for s in case["steps"]]}
    finally:
        box.close()


def guard_entry(guard):
    return lambda step: [guard]


def core_entry(core_root):
    hook = os.path.join(core_root, HOOK)
    return lambda step: [hook, "session_collision_guard", "--hook-event", step["hook_event"]]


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


def replay(cases, payloads, runner):
    """``(counts, mismatches)``; a case is identical only when every step is."""
    by_id = {p["id"]: p for p in payloads}
    counts, bad = {}, []
    for expected in cases:
        actual = runner(by_id[expected["id"]])
        same = json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
        outcome = "identical" if same else "mismatch"
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome == "mismatch":
            bad.append((expected, actual))
    return counts, bad


def _canon(value):
    return json.dumps(value, sort_keys=True)


def _first_difference(expected, actual):
    for i, (e, a) in enumerate(zip(expected["steps"], actual["steps"])):
        for key in ("stdout", "stderr", "exit"):
            if _canon(e[key]) != _canon(a[key]):
                return "step %d %s: expected %r, got %r" % (i, key, e[key], a[key])
        if _canon(e["files"]) != _canon(a["files"]):
            names = sorted(set(e["files"]) | set(a["files"]))
            diff = [n for n in names if _canon(e["files"].get(n)) != _canon(a["files"].get(n))]
            return "step %d files differ: %s" % (i, ", ".join(diff))
    return "step count %d != %d" % (len(expected["steps"]), len(actual["steps"]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--guard", required=True)
    rep = sub.add_parser("replay")
    which = rep.add_mutually_exclusive_group(required=True)
    which.add_argument("--guard")
    which.add_argument("--core")
    for p in (rec, rep):
        p.add_argument("--python", default=sys.executable)
    args = ap.parse_args(argv)
    payloads = load(PAYLOADS)
    ids = [p["id"] for p in payloads]
    if len(set(ids)) != len(ids):
        ap.error("duplicate case ids in %s" % PAYLOADS)
    if args.cmd == "record":
        guard = os.path.abspath(args.guard)
        if not os.path.isfile(guard):
            ap.error("no guard at %s" % guard)
        recorded = [run_case(c, args.python, guard_entry(guard)) for c in payloads]
        failed = [r["id"] for r in recorded if any(s["exit"] != 0 for s in r["steps"])]
        if failed:   # the guard always exits 0; anything else is a broken recording
            print("refusing to record: the guard exited non-zero for %s" % ", ".join(failed))
            return 1
        with open(CASES, "w", encoding="utf-8") as fh:
            for r in recorded:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        print("recorded %d cases (%d steps) into %s" % (
            len(recorded), sum(len(r["steps"]) for r in recorded), CASES))
        return 0
    cases = load(CASES)
    try:
        check_ids(cases, payloads)
    except ValueError as exc:
        print("refusing to replay: %s" % exc)
        return 2
    if args.core:
        entry, label = core_entry(os.path.abspath(args.core)), "core policy session_collision_guard"
    else:
        entry, label = guard_entry(os.path.abspath(args.guard)), "guard %s" % os.path.abspath(args.guard)
    counts, bad = replay(cases, payloads, lambda c: run_case(c, args.python, entry))
    for expected, actual in bad:
        print("MISMATCH %s: %s" % (expected["id"], _first_difference(expected, actual)))
    print("session_collision_guard via %s: %d cases (%d steps): %s" % (
        label, len(cases), sum(len(c["steps"]) for c in cases),
        " ".join("%s=%d" % (k, counts.get(k, 0)) for k in ("identical", "mismatch"))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
