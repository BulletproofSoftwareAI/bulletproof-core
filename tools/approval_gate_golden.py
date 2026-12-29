"""Golden corpus for the approval gate: record it from governance, replay it.

The governance approval gate (``hooks/approval_gate_hook.py``, every decision in
``governance/lib/approval_gates.py``) reads files the call would send, reads its
environment and appends to a state file, so each case runs in its own sandbox and
what is compared after every call is the hook's stdout and exit code **and** every
file in the sandbox.

The corpus is ``tests/golden/claude_code/approval_gate/``:

- ``payloads.jsonl``: one case per line::

      {"id": ..., "env": {name: value},
       "setup": {"files": {rel: {"content": str, "mode": int}}, "links": {rel: target},
                 "fifos": [rel], "dirs": [rel]},
       "steps": [{"clock": T, "payload": {...}} | {"clock": T, "stdin": "raw text"}]}

  ``env`` is added to the hook's environment; only the names in ``ENV_NAMES`` may be
  set. ``files``, ``links``, ``fifos`` and ``dirs`` are created before the first step,
  at paths relative to the sandbox (``<ROOT>``). The token ``{ROOT}`` in a payload,
  a link target, file content or an ``env`` value is the sandbox directory. A step's
  ``payload`` is sent as JSON; ``stdin`` is sent as it is (malformed input).
- ``cases.jsonl``: what the gate did, ``{"id", "steps": [{"stdout", "exit", "files"}]}``.
  ``files`` is ``snapshot`` of the sandbox: every entry under ``<ROOT>`` by relative
  path, with its permission bits (a file's UTF-8 text, or the sha256 of its bytes when
  it is longer than ``INLINE_MAX`` characters or not UTF-8; a link's target; any
  other entry by its type), except ``PLUGIN_ONLY`` and the directories that hold
  them (``home``, ``home/.claude``, ``home/.claude/state``), whose existence depends
  on what the plugin wrote. Every process runs with umask 022.

The fixtures cannot direct I/O out of the sandbox, or reach an approval channel
(``Sandbox._confine``):

- every ``env`` path value, every link, every fixture path and every file a payload
  names (``file_path``, ``notebook_path``, ``file_paths``, ``writes[].file_path``)
  must resolve inside ``<ROOT>``. A payload path is checked both as the hooks read
  an attachment (literally, from ``<ROOT>/work``) and as they read a write target
  (``~`` expanded). An ``env`` path may not start with ``~``.
- after setup and before every step, nothing of any type may exist at a path
  governance would read an approver config from (``Sandbox.approver_configs``), and
  no fixture may be named like one (``APPROVER_CONFIGS``), so governance always finds
  no channel;
- the hook runs with ``http_proxy`` and ``https_proxy`` set to a closed local port,
  so even a configured channel could not reach the network.

``PLUGIN_ONLY`` are the paths governance components that stay in the plugin write
on every call: the audit chain of ``hooks/approval_gate_hook.py`` (``_record_verdict``,
``<HOME>/.claude/governance/``) and the Telegram approver's request de-duplication
directory (``telegram_approval.ensure_requested``,
``<HOME>/.claude/state/approval-pending/``). ``tests/golden/KNOWN_DIFFS.md`` lists them.
Replaying the core, the tool also checks that those paths, and those of their parent
directories the fixture created, are exactly as the fixture set them up after every
call, byte for byte: the core must not write there (a step that did gets a
``plugin_only_changed`` entry, which no recorded step has).
stderr is not compared (as in ``record_golden``): the governance hook writes its audit
failures there.

Every call runs in a fresh ``python -I`` process. A two-line runner fixes
``time.time`` and ``time.strftime`` (without a time tuple) to the step's ``clock``
before it runs the entry with ``runpy``, and ``TZ`` is ``UTC``, so the timestamps the
gate writes are the same on every run, on both sides. The only normalisation is the
sandbox directory, replaced with ``<ROOT>``. A payload that reaches the content hash
must not hold ``{ROOT}``: the hash, which the deny text shows, would differ per run.

The recording and the baseline replay refuse to run when a hardened-mode approver
config (``/usr/local/governance-lib/governance-approval-bot.env`` or
``governance-approver.env``) exists: governance would read it and could put a real
approval request in front of an operator.

Usage::

    python tools/approval_gate_golden.py record --guard <governance>/hooks/approval_gate_hook.py
    python tools/approval_gate_golden.py replay --guard <governance>/hooks/approval_gate_hook.py
    python tools/approval_gate_golden.py replay --core .

``--core`` runs ``claude_code_hook.py approval_gate``. ``--python`` picks the
interpreter (default: the one running this tool), found on this process's ``PATH``. Exit status of ``replay``: 0 when
every step of every case is identical, 1 otherwise, 2 when ``cases.jsonl`` does not
hold exactly one case per payload, in order.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS = os.path.join(ROOT, "tests", "golden", "claude_code", "approval_gate")
PAYLOADS = os.path.join(CORPUS, "payloads.jsonl")
CASES = os.path.join(CORPUS, "cases.jsonl")
HOOK = os.path.join("src", "bulletproof_core", "adapters", "claude_code_hook.py")
POLICY = "approval_gate"
INLINE_MAX = 4096
TIMEOUT_S = 120
ENV_NAMES = ("CLAUDE_DATA_CLASSIFICATION_GATE", "GOVERNANCE_APPROVAL_DIR",
             "GOVERNANCE_OBSERVED_LOG", "GOVERNANCE_APPROVAL_WAIT_S",
             "GOVERNANCE_APPROVAL_BOT_ENV")
# Written by governance components that stay in the plugin (see the module docstring).
PLUGIN_ONLY = ("home/.claude/governance", "home/.claude/state/approval-pending")
# Hardened-mode approver configs: when one exists, governance reads it (and may ask a
# live approver), so a recording or a baseline replay would not be hermetic.
ROOT_CONFIGS = ("/usr/local/governance-lib/governance-approval-bot.env",
                "/usr/local/governance-lib/governance-approver.env")
# The env values that are paths (the others are a flag and a number of seconds).
PATH_ENV = ("GOVERNANCE_APPROVAL_DIR", "GOVERNANCE_OBSERVED_LOG", "GOVERNANCE_APPROVAL_BOT_ENV")
# The directories that hold PLUGIN_ONLY: not listed, whether they exist depends on it.
PLUGIN_PARENTS = ("home", "home/.claude", "home/.claude/state")
UMASK = 0o022
# Approver config file names governance reads (guards/telegram_approval.py,
# guards/web_approval.py). No fixture may create one.
APPROVER_CONFIGS = ("governance-approval-bot.env", "governance-approver.env")
# A closed local port: a request through it fails at once and leaves nothing.
DEAD_PROXY = "http://127.0.0.1:9"
# The payload keys that name a file the gate reads or resolves.
PAYLOAD_PATH_KEYS = ("file_path", "notebook_path")

RUNNER = r'''
import os, runpy, sys, time
os.umask(0o022)
_t = float(sys.argv[1])
_strftime = time.strftime
time.time = lambda: _t
time.strftime = lambda fmt, *t: _strftime(fmt, *(t or (time.localtime(_t),)))
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
'''

_PYCACHE = []


def pycache_dir():
    """A bytecode cache used only by this run (``-X pycache_prefix``), so an entry is
    always compiled from its source as it is now. Removed when this process exits."""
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
    """``root``/``rel``, refusing a fixture path that would leave the sandbox."""
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        raise ValueError("fixture path %r is not relative" % (rel,))
    if ".." in rel.replace("\\", "/").split("/"):
        raise ValueError("fixture path %r has a '..' part" % (rel,))
    path = os.path.join(root, rel)
    parent = os.path.realpath(os.path.dirname(path))
    if parent != root and not parent.startswith(root + os.sep):
        raise ValueError("fixture path %r leaves the sandbox" % (rel,))
    return path


def _excluded(rel):
    return any(rel == p or rel.startswith(p + "/") for p in PLUGIN_ONLY)


def _read_any(path, mode):
    """A regular file's bytes whatever its mode: one without the owner's read bit is
    made readable for the read and set back, so the snapshot is the same for every
    user (root reads it anyway)."""
    if mode & 0o400:
        with open(path, "rb") as fh:
            return fh.read()
    os.chmod(path, mode | 0o400)
    try:
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        os.chmod(path, mode)


def _raw_entry(path):
    """An entry as it is, for the plugin-only check: type, permission bits, and the
    raw bytes of a file or the raw target of a link."""
    st = os.lstat(path)
    out = {"type": stat.S_IFMT(st.st_mode), "mode": stat.S_IMODE(st.st_mode)}
    if stat.S_ISLNK(st.st_mode):
        out["target"] = os.readlink(path)
    elif stat.S_ISREG(st.st_mode):
        out["sha256"] = hashlib.sha256(_read_any(path, out["mode"])).hexdigest()
    return out


def plugin_state(root):
    """Every entry under ``PLUGIN_ONLY``, and the ``PLUGIN_PARENTS`` that exist, raw."""
    out = {rel: _raw_entry(os.path.join(root, rel))
           for rel in PLUGIN_PARENTS if os.path.lexists(os.path.join(root, rel))}
    for top in PLUGIN_ONLY:
        base = os.path.join(root, top)
        if not os.path.lexists(base):
            continue
        out[top] = _raw_entry(base)
        for dirpath, dirnames, filenames in os.walk(base):
            for name in dirnames + filenames:
                path = os.path.join(dirpath, name)
                out[os.path.relpath(path, root)] = _raw_entry(path)
    return out


def snapshot(root, only_excluded=False):
    """Every entry under ``root`` but ``PLUGIN_ONLY`` and ``PLUGIN_PARENTS``, by
    relative path: ``{"type": "link", "target": ...}``, ``{"type": "dir", "mode": ...}``,
    ``{"type": "file", "mode": ..., "text": ...}`` (UTF-8 of at most ``INLINE_MAX``
    characters, ``root`` replaced by ``<ROOT>``), ``{"type": "file", "mode": ...,
    "sha256": ...}`` otherwise, or ``{"type": "other", "mode": ...}`` (a FIFO, never
    opened). ``mode`` is the permission bits. With ``only_excluded``, the entries under
    ``PLUGIN_ONLY`` instead."""
    out = {}
    marker = root.encode("utf-8")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if _excluded(rel) != only_excluded or (not only_excluded and rel in PLUGIN_PARENTS):
                continue
            st = os.lstat(path)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = {"type": "link", "target": os.readlink(path).replace(root, "<ROOT>")}
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = {"type": "dir", "mode": mode}
            elif not stat.S_ISREG(st.st_mode):
                out[rel] = {"type": "other", "mode": mode}
            else:
                data = _read_any(path, mode).replace(marker, b"<ROOT>")
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
                if text is not None and len(text) <= INLINE_MAX:
                    out[rel] = {"type": "file", "mode": mode, "text": text}
                else:
                    out[rel] = {"type": "file", "mode": mode,
                                "sha256": hashlib.sha256(data).hexdigest()}
    return out


class Sandbox:
    def __init__(self, case, watch_plugin_only=False):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="agg-golden-"))
        old = os.umask(UMASK)
        try:
            self._setup(case)
            self._confine(case)
        except BaseException:
            self.close()
            raise
        finally:
            os.umask(old)
        self.plugin_only = plugin_state(self.root) if watch_plugin_only else None

    def _inside_root(self, path):
        try:
            real = os.path.realpath(path)
        except (ValueError, UnicodeError):
            # Not representable as an OS path (a lone surrogate, a NUL): no file can
            # be there, so the lexical answer is the only one.
            real = os.path.normpath(path)
        return real == self.root or real.startswith(self.root + os.sep)

    def _confine(self, case):
        """Refuse a fixture that would direct the gate's I/O out of the sandbox or let
        it find an approval channel (see the module docstring). Relative paths resolve
        from ``<ROOT>/work``; a payload's ``~`` from ``<ROOT>/home``."""
        for name in PATH_ENV:
            value = self.env.get(name)
            if not value:
                continue
            if value.startswith("~"):
                raise ValueError("fixture env %s starts with ~" % name)
            if not self._inside_root(os.path.join(self.work, value)):
                raise ValueError("fixture env %s resolves outside the sandbox" % name)
        self.check_no_approver()
        setup = case.get("setup") or {}
        for rel in sorted(setup.get("links") or {}):
            if not self._inside_root(os.path.join(self.root, rel)):
                raise ValueError("fixture link %r resolves outside the sandbox" % rel)
        for rel in list(setup.get("files") or {}) + list(setup.get("links") or {}):
            if os.path.basename(rel) in APPROVER_CONFIGS:
                raise ValueError("fixture %r is an approver config" % rel)
        for step in case.get("steps") or ():
            for path in self._payload_paths(step):
                # Read both ways the hooks read it: attachments literally, relative to
                # the working directory; write targets with ``~`` expanded.
                readings = [os.path.join(self.work, path)]
                if path.startswith("~"):
                    if not (path == "~" or path.startswith("~/")):
                        raise ValueError("payload path %r names another user's home" % path)
                    readings.append(self.home + path[1:])
                for reading in readings:
                    if not self._inside_root(reading):
                        raise ValueError("payload path %r resolves outside the sandbox" % path)

    def approver_configs(self):
        """The approver config paths governance's channels would open in this sandbox:
        the user paths (``GOVERNANCE_APPROVAL_BOT_ENV`` moves the Telegram one)."""
        state = os.path.join(self.home, ".claude", "state")
        bot = self.env.get("GOVERNANCE_APPROVAL_BOT_ENV")
        # As telegram_approval.py builds it: a Path, so "x/" is "x" and "" is ".".
        bot_path = (os.path.join(self.work, str(pathlib.PurePath(bot))) if bot is not None
                    else os.path.join(state, APPROVER_CONFIGS[0]))
        return [bot_path, os.path.join(state, APPROVER_CONFIGS[1])]

    def check_no_approver(self):
        """Raise ``ValueError`` when anything, of any type and in any letter case the
        file system folds, is at a path governance would read an approver config from."""
        for path in self.approver_configs():
            if os.path.lexists(path):
                raise ValueError("an approver config path exists in the sandbox: %s"
                                 % path.replace(self.root, "<ROOT>"))

    def _payload_paths(self, step):
        """The file paths a step's payload names, as the hook receives them: ``{ROOT}``
        substituted in a payload, raw stdin sent as it is."""
        if "stdin" in step:
            try:
                # No int conversion: a number past this interpreter's digit limit is
                # still JSON another interpreter accepts.
                payload = json.loads(step["stdin"], parse_int=str)
            except ValueError:
                return []
            subst = False
        else:
            payload = step.get("payload")
            subst = True
        ti = payload.get("tool_input") if isinstance(payload, dict) else None
        if not isinstance(ti, dict):
            return []
        found = [ti.get(k) for k in PAYLOAD_PATH_KEYS]
        if isinstance(ti.get("file_paths"), list):
            found.extend(ti["file_paths"])
        if isinstance(ti.get("writes"), list):
            found.extend(w.get("file_path") for w in ti["writes"] if isinstance(w, dict))
        return [v.replace("{ROOT}", self.root) if subst else v
                for v in found if isinstance(v, str) and v]

    def _setup(self, case):
        self.home = os.path.join(self.root, "home")
        self.work = os.path.join(self.root, "work")
        os.mkdir(self.home)
        os.mkdir(self.work)
        self.env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "TZ": "UTC",
                    "http_proxy": DEAD_PROXY, "https_proxy": DEAD_PROXY,
                    "HTTP_PROXY": DEAD_PROXY, "HTTPS_PROXY": DEAD_PROXY}
        extra = case.get("env") or {}
        for name, value in extra.items():
            if name not in ENV_NAMES:
                raise ValueError("fixture env %r is not one of %s" % (name, ", ".join(ENV_NAMES)))
            if not isinstance(value, str):
                raise ValueError("fixture env %r is not a string" % name)
        self.env.update(_subst(extra, self.root))
        setup = case.get("setup") or {}
        for rel in setup.get("dirs") or ():
            os.makedirs(_inside(self.root, rel), exist_ok=True)
        for rel, spec in sorted((setup.get("files") or {}).items()):
            path = _inside(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(_subst(spec["content"], self.root))
            if "mode" in spec:
                os.chmod(path, spec["mode"])
        for rel in setup.get("fifos") or ():
            path = _inside(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.mkfifo(path)
        for rel, target in sorted((setup.get("links") or {}).items()):
            path = _inside(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.symlink(_subst(target, self.root), path)

    def step(self, python, entry, step):
        self.check_no_approver()    # an earlier step could have made one
        if "stdin" in step:
            data = step["stdin"].encode("utf-8")
        else:
            # Substituted in the JSON text: a payload may be nested deeper than a
            # recursive walk could go.
            data = json.dumps(step["payload"]).replace("{ROOT}", json.dumps(self.root)[1:-1])
            data = data.encode("utf-8")
        argv = [python, "-I", "-X", "pycache_prefix=" + pycache_dir(), "-c", RUNNER,
                repr(float(step["clock"]))] + entry
        proc = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              cwd=self.work, env=self.env, timeout=TIMEOUT_S)
        out = {"stdout": proc.stdout.decode("utf-8").replace(self.root, "<ROOT>"),
               "exit": proc.returncode, "files": snapshot(self.root)}
        if self.plugin_only is not None:
            now = plugin_state(self.root)
            # A parent directory the fixture did not create may appear (the core's
            # state dir); anything else there is a change.
            changed = sorted(n for n in set(now) | set(self.plugin_only)
                             if _canon(now.get(n)) != _canon(self.plugin_only.get(n))
                             and not (n in PLUGIN_PARENTS and n not in self.plugin_only
                                      and stat.S_ISDIR((now.get(n) or {}).get("type", 0))))
            if changed:
                out["plugin_only_changed"] = changed
        return out

    def close(self):
        if os.path.isdir(self.root):
            # A test may leave a read-only directory behind; make it removable first.
            for dirpath, dirnames, _ in os.walk(self.root):
                for name in dirnames:
                    p = os.path.join(dirpath, name)
                    if not os.path.islink(p):
                        os.chmod(p, 0o700)
        shutil.rmtree(self.root, True)


def run_case(case, python, entry, watch_plugin_only=False):
    box = Sandbox(case, watch_plugin_only)
    try:
        return {"id": case["id"], "steps": [box.step(python, entry, s) for s in case["steps"]]}
    finally:
        box.close()


def guard_entry(guard):
    return [guard]


def core_entry(core_root):
    return [os.path.join(core_root, HOOK), POLICY]


def hermetic_problem():
    """Why governance cannot be run hermetically here, or None."""
    for path in ROOT_CONFIGS:
        if os.path.lexists(path):
            return "%s exists: governance would read it and could ask a live approver" % path
    return None


def check_ids(cases, payloads):
    """Refuse a corpus whose recorded cases are not exactly the payloads, one each, in
    order. Raises ``ValueError``."""
    want = [p["id"] for p in payloads]
    got = [c.get("id") for c in cases]
    if not want:
        raise ValueError("no payloads")
    if got != want:
        raise ValueError("cases.jsonl does not hold exactly one recorded case per payload, "
                         "in order (%d cases, %d payloads)" % (len(got), len(want)))


def _canon(value):
    return json.dumps(value, sort_keys=True)


def replay(cases, payloads, runner):
    """``(counts, mismatches)``; a case is identical only when every step is."""
    by_id = {p["id"]: p for p in payloads}
    counts, bad = {"identical": 0, "mismatch": 0}, []
    for expected in cases:
        actual = runner(by_id[expected["id"]])
        if _canon(actual) == _canon(expected):
            counts["identical"] += 1
        else:
            counts["mismatch"] += 1
            bad.append((expected, actual))
    return counts, bad


def first_difference(expected, actual):
    for i, (e, a) in enumerate(zip(expected["steps"], actual["steps"])):
        for key in ("stdout", "exit", "plugin_only_changed"):
            if _canon(e.get(key)) != _canon(a.get(key)):
                return "step %d %s: expected %r, got %r" % (i, key, e.get(key), a.get(key))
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
    # Resolved here, on this process's PATH: the sandbox's PATH would find another one.
    python = shutil.which(args.python)
    if not python:
        ap.error("no interpreter %s" % args.python)
    args.python = os.path.abspath(python)
    payloads = load(PAYLOADS)
    ids = [p["id"] for p in payloads]
    if len(set(ids)) != len(ids):
        ap.error("duplicate case ids in %s" % PAYLOADS)
    if args.guard:
        problem = hermetic_problem()
        if problem:
            print("refusing to run governance: %s" % problem)
            return 2
    if args.cmd == "record":
        guard = os.path.realpath(args.guard)
        if not os.path.isfile(guard):
            ap.error("no guard at %s" % guard)
        if (os.path.basename(guard) != "approval_gate_hook.py"
                or guard.startswith(os.path.realpath(ROOT) + os.sep)):
            ap.error("record from governance's hooks/approval_gate_hook.py, not %s" % guard)
        recorded = [run_case(c, args.python, guard_entry(guard)) for c in payloads]
        failed = [r["id"] for r in recorded if any(s["exit"] != 0 for s in r["steps"])]
        if failed:   # the gate always exits 0; anything else is a broken recording
            print("refusing to record: the gate exited non-zero for %s" % ", ".join(failed))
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
        entry, label = core_entry(os.path.abspath(args.core)), "core policy %s" % POLICY
    else:
        entry, label = guard_entry(os.path.abspath(args.guard)), "baseline hook"
    counts, bad = replay(cases, payloads,
                         lambda c: run_case(c, args.python, entry, watch_plugin_only=bool(args.core)))
    for expected, actual in bad:
        print("MISMATCH %s: %s" % (expected["id"], first_difference(expected, actual)))
    print("approval_gate via %s: %d cases (%d steps): identical=%d mismatch=%d" % (
        label, len(cases), sum(len(c["steps"]) for c in cases),
        counts["identical"], counts["mismatch"]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
