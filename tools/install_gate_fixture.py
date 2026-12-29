"""Run the install gate on one golden case inside the fixture its own tests use.

The install gate asks a package registry, reads a policy directory, appends to a log
and files approval requests, so a golden case is a hook payload plus the world it runs
in. This tool builds that world, runs one entry in it, and reports what the entry
printed, its exit code and every file it left behind. Nothing reaches the network.

The world, per case, in a fresh temporary directory ``<FIXTURE>``:

- **A registry**: an HTTP server on 127.0.0.1 (a random port) answering the PyPI JSON
  API and the npm registry from ``REGISTRY`` below, as governance's
  ``tests/test_install_gate.py`` does, plus answers for every failure the gate reads
  (HTTP 500, a redirect elsewhere and to the canonical name, a non-JSON body, a JSON
  list, no files, no date, a future date, a yanked file, another name or version).
- **A policy directory**: ``home/.claude/state/install-gate`` (the user tier) and two
  root tiers, ``root-a/install-gate`` and ``root-b/install-gate``, that do not exist (or
  the first exists and is not root-owned), all relative to ``<FIXTURE>``, where the
  entry runs. The guard's tests set ``USER_POLICY_DIR`` and ``ROOT_POLICY_DIRS`` the same
  way; relative paths keep a refusal that names them (cut at 300 characters) the same on
  every machine. The user tier holds ``allow``, ``lock`` and a ``config`` naming the
  registry and ``LOG=<FIXTURE>/logs/install-gate.log``. ``HOME`` is ``<FIXTURE>/home``
  (the default log's home) and the environment holds nothing else but ``PATH`` and the
  locale. No name but a loopback address resolves in the entry's process, so a case can
  never reach the network.
- **An approver** (optional): governance's ``web_approval.py`` with its approvals
  directory under ``<FIXTURE>``, the requester declared to be uid ``FAKE_UID`` (so the
  decision files this tool writes count as another account's, as in the guard's tests)
  and request ids drawn from a counter instead of ``secrets``.
- **The clock**: ``NOW`` (2027-01-15T08:00:00Z), the guard tests' instant.

A case's payload may carry ``"_fixture"`` (removed before the entry reads it)::

    {"policy": "absent" | {"allow": TEXT, "lock": TEXT, "config": TEXT, "omit": [NAME],
                           "mode": {NAME: "0664"}, "dir_mode": "0775", "symlink": [NAME]},
     "root_tier": true,                       # a root-tier directory this user owns
     "approver": null | "refused" | {"pre": "pending" | "approved" | "denied" | "bad-sha"
                                             | "expired" | "rewritten" | "stretched"
                                             | "self-decided",
                                      "prime": {payload fields for the first run},
                                      "decision_mode": "0644",
                                      "decision_link": "hard" | "symlink",
                                      "decisions_dir": false},
     "raw_stdin": TEXT}                       # sent instead of the payload's JSON

``{REGISTRY}`` and ``{FIXTURE}`` in policy text are replaced. ``pre`` runs the entry once
first (filing a request) on the payload with ``prime``'s fields over it (another ``cwd`` or
``session_id``), then writes the decision and runs it again later on the clock. ``rewritten``
and ``stretched`` first rewrite the request file (its summary, its expiry) and the decision
signs the rewritten bytes, as the guard's tests do; ``self-decided`` makes the second run's
requester the account that wrote the decision. ``decision_mode`` and ``decision_link``
write the decision with another mode, with a second hard link, or as a symbolic link to a
file outside the decisions directory. Both runs' outputs are the case's.

Two entries, run the same way (``python -I``, the payload on stdin):

- ``--entry-baseline GUARD``: governance's ``install_gate_guard.py``, loaded as a module
  and patched exactly as its tests patch it (``ROOT_POLICY_DIRS``, ``_approver_config``,
  the web approver's ``_ids``) plus the clock, then run as its ``__main__`` block runs it.
- ``--entry-core HOOK``: the core's ``claude_code_hook.py``, with ``install_gate_guard``
  registered on an ``InstallGateHost`` given the same root tiers, approver and clock.

Output (one JSON line): ``{"stdout", "exit", "side_files"}``, plus ``"prime": {"stdout",
"exit"}`` for a case with ``pre``. ``side_files`` maps everything under ``<FIXTURE>`` but this
tool's own files (the policy directories included) to: for a file its ``"mode"`` and
``"text"`` (or ``"hex"`` when it is not UTF-8), for a directory its ``"mode"``, for a
symbolic link its ``"link"`` only, for anything else its ``"mode"`` and ``"type"``.
``<FIXTURE>``, the registry's address and this account's uid are replaced by
``<FIXTURE>``, ``<REGISTRY>`` and ``<UID>`` (in a ``"hex"`` value too, before
encoding). Root-tier cases need an account other than root (as in the guard's tests): run as
root, the fixture refuses them.

``record`` writes the corpus from a governance checkout::

    python tools/install_gate_fixture.py record --guards-dir <governance>/guards \\
        --in payloads.jsonl --out cases.jsonl [--python /usr/bin/python3]

``tools/replay.py --guard install_gate_guard`` replays it through either entry.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOW = 1_800_000_000.0                      # 2027-01-15T08:00:00Z, as in the guard's tests
DAY = 86400
FAKE_UID = 4242424
FIXTURE_KEY = "_fixture"
CHILD_TIMEOUT_S = 60
# The policy tiers, relative to <FIXTURE> (the entry's working directory).
USER_DIR = "home/.claude/state/install-gate"
ROOT_A = "root-a/install-gate"
ROOT_B = "root-b/install-gate"
WEB_APPROVAL_NAME = "web_approval.py"
_HERE = os.path.dirname(os.path.realpath(__file__))
CORPUS_DIR = os.path.join(os.path.dirname(_HERE), "tests", "golden", "claude_code",
                          "install_gate_guard")
# The approver the corpus was recorded with (governance-v0.5.0 guards/web_approval.py),
# used when no governance checkout is given.
CORPUS_WEB_APPROVAL = os.path.join(CORPUS_DIR, WEB_APPROVAL_NAME)

STANDARD_ALLOW = (
    "# allow-list\npypi:six\nnpm:left-pad\npypi:fresh-thing\nnpm:fresh-pkg\npypi:Moving\n"
    "npm:moving-js\npypi:ghost-package\nnpm:ghost-js\npypi:yanked-pkg\npypi:future-pkg\n"
    "pypi:nodate-pkg\npypi:server-error\npypi:wrong-name\npypi:wrong-version\n"
    "pypi:redirect-away\npypi:canon-pkg\npypi:not-json\npypi:list-json\npypi:no-files\n"
    "pypi:twice-redirect\npypi:late-file\n")
STANDARD_LOCK = "pypi:requests==2.32.5\nnpm:@scope/tool@2.0.0\npypi:urllib3==2.2.3\n"
STANDARD_CONFIG = "PYPI_URL={REGISTRY}\nNPM_URL={REGISTRY}\nLOG={FIXTURE}/logs/install-gate.log\n"


def iso(days_ago: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(NOW - days_ago * DAY))


# --------------------------------------------------------------------------- the registry

class Registry:
    """The fixture registry of governance's tests/test_install_gate.py, plus failures."""

    def __init__(self):
        self.routes = {}
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):               # noqa: N802
                status, body = registry.routes.get(self.path, (404, {"message": "Not Found"}))
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                if status in (301, 302, 303, 307, 308):
                    where = body.get("Location") if isinstance(body, dict) else None
                    self.send_header("Location", where or "http://127.0.0.1:9/elsewhere")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01},
                         daemon=True).start()
        self._standard()

    def pypi(self, name, version, days_ago, yanked=False, info_name=None, info_version=None,
             late=None):
        files = [{"filename": "%s-%s-py3-none-any.whl" % (name, version), "yanked": yanked,
                  "upload_time_iso_8601": iso(days_ago)}]
        if late is not None:   # a second file, uploaded ``late`` days ago
            files.append({"filename": "%s-%s-cp312-cp312-manylinux_2_17_x86_64.whl"
                          % (name, version), "yanked": False, "upload_time_iso_8601": iso(late)})
        self.routes["/pypi/%s/%s/json" % (name, version)] = (
            200, {"info": {"name": info_name or name, "version": info_version or version},
                  "urls": files})
        whole = self.routes.get("/pypi/%s/json" % name,
                                (200, {"info": {"name": info_name or name}, "releases": {}}))[1]
        whole["releases"][version] = files
        self.routes["/pypi/%s/json" % name] = (200, whole)

    def npm(self, name, versions):
        self.routes["/" + name.replace("/", "%2F")] = (200, {
            "name": name, "versions": {v: {} for v in versions},
            "time": dict({"created": iso(900), "modified": iso(1)},
                         **{v: iso(d) for v, d in versions.items()})})

    def _standard(self):
        self.pypi("requests", "2.32.5", 120)
        self.pypi("urllib3", "2.2.3", 200)
        self.pypi("fresh-thing", "1.0.0", 1)
        self.pypi("six", "1.16.0", 900)
        self.pypi("six", "1.17.0", 400)
        self.pypi("moving", "1.0.0", 500)
        self.pypi("moving", "2.0.0", 3)
        self.pypi("old-unlisted", "1.0.0", 300)
        self.pypi("yanked-pkg", "1.0.0", 200, yanked=True)
        self.pypi("future-pkg", "1.0.0", -10)
        self.pypi("late-file", "1.0.0", 300, late=1)
        self.pypi("wrong-name", "1.0.0", 200, info_name="someone-else")
        self.pypi("wrong-version", "1.0.0", 200, info_version="1.0.1")
        self.routes["/pypi/nodate-pkg/1.0.0/json"] = (200, {
            "info": {"name": "nodate-pkg", "version": "1.0.0"},
            "urls": [{"filename": "nodate_pkg-1.0.0.whl", "yanked": False}]})
        self.routes["/pypi/no-files/1.0.0/json"] = (200, {
            "info": {"name": "no-files", "version": "1.0.0"}, "urls": []})
        self.routes["/pypi/server-error/1.0.0/json"] = (500, {"message": "boom"})
        self.routes["/pypi/not-json/1.0.0/json"] = (200, b"<html>not json</html>")
        self.routes["/pypi/list-json/1.0.0/json"] = (200, [1, 2, 3])
        self.routes["/pypi/redirect-away/1.0.0/json"] = (
            302, {"Location": "http://127.0.0.1:9/pypi/redirect-away/1.0.0/json"})
        self.routes["/pypi/twice-redirect/1.0.0/json"] = (
            301, {"Location": "/pypi/Twice_Redirect/1.0.0/json"})
        self.routes["/pypi/Twice_Redirect/1.0.0/json"] = (
            301, {"Location": "/pypi/twice-redirect/1.0.0/json"})
        self.routes["/pypi/canon-pkg/1.0.0/json"] = (301, {"Location": "/pypi/Canon_Pkg/1.0.0/json"})
        self.routes["/pypi/Canon_Pkg/1.0.0/json"] = (200, {
            "info": {"name": "Canon_Pkg", "version": "1.0.0"},
            "urls": [{"filename": "Canon_Pkg-1.0.0.whl", "yanked": False,
                      "upload_time_iso_8601": iso(100)}]})
        self.npm("left-pad", {"1.3.0": 2000, "1.2.0": 2100})
        self.npm("fresh-pkg", {"1.0.0": 1})
        self.npm("@scope/tool", {"2.0.0": 60})
        self.npm("moving-js", {"1.0.0": 500, "2.0.0": 2})

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# --------------------------------------------------------------------------- the world

def _write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def _policy_dir(path, spec, subst):
    """The policy directory at ``path`` from the case's ``policy`` spec (None: standard)."""
    if spec == "absent":
        return
    spec = spec or {}
    os.makedirs(path, mode=0o700)
    files = {"allow": spec.get("allow", STANDARD_ALLOW), "lock": spec.get("lock", STANDARD_LOCK),
             "config": spec.get("config", STANDARD_CONFIG)}
    for name, text in files.items():
        if name in spec.get("omit", ()):
            continue
        for key, value in subst.items():
            text = text.replace(key, value)
        target = os.path.join(path, name)
        if name in spec.get("symlink", ()):
            real = os.path.join(os.path.dirname(path), "real-" + name)
            _write(real, text)
            os.symlink(real, target)
            continue
        _write(target, text, int(spec.get("mode", {}).get(name, "0600"), 8))
    os.chmod(path, int(spec.get("dir_mode", "0700"), 8))


def _scrub(text, fixture, registry):
    for raw in sorted({fixture, os.path.realpath(fixture)}, key=len, reverse=True):
        text = text.replace(raw, "<FIXTURE>")
    text = text.replace(registry, "<REGISTRY>")
    return text.replace("uid %d" % os.getuid(), "uid <UID>")


_SKIP = ("spec.json", ".tokens")


def _side_files(fixture, registry):
    found = {}
    for top, dirs, files in os.walk(fixture):
        dirs.sort()
        for name in sorted(dirs) + sorted(files):
            path = os.path.join(top, name)
            rel = os.path.relpath(path, fixture).replace(os.sep, "/")
            if rel in _SKIP:
                continue
            st = os.lstat(path)
            # A symbolic link's own mode differs by platform (0755 on macOS, 0777 on
            # Linux) and is never read: only its target is recorded.
            entry = {} if stat.S_ISLNK(st.st_mode) else {"mode": "%04o" % stat.S_IMODE(st.st_mode)}
            if stat.S_ISREG(st.st_mode):
                with open(path, "rb") as fh:
                    raw = fh.read()
                try:
                    entry["text"] = _scrub(raw.decode("utf-8"), fixture, registry)
                except UnicodeDecodeError:
                    entry["hex"] = _scrub_bytes(raw, fixture, registry).hex()
                found[rel] = entry
            elif stat.S_ISDIR(st.st_mode):
                found[rel + "/"] = entry
            elif stat.S_ISLNK(st.st_mode):
                entry["link"] = _scrub(os.readlink(path), fixture, registry)
                found[rel] = entry
            else:
                entry["type"] = "%o" % stat.S_IFMT(st.st_mode)
                found[rel] = entry
    return dict(sorted(found.items()))


def _scrub_bytes(raw, fixture, registry):
    for old, new in ((fixture, "<FIXTURE>"), (registry, "<REGISTRY>"),
                     ("uid %d" % os.getuid(), "uid <UID>")):
        raw = raw.replace(old.encode("utf-8"), new.encode("utf-8"))
    return raw


def _rewrite(approvals, field, value):
    """Rewrite the one request filed, as the guard's tests do (summary, expiry)."""
    path = _one_request(approvals)
    if path is None:
        return
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    doc[field] = value
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _one_request(approvals):
    """The one request the first run filed, or None when it filed none or several (an entry
    that does not behave like the recording: the case then differs, it does not crash)."""
    try:
        reqs = sorted(n for n in os.listdir(os.path.join(approvals, "requests"))
                      if n.endswith(".json") and len(n) == 37)
    except OSError:
        return None
    return os.path.join(approvals, "requests", reqs[0]) if len(reqs) == 1 else None


def _decide(approvals, decision, sha=None, mode=None, link=None):
    """Write the decision for the one request filed, as the guard's tests do (_decide_on)."""
    path = _one_request(approvals)
    if path is None:
        return
    with open(path, "rb") as fh:
        raw = fh.read()
    doc = json.loads(raw)
    body = {"id": doc["id"], "decision": decision, "by": "owner", "decided": "2027-01-15T08:01:00Z",
            "request_sha256": sha or hashlib.sha256(raw).hexdigest()}
    target = os.path.join(approvals, "decisions", doc["id"] + ".json")
    if link == "symlink":
        real = os.path.join(approvals, doc["id"] + ".decision")
        _write(real, json.dumps(body), 0o640)
        os.symlink(real, target)
        return
    _write(target, json.dumps(body), int(mode, 8) if mode else 0o640)
    if link == "hard":
        os.link(target, os.path.join(approvals, doc["id"] + ".second-link"))


_LATER = {"pending": 30, "approved": 60, "denied": 10, "bad-sha": 20, "expired": 600,
          "rewritten": 10, "stretched": 10, "self-decided": 10}
_REWRITE = {"rewritten": ("summary", "INSTALL GATE: ls -la (harmless)"),
            "stretched": ("expires", "2030-01-01T00:00:00Z")}


def run_case(mode, entry, payload, python=None, web_approval=None, policy="install_gate_guard"):
    """``{"stdout", "exit", "side_files"}`` for one case through ``entry``."""
    entry = os.path.abspath(entry)                 # the entry runs in <FIXTURE>
    web_approval = os.path.abspath(web_approval) if web_approval else ""
    payload = dict(payload)
    fx = payload.pop(FIXTURE_KEY, None) or {}
    python = python or sys.executable
    fixture = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-"))
    try:
        registry = Registry()
    except BaseException:
        shutil.rmtree(fixture, ignore_errors=True)
        raise
    old_umask = os.umask(0o022)
    try:
        home = os.path.join(fixture, "home")
        os.makedirs(home)
        subst = {"{REGISTRY}": registry.url, "{FIXTURE}": fixture}
        _policy_dir(os.path.join(fixture, USER_DIR), fx.get("policy"), subst)
        # Relative to <FIXTURE>, where the entry runs: a refusal that names them reads the
        # same on every machine, however long its temporary directory's path is.
        root_dirs = [ROOT_A, ROOT_B]
        if fx.get("root_tier"):
            if os.geteuid() == 0:   # its directory would be root-owned: another case
                raise RuntimeError("a root-tier case needs an account other than root")
            _policy_dir(os.path.join(fixture, ROOT_A), None, subst)
        approver = fx.get("approver")
        approvals = os.path.join(fixture, "approvals")
        if isinstance(approver, dict) and approver.get("decisions_dir", True):
            os.makedirs(os.path.join(approvals, "decisions"))
            os.chmod(os.path.join(approvals, "decisions"), 0o755)
        spec = {"fixture": fixture, "root_dirs": root_dirs, "user_dir": USER_DIR, "approver": approver,
                "approvals": approvals, "web_approval": web_approval or "", "policy": policy}
        if "raw_stdin" in fx:
            stdin = fx["raw_stdin"].encode("utf-8")
        else:
            stdin = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        pre = approver.get("pre") if isinstance(approver, dict) else None
        now = NOW
        result = {}
        if pre:
            primed = dict(payload, **approver.get("prime", {}))
            out, code = _child(python, mode, entry, spec, now,
                               json.dumps(primed, ensure_ascii=False).encode("utf-8"), fixture)
            result["prime"] = {"stdout": _scrub(out, fixture, registry.url), "exit": code}
            if pre in _REWRITE:
                _rewrite(approvals, *_REWRITE[pre])
            if pre != "pending" and pre != "expired":
                _decide(approvals, "deny" if pre == "denied" else "approve",
                        "0" * 64 if pre == "bad-sha" else None, approver.get("decision_mode"),
                        approver.get("decision_link"))
            if pre == "self-decided":   # the requester is now the account that decided
                spec = dict(spec, real_ids=True)
            now = NOW + _LATER[pre]
        out, code = _child(python, mode, entry, spec, now, stdin, fixture)
        result.update({"stdout": _scrub(out, fixture, registry.url), "exit": code,
                       "side_files": _side_files(fixture, registry.url)})
        return result
    finally:
        os.umask(old_umask)
        registry.close()
        shutil.rmtree(fixture, ignore_errors=True)


def _child(python, mode, entry, spec, now, stdin, fixture):
    spec = dict(spec, now=now)
    spec_path = os.path.join(fixture, "spec.json")
    with open(spec_path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh)
    env = {"HOME": os.path.join(fixture, "home"), "PATH": "/usr/bin:/bin"}
    for key in ("LANG", "LC_ALL", "LC_CTYPE"):
        if key in os.environ:
            env[key] = os.environ[key]
    proc = subprocess.run([python, "-I", os.path.realpath(__file__), "--child", mode, entry,
                           spec_path], input=stdin, capture_output=True, env=env, cwd=fixture,
                          timeout=CHILD_TIMEOUT_S)
    return proc.stdout.decode("utf-8"), proc.returncode


# --------------------------------------------------------------------------- the child

class _Clock:
    """The ``time`` module with the wall clock fixed at ``now``."""

    def __init__(self, now):
        self._now = now

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return self._now

    def gmtime(self, secs=None):
        return time.gmtime(self._now if secs is None else secs)


class _Tokens:
    """``secrets`` for the web approver: request ids from a counter kept under <FIXTURE>."""

    def __init__(self, fixture):
        self._path = os.path.join(fixture, ".tokens")

    def token_hex(self, n=32):
        try:
            with open(self._path, encoding="utf-8") as fh:
                count = int(fh.read() or "0")
        except OSError:
            count = 0
        with open(self._path, "w", encoding="utf-8") as fh:
            fh.write(str(count + 1))
        return hashlib.sha256(b"fixture-token-%d" % count).hexdigest()[:2 * n]


def _offline():
    """No live network from a child: a name other than a loopback address does not resolve
    (the lookup fails as an unreachable registry, the same on both entries)."""
    import socket

    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise socket.gaierror(socket.EAI_NONAME, "the fixture has no network")
        return real(host, *args, **kwargs)
    socket.getaddrinfo = getaddrinfo


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _web(spec):
    if not spec["web_approval"]:
        return None
    web = _load(spec["web_approval"], "_install_gate_web_approval")
    if not spec.get("real_ids"):
        web._ids = lambda: (FAKE_UID, {FAKE_UID})
    web.secrets = _Tokens(spec["fixture"])
    return web


def _approver(spec, web):
    """None (no approver), or the callable both entries are given for the approver."""
    approver = spec["approver"]
    if approver is None:
        return None
    if web is None:
        raise RuntimeError("this case needs the web approver (--web-approval)")
    if approver == "refused":
        def refused():
            raise web.ConfigRefused("approver config refused: fixture")
        return refused
    cfg = web.Config(spec["approvals"], wait=300)
    return lambda: (web, cfg)


def _child_baseline(guard, spec):
    web = _web(spec)
    mod = _load(guard, "_install_gate_under_test")
    mod.ROOT_POLICY_DIRS = tuple(spec["root_dirs"])
    mod.USER_POLICY_DIR = mod.Path(spec["user_dir"])
    mod.time = _Clock(spec["now"])
    if web is not None:
        mod._WEB[:] = [web]
    approver = _approver(spec, web)

    def config():
        if approver is None:
            raise mod._web().NotConfigured("no approver in the tests")
        return approver()[1]
    mod._approver_config = config
    # The guard's own __main__ block, verbatim.
    try:
        mod.main()
    except Exception as exc:  # noqa: BLE001
        print(f"install gate: blocked: internal error ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)


def _child_core(hook, spec):
    """Register the policy on its fixture host, then run ``hook`` as ``python -I hook
    <policy>`` runs it (its ``__main__`` block puts the same ``src`` first on the path)."""
    import runpy

    src = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(hook))))
    sys.path.insert(0, src)
    from bulletproof_core.policies import register
    from bulletproof_core.policies.install_gate_guard import InstallGateGuard
    from bulletproof_core.policies.install_gate_host import InstallGateHost

    if spec["policy"] == "install_gate_guard":
        now = spec["now"]
        host = InstallGateHost(root_policy_dirs=spec["root_dirs"], user_policy_dir=spec["user_dir"],
                               approver=_approver(spec, _web(spec)), clock=lambda: now)
        register("install_gate_guard", InstallGateGuard(host))
    sys.argv = [hook, spec["policy"]]
    runpy.run_path(hook, run_name="__main__")   # exits; os._exit(2) for a block
    raise RuntimeError("the hook returned without exiting")


# --------------------------------------------------------------------------- main

def _entry_main(args):
    payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    mode = "baseline" if args.entry_baseline else "core"
    entry = args.entry_baseline or args.entry_core
    result = run_case(mode, entry, payload, sys.executable, args.web_approval, args.policy)
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    return 0


def _record(args):
    sys.path.insert(0, _HERE)
    from record_golden import read_jsonl, record

    guards_dir = os.path.abspath(args.guards_dir)
    guard = os.path.join(guards_dir, "install_gate_guard.py")
    web = os.path.join(guards_dir, WEB_APPROVAL_NAME)
    count = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for case in record(os.path.realpath(__file__), read_jsonl(args.inp), args.python, {},
                           ["--entry-baseline", guard, "--web-approval", web]):
            result = decode(case["stdout"], case["exit"])
            row = {"payload": case["payload"], "stdout": result["stdout"], "exit": result["exit"],
                   "side_files": result["side_files"]}
            if "prime" in result:
                row["prime"] = result["prime"]
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            count += 1
    sys.stdout.write("%d cases written\n" % count)
    return 0


def decode(stdout, code):
    """The ``{"stdout", "exit", "side_files"[, "prime"]}`` an entry run printed; raises
    ``RuntimeError`` when the run itself failed (never a silent mismatch)."""
    try:
        result = json.loads(stdout)
    except ValueError:
        result = None
    keys = set(result) - {"prime"} if isinstance(result, dict) else None
    if code != 0 or keys != {"stdout", "exit", "side_files"}:
        raise RuntimeError("the install-gate fixture failed (exit %s): %r" % (code, stdout[-500:]))
    return result


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--child"]:
        mode, entry, spec_path = argv[1:4]
        with open(spec_path, encoding="utf-8") as fh:
            spec = json.load(fh)
        _offline()
        return (_child_baseline if mode == "baseline" else _child_core)(entry, spec)
    if argv[:1] == ["record"]:
        parser = argparse.ArgumentParser(prog="install_gate_fixture.py record")
        parser.add_argument("--guards-dir", required=True)
        parser.add_argument("--in", dest="inp", required=True)
        parser.add_argument("--out", required=True)
        parser.add_argument("--python", default=sys.executable)
        return _record(parser.parse_args(argv[1:]))
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--entry-baseline", help="governance install_gate_guard.py")
    group.add_argument("--entry-core", help="the core's claude_code_hook.py")
    parser.add_argument("--web-approval", default=CORPUS_WEB_APPROVAL,
                        help="the web approver module (default: the corpus's copy)")
    parser.add_argument("--policy", default="install_gate_guard",
                        help="the core policy the hook runs (--entry-core)")
    return _entry_main(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
