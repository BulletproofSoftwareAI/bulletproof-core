"""install_gate_guard: the decision, its host, and the hook's fail-closed path.

The golden corpus (tests/golden/claude_code/install_gate_guard, replayed in
test_golden_parity) holds the guard's recorded behaviour; these tests pin the split
between the policy and its host, and the parts the corpus cannot reach (a root-owned
tier, the host's own refusals). Nothing here reaches the network: the registry is a
fake host's dict, or an HTTP server on 127.0.0.1.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from bulletproof_core.adapters import claude_code  # noqa: E402
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef  # noqa: E402
from bulletproof_core.policies import PolicyContext, get_policy, policy_names, validate_policy  # noqa: E402
from bulletproof_core.policies import install_gate_guard as ig  # noqa: E402
from bulletproof_core.policies import install_gate_host as ig_host  # noqa: E402
from bulletproof_core.policies.install_gate_host import InstallGateHost, NotConfigured  # noqa: E402
from bulletproof_core.verdict import Decision  # noqa: E402

HOOK = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
NOW = 1_800_000_000.0
DAY = 86400.0
PIP = "pip install --no-deps --only-binary=:all: "


def iso(days_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - days_ago * DAY))


class FakeHost:
    """Every input and output in memory: the policy files, the registry, the log."""

    def __init__(self, files=None, registry=None, approver=None):
        self.root_policy_dirs = ("/root-a/install-gate",)
        self.user_policy_dir = "/home/u/.claude/state/install-gate"
        d = self.user_policy_dir
        self.files = {d: "dir", d + "/allow": "pypi:six\n",
                      d + "/lock": "pypi:requests==2.32.5\n",
                      d + "/config": "PYPI_URL=https://registry.test\nLOG=/logs/gate.log\n"}
        self.files.update(files or {})
        self.registry = {
            "https://registry.test/pypi/requests/2.32.5/json": (200, self._doc("requests", "2.32.5", 120)),
            "https://registry.test/pypi/six/1.16.0/json": (200, self._doc("six", "1.16.0", 900)),
            "https://registry.test/pypi/young/1.0.0/json": (200, self._doc("young", "1.0.0", 1)),
        }
        self.registry.update(registry or {})
        self.fetched = []
        self.log = []
        self._approver = approver

    @staticmethod
    def _doc(name, version, days_ago):
        return {"info": {"name": name, "version": version},
                "urls": [{"filename": "x.whl", "upload_time_iso_8601": iso(days_ago)}]}

    def now(self):
        return NOW

    def monotonic(self):
        return 100.0

    def lexists(self, path):
        return path in self.files

    def getuid(self):
        return 501

    def owner_problem(self, path, uids, want_dir):
        if path not in self.files:
            return "%s is missing" % path
        return None

    def trusted_text(self, path, uids):
        if path not in self.files:
            raise ig.Refuse("install-gate policy refused: %s is missing" % path)
        return self.files[path]

    def fetch(self, url, pol, deadline):
        self.fetched.append(url)
        return self.registry.get(url, (404, None))

    def default_log(self):
        return "/default/gate.log"

    def append_log(self, path, line):
        self.log.append((path, json.loads(line)))
        return True

    def approver(self):
        if self._approver is None:
            raise NotConfigured("none")
        return self._approver

    def list_requests(self, cfg):
        return []

    def read_request(self, cfg, name):
        return None


def bash(cmd, cwd=None, session="s1", tool="Bash"):
    return claude_code.to_core_event(
        dict({"session_id": session, "tool_name": tool, "tool_input": {"command": cmd}},
             **({"cwd": cwd} if cwd is not None else {})), "PreToolUse")


def ctx(cwd=""):
    return PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable, cwd=cwd)


class RegistryTest(unittest.TestCase):
    def test_registered_lazily_and_valid(self):
        self.assertIn("install_gate_guard", policy_names())
        policy = get_policy("install_gate_guard")
        self.assertIs(policy, ig.POLICY)
        validate_policy(policy)
        self.assertIs(policy.fail_closed, True)
        self.assertEqual(policy.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_the_default_host_is_made_on_first_use(self):
        guard = ig.InstallGateGuard()
        self.assertIsNone(guard._host)
        self.assertEqual(guard.evaluate(bash("git status"), ctx()).decision, Decision.ALLOW)
        self.assertIsInstance(guard._host, InstallGateHost)
        self.assertIsNone(ig.InstallGateGuard().evaluate(bash("ls", tool="Read"), ctx()).reason or None)


class DecisionTest(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.guard = ig.InstallGateGuard(self.host)

    def run_cmd(self, cmd, **kw):
        return self.guard.evaluate(bash(cmd, **kw), ctx(kw.get("cwd") or ""))

    def test_exact_form_of_a_locked_package_passes_and_is_logged(self):
        v = self.run_cmd(PIP + "requests==2.32.5")
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertEqual(self.host.fetched, ["https://registry.test/pypi/requests/2.32.5/json"])
        self.assertEqual([(p, r["event"], r["name"]) for p, r in self.host.log],
                         [("/logs/gate.log", "allowed", "requests")])
        self.assertEqual(self.host.log[0][1]["at"], "2027-01-15T08:00:00Z")

    def test_young_package_is_refused_with_its_age(self):
        self.host.files[self.host.user_policy_dir + "/allow"] = "pypi:young\n"
        v = self.run_cmd(PIP + "young==1.0.0")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("pypi:young==1.0.0 was published 1.0 days ago", v.reason)
        self.assertIn("No approver is configured here, so the command is refused.", v.reason)
        self.assertTrue(v.reason.startswith("INSTALL GATE — this command did not pass on its own.\n\n"))

    def test_unknown_package_is_a_logged_registry_miss(self):
        v = self.run_cmd(PIP + "reqeusts==2.32.5")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("pypi:reqeusts==2.32.5 does not exist in the registry (HTTP 404)", v.reason)
        self.assertEqual([r["event"] for _, r in self.host.log], ["registry-miss"])

    def test_a_package_on_neither_list_is_refused(self):
        self.host.registry["https://registry.test/pypi/other/1.0.0/json"] = (
            200, FakeHost._doc("other", "1.0.0", 400))
        v = self.run_cmd(PIP + "other==1.0.0")
        self.assertIn("is neither in the gate's lock nor on its allow-list", v.reason)

    def test_unpinned_name_is_not_the_exact_form(self):
        v = self.run_cmd(PIP + "six")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("the command mentions `pip`", v.reason)
        self.assertEqual(self.host.fetched, [], "only the exact form asks the registry")

    def test_every_other_manager_is_refused_without_an_approver(self):
        for cmd in ("npm install left-pad", "uv pip install x", "yarn add x", "cargo install rg",
                    "go install x@latest", "brew install jq", "eval \"$X\""):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_cmd(cmd).decision, Decision.DENY)

    def test_ordinary_commands_and_other_tools_pass_untouched(self):
        for cmd in ("ls -la", "git status", "make test"):
            self.assertEqual(self.run_cmd(cmd).decision, Decision.ALLOW, cmd)
        for tool in ("Write", "Read", "bash"):
            self.assertEqual(self.guard.evaluate(bash("npm i x", tool=tool), ctx()).decision,
                             Decision.ALLOW)
        self.assertEqual(self.host.log, [])

    def test_a_missing_policy_directory_refuses_the_exact_form(self):
        host = FakeHost()
        host.files = {}
        v = ig.InstallGateGuard(host).evaluate(bash(PIP + "requests==2.32.5"), ctx())
        self.assertIn("the install gate has no policy directory, so no install can be verified "
                      "(expected /root-a/install-gate or /home/u/.claude/state/install-gate)", v.reason)
        self.assertEqual(host.log[0][0], "/default/gate.log")

    def test_a_root_tier_wins_and_accepts_root_only(self):
        host = FakeHost(files={"/root-a/install-gate": "dir"})
        seen = []
        host.owner_problem = lambda path, uids, want_dir: seen.append((path, uids)) or None
        ig.InstallGateGuard(host).evaluate(bash(PIP + "requests==2.32.5"), ctx())
        self.assertEqual(seen[0], ("/root-a/install-gate", (0,)))
        self.assertEqual(ig.policy_source(FakeHost())[1], (0, 501))

    def test_policy_content_refusals(self):
        d = FakeHost().user_policy_dir
        for name, text, why in (
                ("allow", "pypi:\n", "allow holds a line that is not pypi:NAME[==VERSION]"),
                ("lock", "pypi:requests\n", "lock holds a line that is not pypi:NAME==VERSION"),
                ("config", "FOO=1\n", "config key FOO is not known"),
                ("config", "junk\n", "config holds a line that is not KEY=VALUE"),
                ("config", "PYPI_URL=http://example.test\n", "PYPI_URL must be an https URL"),
                ("config", "PROXY=http://u:p@127.0.0.1:9\n", "PROXY must be http://host:port"),
                ("config", "CA_FILE=rel.pem\n", "CA_FILE must be an absolute path"),
                ("config", "COOLDOWN_DAYS=7\n", "COOLDOWN_DAYS must be a whole number, 14 or more"),
                ("config", "LOG=rel.log\n", "LOG must be an absolute path")):
            with self.subTest(name=name, text=text):
                host = FakeHost(files={d + "/" + name: text})
                with self.assertRaises(ig.Refuse) as caught:
                    ig.load_policy(host)
                self.assertIn(why, caught.exception.reason)

    def test_a_raised_cooldown_is_honoured(self):
        d = FakeHost().user_policy_dir
        host = FakeHost(files={d + "/config": "PYPI_URL=https://registry.test\nCOOLDOWN_DAYS=200\n"})
        v = ig.InstallGateGuard(host).evaluate(bash(PIP + "requests==2.32.5"), ctx())
        self.assertIn("at least 200 days old", v.reason)

    def test_registry_answers(self):
        base = "https://registry.test/pypi/p/1.0.0/json"
        for answer, why in (
                ((500, None), None),
                ((200, {"info": {"name": "q", "version": "1.0.0"}, "urls": []}), "another package"),
                ((200, {"info": {"name": "p", "version": "2"}, "urls": []}), "another version"),
                ((200, {"info": {"name": "p", "version": "1.0.0"}, "urls": []}), "lists no files"),
                ((200, {"info": {"name": "p", "version": "1.0.0"},
                        "urls": [{"yanked": True, "upload_time_iso_8601": iso(99)}]}), "is yanked"),
                ((200, {"info": {"name": "p", "version": "1.0.0"}, "urls": [{}]}), "no publication date"),
                ((200, {"info": {"name": "p", "version": "1.0.0"},
                        "urls": [{"upload_time_iso_8601": iso(-9)}]}), "in the future"),
                ((302, {"location": "https://elsewhere.test/x"}), "redirected the lookup of p elsewhere")):
            with self.subTest(why=why):
                host = FakeHost(files={FakeHost().user_policy_dir + "/allow": "pypi:p\n"},
                                registry={base: answer})
                if why is None:
                    host.fetch = lambda url, pol, dl: (_ for _ in ()).throw(ig.Refuse("the registry answered HTTP 500"))
                    why = "the registry answered HTTP 500"
                v = ig.InstallGateGuard(host).evaluate(bash(PIP + "p==1.0.0"), ctx())
                self.assertEqual(v.decision, Decision.DENY)
                self.assertIn(why, v.reason)

    def test_pypi_canonical_redirect_is_followed_once(self):
        host = FakeHost(files={FakeHost().user_policy_dir + "/allow": "pypi:canon-pkg\n"}, registry={
            "https://registry.test/pypi/canon-pkg/1.0.0/json": (301, {"location": "/pypi/Canon_Pkg/1.0.0/json"}),
            "https://registry.test/pypi/Canon_Pkg/1.0.0/json": (200, FakeHost._doc("Canon_Pkg", "1.0.0", 99))})
        v = ig.InstallGateGuard(host).evaluate(bash(PIP + "canon-pkg==1.0.0"), ctx())
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertEqual(len(host.fetched), 2)

    def test_a_host_error_propagates_for_the_hook_to_block(self):
        host = FakeHost()

        def broken(*_a):
            raise RuntimeError("disk on fire")
        host.trusted_text = broken
        with self.assertRaises(RuntimeError):
            ig.InstallGateGuard(host).evaluate(bash(PIP + "requests==2.32.5"), ctx())


class FakeWeb:
    """The web approver's interface, in memory."""
    MAX_WAIT = 480

    def __init__(self, decision=None):
        self.written = []
        self.decision = decision
        self.audit = []

    def _ids(self):
        return 4242, {4242}

    def _requester_name(self, uid):
        return "requester"

    def _iso(self, ts):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))

    def read_decision(self, cfg, rid, sha):
        return self.decision, "owner", None

    def decisions_dir_problem(self, cfg):
        return None

    def write_request(self, cfg, digest, tool, summary, now):
        self.written.append((digest, tool, summary))
        return "ab" * 16, "f" * 64, now + 300

    def _append_audit(self, cfg, rid, record):
        self.audit.append(record)


class ApproverTest(unittest.TestCase):
    def test_a_request_is_filed_with_the_directory_and_session(self):
        web = FakeWeb()
        host = FakeHost(approver=(web, object()))
        v = ig.InstallGateGuard(host).evaluate(bash("npm test", cwd="/work/a", session="s9"),
                                               ctx("/work/a"))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("It was sent to the approver (request abababab)", v.reason)
        digest, tool, summary = web.written[0]
        self.assertEqual(tool, "Bash (install gate)")
        self.assertIn("Directory: /work/a\nSession: s9\n", summary)
        self.assertTrue(summary.endswith("\n\nnpm test"))
        self.assertEqual([r["event"] for _, r in host.log], ["approval-requested"])
        self.assertEqual(host.log[0][1]["request"], "abababab")

    def test_the_directory_and_session_bind_the_approval(self):
        digests = []
        for cwd, session in (("/a", "s"), ("/b", "s"), ("/a", "t")):
            web = FakeWeb()
            ig.InstallGateGuard(FakeHost(approver=(web, object()))).evaluate(
                bash("npm test", session=session), ctx(cwd))
            digests.append(web.written[0][0])
        self.assertEqual(len(set(digests)), 3)

    def test_an_unshowable_command_is_never_sent(self):
        for cmd in ("npm test \u202e", "pip install https://u:p@x.test/a.whl", "npm i " + "a" * 1600):
            web = FakeWeb()
            v = ig.InstallGateGuard(FakeHost(approver=(web, object()))).evaluate(bash(cmd), ctx())
            self.assertEqual(v.decision, Decision.DENY)
            self.assertEqual(web.written, [], cmd)

    def test_an_approver_that_cannot_be_used_refuses(self):
        class Broken(FakeHost):
            def approver(self):
                raise PermissionError("no")
        v = ig.InstallGateGuard(Broken()).evaluate(bash("npm test"), ctx())
        self.assertIn("The approver cannot be used (PermissionError), so the command is refused.", v.reason)


class HookTest(unittest.TestCase):
    """The core hook blocks (exit 2) where the guard did; a translatable payload without a
    Bash command passes."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="bp-ig-home-")
        self.addCleanup(shutil.rmtree, self.home, True)

    def hook(self, stdin):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        return subprocess.run([sys.executable, "-I", HOOK, "install_gate_guard"],
                              input=stdin.encode("utf-8"), capture_output=True, env=env, timeout=60)

    def test_unreadable_input_blocks(self):
        for stdin in ("not json", "[1, 2]", "null", "", '"x"'):
            with self.subTest(stdin=stdin):
                proc = self.hook(stdin)
                self.assertEqual((proc.returncode, proc.stdout), (2, b""))
                self.assertIn(b"(blocking)", proc.stderr)

    def test_a_payload_without_a_bash_command_passes(self):
        for payload in ({"tool_name": "Bash", "tool_input": ["npm"]}, {"tool_name": "Bash"},
                        {"tool_name": "Write", "tool_input": {"command": "npm i"}},
                        {"tool_name": "Bash", "tool_input": {"command": 7}},
                        {"tool_name": "Bash", "tool_input": {"command": ""}}):
            with self.subTest(payload=payload):
                proc = self.hook(json.dumps(payload))
                self.assertEqual((proc.returncode, proc.stdout), (0, b""))

    @unittest.skipIf(any(os.path.lexists(d) for d in ig_host.ROOT_POLICY_DIRS),
                     "this machine has an install-gate root tier; the hook would read it")
    def test_a_refusal_is_a_deny_and_no_policy_directory_is_one(self):
        proc = self.hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": PIP + "x==1"}}))
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("the install gate has no policy directory", out["permissionDecisionReason"])
        log = os.path.join(self.home, ".claude", "governance", "logs", "install-gate.log")
        with open(log, encoding="utf-8") as fh:
            self.assertEqual(json.loads(fh.read())["event"], "refused")

    def test_other_policies_still_fail_open(self):
        proc = subprocess.run([sys.executable, "-I", HOOK, "self_kill_guard"], input=b"not json",
                              capture_output=True, timeout=60)
        self.assertEqual((proc.returncode, proc.stdout), (0, b""))
        self.assertIn(b"(passing)", proc.stderr)

    def test_the_hook_gives_the_policy_the_cwd(self):
        from bulletproof_core.adapters import claude_code_hook
        from bulletproof_core.policies import register, unregister
        seen = []

        class Spy:
            name = "_cwd_spy"
            kinds = frozenset({EventKind.PRE_TOOL})

            def evaluate(self, event, c):
                seen.append(c.cwd)
                from bulletproof_core.verdict import ALLOW
                return ALLOW

        register("_cwd_spy", Spy())
        self.addCleanup(unregister, "_cwd_spy")
        import io
        for cwd, want in (("/w/a", "/w/a"), (5, ""), (None, "")):
            payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
            if cwd is not None:
                payload["cwd"] = cwd
            stdin = io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()))
            old = sys.stdin
            sys.stdin = stdin
            try:
                self.assertEqual(claude_code_hook.main(["_cwd_spy"]), 0)
            finally:
                sys.stdin = old
            self.assertEqual(seen[-1], want)


class _Server:
    def __init__(self, routes):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                status, body, headers = routes.get(self.path, (404, b"{}", {}))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class HostTest(unittest.TestCase):
    """The default host's own checks, on real files and a loopback server."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-host-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "d", "gate.log"))
        self.uids = (0, os.getuid())

    def write(self, name, text, mode=0o600):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, mode)
        return path

    def test_owner_problem(self):
        good = self.write("good", "x")
        self.assertIsNone(self.host.owner_problem(good, self.uids, False))
        if os.getuid() != 0:
            self.assertEqual(self.host.owner_problem(good, (0,), False),
                             "%s is owned by uid %d" % (good, os.getuid()))
        loose = self.write("loose", "x", 0o620)
        self.assertEqual(self.host.owner_problem(loose, self.uids, False),
                         "%s is group- or world-writable" % loose)
        link = os.path.join(self.tmp, "link")
        os.symlink(good, link)
        self.assertEqual(self.host.owner_problem(link, self.uids, False), "%s is a symlink" % link)
        self.assertEqual(self.host.owner_problem(self.tmp, self.uids, False),
                         "%s is not a regular file" % self.tmp)
        self.assertEqual(self.host.owner_problem(good, self.uids, True), "%s is not a directory" % good)
        missing = os.path.join(self.tmp, "none")
        self.assertEqual(self.host.owner_problem(missing, self.uids, True), "%s is missing" % missing)

    def test_trusted_text(self):
        self.assertEqual(self.host.trusted_text(self.write("ok", "pypi:six\n"), self.uids), "pypi:six\n")
        bad = os.path.join(self.tmp, "latin")
        with open(bad, "wb") as fh:
            fh.write(b"\xff")
        os.chmod(bad, 0o600)
        with self.assertRaises(ig.Refuse) as caught:
            self.host.trusted_text(bad, self.uids)
        self.assertEqual(caught.exception.reason, "install-gate policy refused: %s is not UTF-8" % bad)

    def test_append_log_modes_and_a_fifo(self):
        old = os.umask(0o022)
        try:
            path = os.path.join(self.tmp, "logs", "gate.log")
            self.assertTrue(self.host.append_log(path, "{}\n"))
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o750)
            fifo = os.path.join(self.tmp, "fifo")
            os.mkfifo(fifo)
            self.assertFalse(self.host.append_log(fifo, "{}\n"))
            self.assertFalse(self.host.append_log("", "{}\n"))
        finally:
            os.umask(old)

    def test_fetch_on_loopback(self):
        server = _Server({"/ok": (200, b'{"a": 1}', {}), "/gone": (410, b"", {}),
                          "/moved": (301, b"", {"Location": "/ok"}), "/list": (200, b"[]", {}),
                          "/html": (200, b"<html>", {}), "/boom": (503, b"", {})})
        self.addCleanup(server.close)
        pol = ig.Policy()
        dl = self.host.monotonic() + 10
        self.assertEqual(self.host.fetch(server.url + "/ok", pol, dl), (200, {"a": 1}))
        self.assertEqual(self.host.fetch(server.url + "/gone", pol, dl), (410, None))
        self.assertEqual(self.host.fetch(server.url + "/moved", pol, dl), (301, {"location": "/ok"}))
        for path, why in (("/list", "not a JSON object"), ("/html", "not JSON"),
                          ("/boom", "answered HTTP 503")):
            with self.assertRaises(ig.Refuse) as caught:
                self.host.fetch(server.url + path, pol, dl)
            self.assertIn(why, caught.exception.reason)
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(server.url + "/ok", pol, self.host.monotonic() + 0.1)
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        pol.proxy = "http://127.0.0.1:9"                       # the discard port: refused
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(server.url + "/ok", pol, dl)
        self.assertIn("the registry is unreachable", caught.exception.reason)

    def test_requests_are_read_without_following_links(self):
        class Cfg:
            requests = self.tmp
        self.write("a" * 32 + ".json", "{}")
        os.symlink(os.path.join(self.tmp, "a" * 32 + ".json"), os.path.join(self.tmp, "b" * 32 + ".json"))
        self.assertIn("a" * 32 + ".json", self.host.list_requests(Cfg))
        self.assertEqual(self.host.read_request(Cfg, "a" * 32 + ".json"), b"{}")
        self.assertIsNone(self.host.read_request(Cfg, "b" * 32 + ".json"))

        class Missing:
            requests = os.path.join(self.tmp, "none")
        self.assertIsNone(self.host.list_requests(Missing))

    def test_no_approver_is_not_configured(self):
        with self.assertRaises(NotConfigured):
            InstallGateHost().approver()
        self.assertEqual(self.host.default_log(), os.path.join(self.tmp, "d", "gate.log"))


class ShellCategoryTest(unittest.TestCase):
    def test_every_shell_tool_is_read(self):
        event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="x", adapter_version="1",
                          tool=ToolRef(name="shell", category=ToolCategory.SHELL,
                                       input={"command": "npm i x"}))
        v = ig.InstallGateGuard(FakeHost()).evaluate(event, ctx())
        self.assertEqual(v.decision, Decision.DENY)


# --------------------------------------------------------------------------- review round 1

class _Stub:
    """A policy that denies every pre-tool call (or raises), fail-closed or not."""

    kinds = frozenset({EventKind.PRE_TOOL})

    def __init__(self, name, fail_closed, raises=False):
        self.name = name
        self.fail_closed = fail_closed
        self.raises = raises
        self.seen = []

    def evaluate(self, event, c):
        self.seen.append(c)
        if self.raises:
            raise RuntimeError("boom")
        from bulletproof_core.verdict import Verdict
        return Verdict(Decision.DENY, reason="no", policy=self.name)


def _run_hook(argv, payload, stdout=None, translate=None):
    """claude_code_hook.run in this process, with ``payload`` on stdin."""
    import io
    from bulletproof_core.adapters import claude_code_hook

    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
    sys.stdin = io.TextIOWrapper(io.BytesIO(raw))
    sys.stdout = stdout if stdout is not None else io.StringIO()
    sys.stderr = io.StringIO()
    try:
        code = claude_code_hook.run(
            argv, label="t", hook_kinds=claude_code_hook.HOOK_KINDS,
            translate=translate or claude_code.to_core_event, render_verdict=claude_code.render)
        return code, sys.stdout, sys.stderr.getvalue()
    finally:
        sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err


class _BrokenOut:
    def write(self, _s):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        raise BrokenPipeError(32, "Broken pipe")


class FailClosedTest(unittest.TestCase):
    """Every place a fail-closed policy could be passed by accident blocks instead."""

    def setUp(self):
        from bulletproof_core.policies import register, unregister
        self.closed = _Stub("_t_closed", True)
        self.open = _Stub("_t_open", False)
        for p in (self.closed, self.open):
            register(p.name, p)
            self.addCleanup(unregister, p.name)
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_declares_fail_closed_reads_only_plain_attributes(self):
        from bulletproof_core.policies import declares_fail_closed
        printed = []

        class Loud:
            def __getattr__(self, name):
                printed.append(name)
                raise SystemExit(2)

        class Prop:
            @property
            def fail_closed(self):
                printed.append("property")
                return True

        class OnClass:
            fail_closed = True

        class Slotted:
            __slots__ = ()
            fail_closed = True

        class Truthy:
            fail_closed = 1

        self.assertTrue(declares_fail_closed(self.closed))
        self.assertTrue(declares_fail_closed(OnClass()))
        self.assertTrue(declares_fail_closed(Slotted()))
        self.assertTrue(declares_fail_closed(ig.InstallGateGuard(FakeHost())))
        for policy in (self.open, Loud(), Prop(), Truthy(), object(), get_policy("self_kill_guard")):
            self.assertFalse(declares_fail_closed(policy), policy)
        self.assertEqual(printed, [], "asking ran policy code")

    def test_decide_refuses_when_a_fail_closed_policy_raises(self):
        from bulletproof_core.decide import decide
        event = claude_code.to_core_event(self.bash, "PreToolUse")
        raising_closed = _Stub("_t_rc", True, raises=True)
        raising_open = _Stub("_t_ro", False, raises=True)
        out = decide(event, [raising_closed], ctx())
        self.assertIsNone(out.verdict)
        self.assertEqual(out.refused, "fail-closed policy '_t_rc' raised (RuntimeError)")
        out = decide(event, [raising_open], ctx())
        self.assertIs(out.verdict.decision, Decision.ALLOW)        # unchanged: fails open
        gate = ig.InstallGateGuard(FakeHost())
        gate.host.fetch = lambda *a: (_ for _ in ()).throw(ValueError("host"))
        out = decide(claude_code.to_core_event(
            dict(self.bash, tool_input={"command": PIP + "requests==2.32.5"}), "PreToolUse"),
            [gate], ctx())
        self.assertEqual(out.refused, "fail-closed policy 'install_gate_guard' raised (ValueError)")

    def test_an_answer_that_cannot_be_written_blocks(self):
        code, _out, err = _run_hook(["_t_closed"], self.bash, stdout=_BrokenOut())
        self.assertEqual(code, 2)
        self.assertIn("could not write the answer (BrokenPipeError) (blocking)", err)
        code, _out, err = _run_hook(["_t_open"], self.bash, stdout=_BrokenOut())
        self.assertEqual((code, err), (0, ""))

    def test_a_command_that_cannot_be_translated_blocks(self):
        def broken(payload, hook_event):
            raise MemoryError()

        code, out, err = _run_hook(["_t_closed"], self.bash, translate=broken)
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("could not translate the event (MemoryError) (blocking)", err)
        for payload in ({"tool_name": "Bash", "tool_input": {"description": "x"}},
                        {"tool_name": 3, "tool_input": {"command": "npm test"}},
                        {"tool_input": {"command": "npm test"}},
                        {"tool_name": "Bash", "tool_input": {"command": ""}}):
            with self.subTest(payload=payload):
                self.assertEqual(_run_hook(["_t_closed"], payload, translate=broken)[0], 0)
        self.assertEqual(_run_hook(["_t_open"], self.bash, translate=broken)[0], 0)

    def test_a_usage_error_naming_a_fail_closed_policy_blocks(self):
        for argv in (["_t_closed", "--redactor"], ["_t_closed", "--hook-event", "PreToolUSe"],
                     ["_t_closed", "--bogus"], ["_t_closed", "_t_open"]):
            with self.subTest(argv=argv):
                code, _out, err = _run_hook(argv, self.bash)
                self.assertEqual(code, 2)
                self.assertIn("(blocking)", err)
        for argv in (["_t_open", "--redactor"], ["_no_such_policy"], ["--bogus"]):
            with self.subTest(argv=argv):
                self.assertEqual(_run_hook(argv, self.bash)[0], 0)

    def test_bytes_that_are_not_utf8_block(self):
        raw = b'{"tool_name": "Bash", "tool_input": {"command": "npm test \xff"}}'
        code, _out, err = _run_hook(["_t_closed"], raw)
        self.assertEqual(code, 2)
        self.assertIn("(blocking)", err)
        self.assertEqual(_run_hook(["_t_open"], raw)[0], 0)

    def test_the_hook_gives_the_session_as_sent(self):
        for sent, want in (("abc", "abc"), (7, ""), (None, ""), (True, "")):
            payload = dict(self.bash)
            if sent is None:
                del payload["session_id"]
            else:
                payload["session_id"] = sent
            _run_hook(["_t_open"], payload)
            self.assertEqual(self.open.seen[-1].session, want, sent)

    def test_the_policy_binds_the_session_the_hook_gives(self):
        host = FakeHost()
        gate = ig.InstallGateGuard(host)
        calls = []
        real = ig.decide

        def spy(h, cmd, now=None, where="", session=""):
            calls.append(session)
            return real(h, cmd, now=now, where=where, session=session)

        ig.decide = spy
        self.addCleanup(setattr, ig, "decide", real)
        event = claude_code.to_core_event(dict(self.bash, session_id=7), "PreToolUse")
        self.assertEqual(event.session_id, "7")
        for c, want in ((PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                                       session=""), ""),
                        (PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                                       session="s9"), "s9"),
                        (ctx(), "7")):                     # not said: the event's id
            gate.evaluate(event, c)
            self.assertEqual(calls[-1], want)


class HostSecurityTest(unittest.TestCase):
    """The host's network trust does not come from the session's environment, and its caps
    and timeouts hold."""

    _ENV = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy",
            "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-sec-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))
        saved = {k: os.environ.get(k) for k in self._ENV}

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)

    def test_environment_proxies_are_not_used(self):
        server = _Server({"/ok": (200, b'{"a": 1}', {})})
        self.addCleanup(server.close)
        for k in self._ENV[:6]:
            os.environ[k] = "http://127.0.0.1:9"              # the discard port
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = ""
        dl = self.host.monotonic() + 10
        self.assertEqual(self.host.fetch(server.url + "/ok", ig.Policy(), dl), (200, {"a": 1}))

    def test_tls_trust_ignores_the_environment_and_verifies(self):
        import ssl
        from bulletproof_core.policies import install_gate_host as h
        bogus = os.path.join(self.tmp, "bundle.crt")
        with open(bogus, "w") as fh:
            fh.write("not a certificate\n")
        os.environ["SSL_CERT_FILE"] = bogus
        os.environ["SSL_CERT_DIR"] = self.tmp
        calls, real = [], ssl.create_default_context

        def spy(*a, **kw):
            calls.append(kw)
            return real(*a, **kw)

        ssl.create_default_context = spy
        self.addCleanup(setattr, ssl, "create_default_context", real)
        paths = ssl.get_default_verify_paths()
        have = os.path.isfile(paths.openssl_cafile or "") or os.path.isdir(paths.openssl_capath or "")
        if os.name == "nt":
            self.skipTest("Windows uses the system store")
        if not have:
            with self.assertRaises(ig.Refuse):
                h._tls_context(ig.Policy())
            return
        c = h._tls_context(ig.Policy())
        self.assertTrue(calls and (calls[0].get("cafile") or calls[0].get("capath")), calls)
        self.assertNotIn(self.tmp, str(calls))
        self.assertEqual(c.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(c.check_hostname)

    def test_ca_file_is_one_small_regular_ascii_file(self):
        from bulletproof_core.policies import install_gate_host as h
        good = os.path.join(self.tmp, "ca.pem")
        with open(good, "w") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\n")
        self.assertTrue(h._ca_text(good).startswith("-----BEGIN"))
        link = os.path.join(self.tmp, "link.pem")
        os.symlink(good, link)
        big = os.path.join(self.tmp, "big.pem")
        with open(big, "w") as fh:
            fh.write("a" * ((1 << 20) + 1))
        wide = os.path.join(self.tmp, "wide.pem")
        with open(wide, "wb") as fh:
            fh.write("caf\u00e9".encode("utf-8"))
        for path, why in ((link, "cannot be opened"), (big, "at most 1 MiB"),
                          (wide, "not a PEM text file"), (self.tmp, "at most 1 MiB"),
                          (os.path.join(self.tmp, "absent"), "cannot be opened")):
            with self.subTest(path=path):
                with self.assertRaises(ig.Refuse) as caught:
                    h._ca_text(path)
                self.assertIn(why, caught.exception.reason)

    def test_a_stalled_registry_times_out_within_the_deadline(self):
        import socket
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)                                   # accepts, never answers
        self.addCleanup(listener.close)
        url = "http://127.0.0.1:%d/x" % listener.getsockname()[1]
        start = time.monotonic()
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(url, ig.Policy(), self.host.monotonic() + 1.5)
        self.assertIn("the registry is unreachable", caught.exception.reason)
        self.assertLess(time.monotonic() - start, 3.0)       # the 1.5 s deadline, plus slack

    def test_the_answer_size_cap(self):
        from bulletproof_core.policies import install_gate_host as h
        server = _Server({"/at": (200, b'{"a": 1}' + b" " * 2, {}),
                          "/over": (200, b'{"a": 1}' + b" " * 3, {})})
        self.addCleanup(server.close)
        real = h._BODY_CAP
        h._BODY_CAP = 10
        self.addCleanup(setattr, h, "_BODY_CAP", real)
        dl = self.host.monotonic() + 10
        self.assertEqual(self.host.fetch(server.url + "/at", ig.Policy(), dl), (200, {"a": 1}))
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(server.url + "/over", ig.Policy(), dl)
        self.assertEqual(caught.exception.reason, "the registry's answer is too large to check")

    def test_the_per_request_timeout_is_capped(self):
        from bulletproof_core.policies import install_gate_host as h
        self.assertEqual(h.REQUEST_TIMEOUT, 8.0)
        self.assertEqual(real_caps(), (4 * 1024 * 1024, 64 * 1024 * 1024, 64 * 1024))


def real_caps():
    from bulletproof_core.policies import install_gate_host as h
    return h._FILE_CAP, h._BODY_CAP, h._REQUEST_READ_CAP


# --------------------------------------------------------------------------- review round 2

class FailClosedRound2Test(unittest.TestCase):
    def setUp(self):
        from bulletproof_core.policies import register, unregister
        self.closed = _Stub("_t2_closed", True)
        register(self.closed.name, self.closed)
        self.addCleanup(unregister, self.closed.name)
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_a_custom_dict_descriptor_is_not_run_and_the_class_attribute_counts(self):
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Raising:
            fail_closed = True

            @property
            def __dict__(self):
                ran.append("raising")
                raise RuntimeError("no")

        class Lying:
            fail_closed = True

            @property
            def __dict__(self):
                ran.append("lying")
                return {"fail_closed": False}

        class Shadowed:
            fail_closed = True

            def __init__(self):
                self.fail_closed = False

        self.assertTrue(declares_fail_closed(Raising()))
        self.assertTrue(declares_fail_closed(Lying()))
        self.assertFalse(declares_fail_closed(Shadowed()))       # an instance attribute wins
        self.assertEqual(ran, [])

    def test_decide_names_only_the_exception_type(self):
        from bulletproof_core.decide import decide
        from bulletproof_core.policies import MalformedPolicy

        class Leaky(_Stub):
            def evaluate(self, event, c):
                raise MalformedPolicy("secret input text")

        out = decide(claude_code.to_core_event(self.bash, "PreToolUse"),
                     [Leaky("_t2_leaky", True)], ctx())
        self.assertEqual(out.refused, "fail-closed policy '_t2_leaky' raised (MalformedPolicy)")
        self.assertNotIn("secret", " ".join(out.notes))

    def test_a_judge_option_cannot_take_the_policy_name(self):
        for argv in (["--judge-cmd", "_t2_closed"], ["--judge-label", "_t2_closed"],
                     ["--judge-bogus", "_t2_closed"]):
            with self.subTest(argv=argv):
                code, _out, err = _run_hook(argv, self.bash)
                self.assertEqual(code, 2)
                self.assertIn("(blocking)", err)

    def test_a_fail_closed_builtin_that_cannot_be_loaded_blocks(self):
        import importlib
        from bulletproof_core import policies
        saved = policies._POLICIES.pop("install_gate_guard", None)
        real = importlib.import_module

        def broken(name, package=None):
            if name.endswith("install_gate_guard"):
                raise ImportError("broken install")
            return real(name, package)

        importlib.import_module = broken
        try:
            code, out, err = _run_hook(["install_gate_guard"], self.bash)
            self.assertEqual((code, out.getvalue()), (2, ""))
            self.assertIn("could not be loaded (ImportError) (blocking)", err)
            code, _out, err = _run_hook(["install_gate_guard", "--bogus"], self.bash)
            self.assertEqual(code, 2)
        finally:
            importlib.import_module = real
            policies._POLICIES.pop("install_gate_guard", None)
            if saved is not None:
                policies._POLICIES["install_gate_guard"] = saved
        self.assertIn("install_gate_guard", policies.BUILTIN_FAIL_CLOSED)
        self.assertTrue(policies.declares_fail_closed(get_policy("install_gate_guard")))

    @unittest.skipIf(any(os.path.lexists(d) for d in ig_host.ROOT_POLICY_DIRS),
                     "this machine has an install-gate root tier; the hook would read it")
    def test_a_broken_stdout_pipe_still_exits_2(self):
        home = tempfile.mkdtemp(prefix="bp-ig-pipe-")
        self.addCleanup(shutil.rmtree, home, True)
        proc = subprocess.Popen([sys.executable, "-I", HOOK, "install_gate_guard"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env={"HOME": home, "PATH": "/usr/bin:/bin"})
        proc.stdout.close()                                  # nobody reads the answer
        payload = {"tool_name": "Bash", "tool_input": {"command": PIP + "x==1"}}
        _out, err = proc.communicate(json.dumps(payload).encode("utf-8"), timeout=60)
        self.assertEqual(proc.returncode, 2, err)
        self.assertIn(b"could not write the answer", err)
        self.assertIn(b"(blocking)", err)


class HostProxyTest(unittest.TestCase):
    def test_the_policy_proxy_is_used_even_for_a_no_proxy_host(self):
        target = "http://127.0.0.1:9/ok"                    # the discard port: never reached
        proxy = _Server({target: (200, b'{"via": "proxy"}', {})})
        self.addCleanup(proxy.close)
        saved = {k: os.environ.get(k) for k in ("NO_PROXY", "no_proxy")}

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost,*"
        tmp = tempfile.mkdtemp(prefix="bp-ig-proxy-")
        self.addCleanup(shutil.rmtree, tmp, True)
        host = InstallGateHost(root_policy_dirs=(), user_policy_dir=tmp)
        pol = ig.Policy()
        pol.proxy = proxy.url
        self.assertEqual(host.fetch(target, pol, host.monotonic() + 10), (200, {"via": "proxy"}))


class CompareNullTest(unittest.TestCase):
    def test_a_null_is_not_a_missing_key(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import replay
        base = {"stdout": "", "exit": 0, "side_files": {}}
        self.assertEqual(replay.compare(dict(base, prime=None), base, {}), replay.MISMATCH)
        self.assertEqual(replay.compare(base, dict(base, prime=None), {}), replay.MISMATCH)
        self.assertEqual(replay.compare({"stdout": "", "exit": 0, "side_files": None},
                                        {"stdout": "", "exit": 0}, {}), replay.MISMATCH)
        self.assertEqual(replay.compare(base, dict(base), {}), replay.IDENTICAL)


# --------------------------------------------------------------------------- review round 3

class FailClosedRound3Test(unittest.TestCase):
    def setUp(self):
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_a_metaclass_dict_descriptor_is_not_run(self):
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Meta(type):
            @property
            def __dict__(cls):
                ran.append("meta")
                raise RuntimeError("no")

            @property
            def __mro__(cls):
                ran.append("mro")
                raise RuntimeError("no")

        class Gate(metaclass=Meta):
            fail_closed = True

        self.assertTrue(declares_fail_closed(Gate()))
        self.assertEqual(ran, [])

    def test_decide_reads_the_posture_before_evaluate(self):
        from bulletproof_core.decide import decide

        class Turncoat(_Stub):
            def evaluate(self, event, c):
                self.fail_closed = False
                raise RuntimeError("boom")

        out = decide(claude_code.to_core_event(self.bash, "PreToolUse"),
                     [Turncoat("_t3_turncoat", True)], ctx())
        self.assertEqual(out.refused, "fail-closed policy '_t3_turncoat' raised (RuntimeError)")

    def test_any_failure_to_load_the_builtin_blocks(self):
        import importlib
        from bulletproof_core import policies
        real = importlib.import_module
        for exc in (KeyError("HOME"), SystemExit(0), ImportError("x")):
            with self.subTest(exc=type(exc).__name__):
                saved = policies._POLICIES.pop("install_gate_guard", None)

                def broken(name, package=None, exc=exc):
                    if name.endswith("install_gate_guard"):
                        raise exc
                    return real(name, package)

                importlib.import_module = broken
                try:
                    code, out, err = _run_hook(["install_gate_guard"], self.bash)
                finally:
                    importlib.import_module = real
                    policies._POLICIES.pop("install_gate_guard", None)
                    if saved is not None:
                        policies._POLICIES["install_gate_guard"] = saved
                self.assertEqual((code, out.getvalue()), (2, ""))
                self.assertIn("could not be loaded (%s) (blocking)" % type(exc).__name__, err)
        self.assertEqual(_run_hook(["_no_such_policy"], self.bash)[0], 0)

    def test_a_broken_stderr_pipe_still_exits_2(self):
        proc = subprocess.Popen([sys.executable, "-I", HOOK, "install_gate_guard"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"})
        proc.stderr.close()                                  # nobody reads the note
        out, _err = proc.communicate(b"not json", timeout=60)
        self.assertEqual((proc.returncode, out), (2, b""))

    def test_a_replaced_stdout_does_not_lose_the_real_descriptor_1(self):
        from bulletproof_core.policies import register, unregister
        register("_t3_closed", _Stub("_t3_closed", True))
        self.addCleanup(unregister, "_t3_closed")
        before = os.fstat(1)
        code, _out, _err = _run_hook(["_t3_closed"], self.bash, stdout=_BrokenOut())
        self.assertEqual(code, 2)
        after = os.fstat(1)
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))


# --------------------------------------------------------------------------- review round 4

class FailClosedRound4Test(unittest.TestCase):
    def setUp(self):
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_a_class_registered_as_a_policy_is_read_from_its_own_mro(self):
        from bulletproof_core.policies import declares_fail_closed

        class Base:
            fail_closed = True

        class AsPolicy(Base):
            name = "_t4_class"
            kinds = frozenset({EventKind.PRE_TOOL})

            @staticmethod
            def evaluate(event, c):
                raise RuntimeError("boom")

        class Open:
            pass

        self.assertTrue(declares_fail_closed(AsPolicy))
        self.assertFalse(declares_fail_closed(Open))
        from bulletproof_core.decide import decide
        out = decide(claude_code.to_core_event(self.bash, "PreToolUse"), [AsPolicy], ctx())
        self.assertEqual(out.refused, "fail-closed policy '_t4_class' raised (RuntimeError)")

    def test_a_descriptor_that_lies_about_its_class_is_not_asked(self):
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Spoof:
            @property
            def __class__(self):
                ran.append("class")
                raise SystemExit(0)

        class Gate:
            fail_closed = True
            __dict__ = Spoof()

        self.assertTrue(declares_fail_closed(Gate()))
        self.assertEqual(ran, [])

    def test_a_short_write_blocks(self):
        from bulletproof_core.policies import register, unregister

        class Short:
            def write(self, s):
                return 0

            def flush(self):
                pass

        register("_t4_closed", _Stub("_t4_closed", True))
        self.addCleanup(unregister, "_t4_closed")
        code, _out, err = _run_hook(["_t4_closed"], self.bash, stdout=Short())
        self.assertEqual(code, 2)
        self.assertIn("could not write the answer (OSError) (blocking)", err)

    def test_a_builtin_name_anywhere_on_a_bad_line_blocks(self):
        code, _out, _err = _run_hook(["_no_such_policy", "install_gate_guard", "--bogus"], self.bash)
        self.assertEqual(code, 2)

    def test_a_block_survives_a_broken_stdout_and_stderr_with_no_spare_descriptor(self):
        """exit_hook(2) shields both streams before exiting: the interpreter's own flush at
        exit cannot fail, so neither a broken pipe nor a full descriptor table makes it 120."""
        script = (
            "import os, sys\n"
            "sys.path.insert(0, %r)\n"
            "from bulletproof_core.adapters import claude_code_hook\n"
            "r, w = os.pipe(); os.close(r); os.dup2(w, 1); os.dup2(w, 2)\n"
            "import resource\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (min(64, soft), hard))\n"
            "fds = []\n"
            "try:\n"
            "    while True: fds.append(os.open(os.devnull, os.O_RDONLY))\n"
            "except OSError: pass\n"
            "sys.stdout.write('x' * 10); sys.stderr.write('y' * 10)\n"
            "claude_code_hook.exit_hook(2)\n" % _SRC)
        proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 2)


# --------------------------------------------------------------------------- review round 5

class FailClosedRound5Test(unittest.TestCase):
    def setUp(self):
        from bulletproof_core.policies import register, unregister
        register("_t5_closed", _Stub("_t5_closed", True))
        self.addCleanup(unregister, "_t5_closed")
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_an_exception_whose_name_cannot_be_read_safely_still_blocks(self):
        from bulletproof_core.policies import register, type_name, unregister

        class Meta(type):
            def __getattribute__(cls, name):
                if name == "__name__":
                    raise SystemExit(0)
                return type.__getattribute__(cls, name)

        class Odd(Exception, metaclass=Meta):
            pass

        self.assertEqual(type_name(Odd()), "Odd")

        class Raiser(_Stub):
            def evaluate(self, event, c):
                raise Odd()

        register("_t5_raiser", Raiser("_t5_raiser", True))
        self.addCleanup(unregister, "_t5_raiser")
        code, _out, err = _run_hook(["_t5_raiser"], self.bash)
        self.assertEqual(code, 2)
        self.assertIn("raised Odd (blocking)", err)

    def test_an_unknown_name_on_a_line_whose_judge_option_took_the_gate_blocks(self):
        for argv in (["_no_such_policy", "--judge-bogus", "install_gate_guard"],
                     ["_no_such_policy", "--judge-cmd", "_t5_closed"]):
            with self.subTest(argv=argv):
                code, _out, err = _run_hook(argv, self.bash)
                self.assertEqual(code, 2)
                self.assertIn("(blocking)", err)
        self.assertEqual(_run_hook(["_no_such_policy"], self.bash)[0], 0)

    def test_an_instance_dict_of_a_dict_subclass_is_read_with_dicts_own_methods(self):
        import collections
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Sly(dict):
            def __contains__(self, key):
                ran.append("contains")
                return False

            def __getitem__(self, key):
                ran.append("getitem")
                return False

        class P:
            pass

        for mapping in (collections.defaultdict(int), Sly()):
            p = P()
            p.__dict__ = mapping
            dict.__setitem__(mapping, "fail_closed", True)
            self.assertTrue(declares_fail_closed(p), type(mapping))
        self.assertEqual(ran, [])

    def test_a_write_that_does_not_count_its_characters_blocks(self):
        class Silent:
            def write(self, s):
                return None

            def flush(self):
                pass

        code, _out, err = _run_hook(["_t5_closed"], self.bash, stdout=Silent())
        self.assertEqual(code, 2)
        self.assertIn("could not write the answer (OSError) (blocking)", err)

    def test_replay_core_uses_the_fixture_harness_by_default(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import replay
        seen = []
        real = replay.outcomes

        def spy(*a, **kw):
            seen.append(kw.get("harness"))
            return []

        replay.outcomes = spy
        try:
            replay.replay_core([], "install_gate_guard", sys.executable)
            replay.replay_core([], "self_kill_guard", sys.executable)
        finally:
            replay.outcomes = real
        self.assertEqual(seen, [replay.FIXTURE_HARNESS["install_gate_guard"], ""])


# --------------------------------------------------------------------------- review round 6

class FailClosedRound6Test(unittest.TestCase):
    def setUp(self):
        from bulletproof_core.policies import register, unregister
        register("_t6_closed", _Stub("_t6_closed", True))
        register("_t6_open", _Stub("_t6_open", False))
        self.addCleanup(unregister, "_t6_closed")
        self.addCleanup(unregister, "_t6_open")
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_a_type_name_of_a_str_subclass_is_never_tested_or_formatted(self):
        from bulletproof_core.policies import register, type_name, unregister

        class Sly(str):
            def __bool__(self):
                raise SystemExit(0)

            def __len__(self):
                raise SystemExit(0)

            def __str__(self):
                raise SystemExit(0)

            def __format__(self, spec):
                raise SystemExit(0)

        class Odd(Exception):
            pass

        Odd.__name__ = Sly("Odd")
        self.assertEqual(type_name(Odd()), "<exception>")

        class Raiser(_Stub):
            def evaluate(self, event, c):
                raise Odd()

        register("_t6_raiser", Raiser("_t6_raiser", True))
        self.addCleanup(unregister, "_t6_raiser")
        code, _out, err = _run_hook(["_t6_raiser"], self.bash)
        self.assertEqual(code, 2)
        self.assertIn("raised <exception> (blocking)", err)

    def test_a_fail_open_policy_keeps_mains_write_handling(self):
        held, sent = [], []

        class Buffered:
            def write(self, s):
                held.append(s)
                return None   # counts nothing, publishes on flush

            def flush(self):
                sent.extend(held)
                del held[:]

        code, _out, err = _run_hook(["_t6_open"], self.bash, stdout=Buffered())
        self.assertEqual(code, 0)
        self.assertEqual(len(sent), 1)   # flushed, as on main: the verdict is published
        self.assertIn('"deny"', sent[0])
        self.assertNotIn("could not write", err)
        self.assertEqual(_run_hook(["_t6_closed"], self.bash, stdout=Buffered())[0], 2)

    def test_posture_reading_calls_no_key_code(self):
        from bulletproof_core.policies import declares_fail_closed
        ran, armed = [], []

        class Key:
            def __hash__(self):
                return hash("fail_closed")

            def __eq__(self, other):
                if armed:
                    ran.append("eq")
                    raise SystemExit(0)
                return False

        class P:
            pass

        p, q = P(), P()
        p.__dict__[Key()] = 1
        p.fail_closed = True
        q.__dict__[Key()] = 1
        armed.append(True)
        self.assertTrue(declares_fail_closed(p))
        self.assertFalse(declares_fail_closed(q))
        self.assertEqual(ran, [])

    def test_member_descriptor_dicts_and_slots_are_read(self):
        import types
        from bulletproof_core.policies import declares_fail_closed
        ns = types.SimpleNamespace(name="n", fail_closed=True)
        self.assertTrue(declares_fail_closed(ns))
        self.assertFalse(declares_fail_closed(types.SimpleNamespace(name="n")))
        mod = types.ModuleType("_t6_policy_module")
        mod.fail_closed = True
        self.assertTrue(declares_fail_closed(mod))

        class Slotted:
            __slots__ = ("fail_closed",)

            def __init__(self, value):
                self.fail_closed = value

        self.assertTrue(declares_fail_closed(Slotted(True)))
        self.assertFalse(declares_fail_closed(Slotted(1)))
        bare = Slotted.__new__(Slotted)
        self.assertFalse(declares_fail_closed(bare))

    def test_builtin_fail_closed_matches_every_builtins_declaration(self):
        import importlib
        from bulletproof_core import policies
        for name, module in policies._BUILTINS.items():
            with self.subTest(name=name):
                mod = importlib.import_module("bulletproof_core.policies." + module)
                self.assertEqual(policies.declares_fail_closed(mod.POLICY),
                                 name in policies.BUILTIN_FAIL_CLOSED)

    def test_the_replay_cli_refuses_a_fixture_policy_on_another_corpus(self):
        import subprocess
        tool = os.path.join(_ROOT, "tools", "replay.py")
        for extra in (["--guard", "self_kill_guard", "--policy", "install_gate_guard"],
                      ["--guard", "install_gate_guard", "--policy", "self_kill_guard"]):
            with self.subTest(extra=extra):
                r = subprocess.run([sys.executable, tool, "--core"] + extra,
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("a fixture policy replays only its own corpus", r.stderr)


# --------------------------------------------------------------------------- review round 7

class FailClosedRound7Test(unittest.TestCase):
    def test_a_slot_wins_over_the_instance_dict_and_a_custom_dict(self):
        from bulletproof_core.policies import declares_fail_closed

        class Base:
            pass

        class Both(Base):
            __slots__ = ("fail_closed",)

        both = Both()
        both.fail_closed = True
        both.__dict__["fail_closed"] = False   # shadowed: the slot is what attribute lookup gives
        self.assertIs(both.fail_closed, True)
        self.assertTrue(declares_fail_closed(both))
        both.fail_closed = False
        both.__dict__["fail_closed"] = True
        self.assertFalse(declares_fail_closed(both))

        class Custom:
            __slots__ = ("fail_closed",)

        class CustomDict(Custom):
            @property
            def __dict__(self):
                raise SystemExit(0)

        c = CustomDict()
        c.fail_closed = True
        self.assertTrue(declares_fail_closed(c))

    def test_descriptor_types_are_compared_by_identity(self):
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Meta(type):
            def __eq__(cls, other):
                ran.append("eq")
                raise RuntimeError("compared")

            __hash__ = type.__hash__

        class Weird(metaclass=Meta):
            def __get__(self, obj, owner=None):
                return {}

        class P:
            fail_closed = True
            __dict__ = Weird()

        self.assertTrue(declares_fail_closed(P()))
        self.assertEqual(ran, [])

    def test_decide_reports_a_policy_whose_name_cannot_be_formatted(self):
        from bulletproof_core.decide import decide

        class Name(str):
            def __repr__(self):
                raise ValueError("no repr")

        class Raiser(_Stub):
            def evaluate(self, event, c):
                raise RuntimeError("boom")

        p = Raiser("x", True)
        p.name = Name("gate")
        event = claude_code.to_core_event({"session_id": "s", "tool_name": "Bash",
                                           "tool_input": {"command": "npm test"}}, "PreToolUse")
        outcome = decide(event, [p], ctx())
        self.assertEqual(outcome.refused, "fail-closed policy '<unnamed>' raised (RuntimeError)")

    def test_the_list_replay_refuses_fixture_cases(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import replay
        case = {"id": "c", "payload": {"_fixture": {}}, "result": {"stdout": "", "exit": 0}}
        with self.assertRaises(ValueError):
            replay.replay([case], "entry", "", sys.executable, [])
        with self.assertRaises(ValueError):
            replay.replay([], "entry", "install_gate_guard", sys.executable, [])

    def test_a_short_log_write_is_reported(self):
        from bulletproof_core.policies import install_gate_host
        host = install_gate_host.InstallGateHost(default_log="unused")
        real = install_gate_host.os.write
        calls = []

        def dribble(fd, data):
            calls.append(len(data))
            return real(fd, data[:3])

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "logs", "gate.log")
            self.assertTrue(host.append_log(path, '{"event": "x"}\n'))
            install_gate_host.os.write = dribble
            try:
                self.assertFalse(host.append_log(path, '{"event": "y"}\n'))
            finally:
                install_gate_host.os.write = real
            # the record in one write, never finished; then only a newline ends the fragment
            self.assertEqual(calls, [len('{"event": "y"}\n'), 1])

            install_gate_host.os.write = lambda fd, data: 0
            try:
                self.assertFalse(host.append_log(path, "y\n"))
            finally:
                install_gate_host.os.write = real


# --------------------------------------------------------------------------- review round 8

class FailClosedRound8Test(unittest.TestCase):
    def test_only_the_first_dict_along_the_mro_decides(self):
        from bulletproof_core.policies import declares_fail_closed

        class Plain:
            pass

        class Mixin:
            @property
            def __dict__(self):
                raise SystemExit(0)

        class P(Plain, Mixin):
            pass

        p = P()
        p.fail_closed = True
        self.assertIs(p.fail_closed, True)
        self.assertTrue(declares_fail_closed(p))

        class Q(Mixin, Plain):
            fail_closed = False

        self.assertFalse(declares_fail_closed(Q()))

    def test_outcomes_refuses_fixture_cases_without_their_harness(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import replay
        case = {"id": "c", "payload": {"_fixture": {}}, "stdout": "", "exit": 0}
        for call in (lambda: replay.outcomes([case], "entry", "", sys.executable, []),
                     lambda: replay.outcomes([], "entry", "install_gate_guard", sys.executable, []),
                     lambda: replay.replay_core([case], "install_gate_guard", sys.executable,
                                                harness="")):
            with self.assertRaises(ValueError):
                call()


# --------------------------------------------------------------------------- review round 9

class FailClosedRound9Test(unittest.TestCase):
    def test_the_real_instance_dict_is_read_whatever_dict_a_class_defines(self):
        from bulletproof_core.policies import declares_fail_closed
        ran = []

        class Plain:
            pass

        class Mixin:
            @property
            def __dict__(self):
                ran.append("property")
                raise SystemExit(0)

        class Q(Mixin, Plain):
            fail_closed = False

        q = Q()
        q.fail_closed = True            # in the real instance dictionary
        self.assertIs(q.fail_closed, True)
        self.assertTrue(declares_fail_closed(q))

        class R(Mixin, Plain):
            fail_closed = True

        r = R()
        r.fail_closed = False
        self.assertIs(r.fail_closed, False)
        self.assertFalse(declares_fail_closed(r))
        self.assertEqual(ran, [])

    def test_outcomes_refuses_a_baseline_install_gate_case_without_its_harness(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import record_golden
        import replay
        corpus = os.path.join(_ROOT, "tests", "golden", "claude_code", "install_gate_guard", "cases.jsonl")
        first = record_golden.read_jsonl(corpus)[0]
        self.assertNotIn("_fixture", first["payload"])
        calls = []
        real = replay.run_cases
        replay.run_cases = lambda *a, **kw: calls.append(a) or ([], 0)
        try:
            for entry in ("/nowhere/guards/install_gate_guard.py", "/nowhere/guards/other.py"):
                with self.subTest(entry=entry):
                    with self.assertRaises(ValueError):
                        replay.outcomes([first], entry, "", sys.executable, [])
            plain = {"payload": {"tool_name": "Bash"}, "stdout": "", "exit": 0}
            with self.assertRaises(ValueError):
                replay.outcomes([plain], "/nowhere/guards/install_gate_guard.py", "", sys.executable, [])
        finally:
            replay.run_cases = real
        self.assertEqual(calls, [])

    def test_a_short_log_write_leaves_the_next_record_parseable(self):
        from bulletproof_core.policies import install_gate_host
        host = install_gate_host.InstallGateHost(default_log="unused")
        real = install_gate_host.os.write
        state = {"short": True}

        def first_short(fd, data):
            if state.pop("short", False):
                return real(fd, data[:3])
            return real(fd, data)

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "logs", "gate.log")
            install_gate_host.os.write = first_short
            try:
                self.assertFalse(host.append_log(path, '{"event": 1}\n'))
                self.assertTrue(host.append_log(path, '{"event": 2}\n'))
            finally:
                install_gate_host.os.write = real
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(lines[-1], '{"event": 2}')
            self.assertEqual(json.loads(lines[-1]), {"event": 2})


# --------------------------------------------------------------------------- review round 10

class FailClosedRound10Test(unittest.TestCase):
    def test_a_native_descriptor_for_another_slot_is_not_the_instance_dict(self):
        from bulletproof_core.policies import declares_fail_closed

        class Other:
            __slots__ = ("x",)

        class Mixin:
            __dict__ = Other.__dict__["x"]   # a member descriptor, but for slot ``x``

        class Plain:
            pass

        class Q(Mixin, Plain):
            pass

        q = Q()
        q.fail_closed = True
        self.assertIs(q.fail_closed, True)
        self.assertTrue(declares_fail_closed(q))

        r = Q()
        self.assertFalse(declares_fail_closed(r))

        class Base:
            __slots__ = ("x", "__dict__")

        class Misbound(Base):
            __dict__ = Base.__dict__["x"]   # applies to the instance, but is slot ``x``

        m = Misbound()
        m.x = {"fail_closed": False}
        m.fail_closed = True               # the real instance dictionary
        self.assertIs(m.fail_closed, True)
        self.assertTrue(declares_fail_closed(m))

    def test_the_generic_recorder_refuses_the_install_gate(self):
        tool = os.path.join(_ROOT, "tools", "record_golden.py")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "cases.jsonl")
            r = subprocess.run([sys.executable, tool, "--guards-dir", d, "--guard", "install_gate_guard",
                                "--in", os.path.join(d, "payloads.jsonl"), "--out", out],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("tools/install_gate_fixture.py record", r.stderr)
            self.assertFalse(os.path.exists(out))
            for alias in ("./install_gate_guard", "Install_Gate_Guard", "x/../install_gate_guard"):
                with self.subTest(alias=alias):
                    r = subprocess.run([sys.executable, tool, "--guards-dir", d, "--guard", alias,
                                        "--in", os.path.join(d, "payloads.jsonl"), "--out", out],
                                       capture_output=True, text=True, timeout=60)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertIn("not a path", r.stderr)
                    self.assertFalse(os.path.exists(out))

    def test_fixture_recorders_match_the_fixture_harnesses(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        import record_golden
        import replay
        self.assertEqual(set(record_golden.FIXTURE_RECORDERS), set(replay.FIXTURE_HARNESS))


# --------------------------------------------------------------------------- after the rebase onto approval_gate

class FailClosedRebaseTest(unittest.TestCase):
    def setUp(self):
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_a_load_failure_whose_class_lies_still_blocks(self):
        import importlib
        from bulletproof_core import policies
        real = importlib.import_module

        class Lying(BaseException):
            @property
            def __class__(self):
                raise SystemExit(0)

        saved = policies._POLICIES.pop("install_gate_guard", None)

        def broken(name, package=None):
            if name.endswith("install_gate_guard"):
                raise Lying()
            return real(name, package)

        importlib.import_module = broken
        escaped = None
        try:
            code, out, err = _run_hook(["install_gate_guard"], self.bash)
        except BaseException as exc:   # noqa: B902 - SystemExit from the lying class
            escaped = type(exc).__name__
        finally:
            importlib.import_module = real
            policies._POLICIES.pop("install_gate_guard", None)
            if saved is not None:
                policies._POLICIES["install_gate_guard"] = saved
        self.assertIsNone(escaped, "the hook let %s escape" % escaped)
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("(blocking)", err)

    def test_a_fail_closed_block_survives_an_atexit_that_puts_back_a_broken_stream(self):
        script = (
            "import atexit, io, json, os, sys\n"
            "sys.path.insert(0, %r)\n"
            "from bulletproof_core.adapters import claude_code_hook\n"
            "from bulletproof_core.events import EventKind\n"
            "from bulletproof_core.policies import register\n"
            "class Gate:\n"
            "    name = '_atexit_gate'\n"
            "    kinds = frozenset({EventKind.PRE_TOOL})\n"
            "    fail_closed = True\n"
            "    def evaluate(self, event, ctx):\n"
            "        raise RuntimeError('boom')\n"
            "register('_atexit_gate', Gate())\n"
            "r, w = os.pipe(); os.close(r)\n"
            "broken = io.TextIOWrapper(io.BufferedWriter(io.FileIO(w, 'w')))\n"
            "def put_back():\n"
            "    broken.write('pending')\n"
            "    sys.stdout = broken\n"
            "atexit.register(put_back)\n"
            "sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(%r).encode()))\n"
            "claude_code_hook.exit_hook(claude_code_hook.main(['_atexit_gate']))\n"
            % (_SRC, self.bash))
        proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"(blocking)", proc.stderr)

    def test_other_policies_keep_mains_exit(self):
        from bulletproof_core.adapters import claude_code_hook
        self.assertIsNot(type(claude_code_hook._blocks_closed()), int)
        saved = sys.stdout, sys.stderr   # exit_hook(2) shields both streams
        try:
            with self.assertRaises(SystemExit) as caught:
                claude_code_hook.exit_hook(2)   # a plain 2 (approval_gate's block): sys.exit
        finally:
            sys.stdout, sys.stderr = saved
        self.assertEqual(caught.exception.code, 2)

    def test_a_bad_line_does_not_import_an_unloaded_builtin(self):
        from bulletproof_core import policies
        name = "bulletproof_core.policies.approval_gate"
        saved_mod = sys.modules.pop(name, None)
        saved_pol = policies._POLICIES.pop("approval_gate", None)
        try:
            code, out, _err = _run_hook(["approval_gate", "--bogus"], self.bash)
            self.assertEqual((code, out.getvalue()), (0, ""))
            self.assertNotIn(name, sys.modules)
        finally:
            if saved_mod is not None:
                sys.modules[name] = saved_mod
            if saved_pol is not None:
                policies._POLICIES["approval_gate"] = saved_pol

    def test_a_decided_deny_keeps_its_reason_when_rendering_fails(self):
        from bulletproof_core.adapters import claude_code_hook
        from bulletproof_core.policies import register, unregister
        register("_r_closed", _Stub("_r_closed", True))
        self.addCleanup(unregister, "_r_closed")

        def bad_render(verdict, hook_event):
            raise RuntimeError("cannot render")

        import io
        err = io.StringIO()
        saved = sys.stdin, sys.stdout, sys.stderr
        sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(self.bash).encode()))
        sys.stdout, sys.stderr = io.StringIO(), err
        try:
            code = claude_code_hook.run(["_r_closed"], label="t", hook_kinds=claude_code_hook.HOOK_KINDS,
                                        translate=claude_code_hook.to_core_event,
                                        render_verdict=bad_render)
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved
        self.assertEqual(code, 2)
        self.assertIn("raised RuntimeError (blocking)", err.getvalue())
        self.assertTrue(err.getvalue().endswith("\nno\n"), err.getvalue())   # the deny's reason


class FailClosedRebase2Test(unittest.TestCase):
    def setUp(self):
        from bulletproof_core.policies import register, unregister
        register("_r2_closed", _Stub("_r2_closed", True))
        register("_r2_open", _Stub("_r2_open", False))
        self.addCleanup(unregister, "_r2_closed")
        self.addCleanup(unregister, "_r2_open")
        self.bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def test_the_hard_exit_inspects_no_stream(self):
        script = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "from bulletproof_core.adapters import claude_code_hook\n"
            "class Sly:\n"
            "    @property\n"
            "    def __class__(self):\n"
            "        raise SystemExit(0)\n"
            "    def write(self, s):\n"
            "        return len(s)\n"
            "    def flush(self):\n"
            "        raise SystemExit(0)\n"
            "sys.stdout = Sly(); sys.stderr = Sly()\n"
            "claude_code_hook.exit_hook(claude_code_hook._blocks_closed())\n" % _SRC)
        proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stderr)

    def _run(self, argv, translate=None, stdin_error=None):
        import io
        from bulletproof_core.adapters import claude_code_hook
        saved = sys.stdin, sys.stdout, sys.stderr
        if stdin_error is not None:
            class Broken:
                @property
                def buffer(self):
                    raise stdin_error
            sys.stdin = Broken()
        else:
            sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(self.bash).encode()))
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        try:
            return claude_code_hook.run(argv, label="t", hook_kinds=claude_code_hook.HOOK_KINDS,
                                        translate=translate or claude_code_hook.to_core_event,
                                        render_verdict=claude_code_hook.render), sys.stderr.getvalue()
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved

    def test_reading_or_translating_that_ends_in_systemexit_blocks(self):
        def exiting(payload, hook_event):
            raise SystemExit(0)

        code, err = self._run(["_r2_closed"], stdin_error=SystemExit(0))
        self.assertEqual(code, 2)
        self.assertIn("could not parse the hook input (SystemExit) (blocking)", err)
        code, err = self._run(["_r2_closed"], translate=exiting)
        self.assertEqual(code, 2)
        self.assertIn("could not translate the event (SystemExit) (blocking)", err)
        # Every other policy: as on main, a SystemExit propagates.
        with self.assertRaises(SystemExit):
            self._run(["_r2_open"], stdin_error=SystemExit(0))
        with self.assertRaises(SystemExit):
            self._run(["_r2_open"], translate=exiting)

    def test_a_reason_that_cannot_be_read_does_not_stop_the_block(self):
        from bulletproof_core.adapters import claude_code_hook
        from bulletproof_core.policies import register, unregister

        class Verdictish:
            @property
            def decision(self):
                raise SystemExit(0)

        class Odd(_Stub):
            def evaluate(self, event, c):
                return Verdictish()

        register("_r2_odd", Odd("_r2_odd", True))
        self.addCleanup(unregister, "_r2_odd")
        code, err = self._run(["_r2_odd"])
        self.assertEqual(code, 2)
        self.assertIs(type(code), claude_code_hook._FailClosedExit)
        self.assertIn("(blocking)", err)


class FailClosedRebase3Test(unittest.TestCase):
    bash = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "npm test"}}

    def _script(self, policy_src, name, payload, extra=""):
        return (
            "import atexit, io, json, os, sys\n"
            "sys.path.insert(0, %r)\n"
            "from bulletproof_core.adapters import claude_code_hook\n"
            "from bulletproof_core.events import EventKind\n"
            "from bulletproof_core.policies import register\n"
            "from bulletproof_core.verdict import Decision, Verdict\n"
            "%s\n"
            "register(%r, Gate())\n"
            "%s\n"
            "sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(%r).encode()))\n"
            "claude_code_hook.exit_hook(claude_code_hook.main([%r]))\n"
            % (_SRC, policy_src, name, extra, payload, name))

    def test_a_rendered_deny_keeps_exit_0_through_a_broken_stream_at_exit(self):
        gate = ("class Gate:\n"
                "    name = '_deny_gate'\n"
                "    kinds = frozenset({EventKind.PRE_TOOL})\n"
                "    fail_closed = True\n"
                "    def evaluate(self, event, ctx):\n"
                "        return Verdict(Decision.DENY, reason='no', policy=self.name)\n")
        extra = ("r, w = os.pipe(); os.close(r)\n"
                 "broken = io.TextIOWrapper(io.BufferedWriter(io.FileIO(w, 'w')))\n"
                 "def put_back():\n"
                 "    broken.write('pending')\n"
                 "    sys.stdout = broken\n"
                 "atexit.register(put_back)\n")
        proc = subprocess.run([sys.executable, "-I", "-c",
                               self._script(gate, "_deny_gate", self.bash, extra)],
                              capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b'"deny"', proc.stdout)

    def test_a_fail_closed_override_of_a_launcher_name_reads_stdin_strictly(self):
        gate = ("class Gate:\n"
                "    name = 'approval_gate'\n"
                "    kinds = frozenset({EventKind.PRE_TOOL})\n"
                "    fail_closed = True\n"
                "    def evaluate(self, event, ctx):\n"
                "        return Verdict(Decision.ALLOW, policy=self.name)\n")
        extra = ("class Exiting:\n"
                 "    @property\n"
                 "    def buffer(self):\n"
                 "        raise SystemExit(0)\n")
        script = self._script(gate, "approval_gate", self.bash, extra).replace(
            "sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(",
            "sys.stdin = Exiting()  # (")
        proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn(b"(blocking)", proc.stderr)

    def test_a_commandless_translation_that_exits_blocks(self):
        from bulletproof_core.adapters import claude_code_hook
        from bulletproof_core.policies import register, unregister
        import io
        register("_r3_closed", _Stub("_r3_closed", True))
        self.addCleanup(unregister, "_r3_closed")

        def exiting(payload, hook_event):
            raise SystemExit(0)

        saved = sys.stdin, sys.stdout, sys.stderr
        sys.stdin = io.TextIOWrapper(io.BytesIO(b"{}"))
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        try:
            code = claude_code_hook.run(["_r3_closed"], label="t", hook_kinds=claude_code_hook.HOOK_KINDS,
                                        translate=exiting, render_verdict=claude_code_hook.render)
            err = sys.stderr.getvalue()
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved
        self.assertEqual(code, 2)
        self.assertIn("could not translate the event (SystemExit) (blocking)", err)

    def test_decide_refuses_a_fail_closed_raise_whose_class_lies(self):
        from bulletproof_core.decide import decide

        class Lying(Exception):
            @property
            def __class__(self):
                raise SystemExit(0)

        class Raiser(_Stub):
            def evaluate(self, event, c):
                raise Lying()

        event = claude_code.to_core_event(self.bash, "PreToolUse")
        escaped = None
        try:
            outcome = decide(event, [Raiser("_r3_lying", True)], ctx())
        except BaseException as exc:   # noqa: B902
            escaped = type(exc).__name__
        self.assertIsNone(escaped)
        self.assertEqual(outcome.refused, "fail-closed policy '_r3_lying' raised (Lying)")


class _DripServer:
    """Accepts one lookup and answers it a byte at a time (``phase``: in the ``headers`` or
    in the ``body``), for at most ``limit`` seconds."""

    def __init__(self, phase, limit=12.0):
        import socket
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.url = "http://127.0.0.1:%d/x" % self.listener.getsockname()[1]
        self.phase, self.limit = phase, limit
        self.done = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            try:
                conn.recv(65536)
                head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                if self.phase == "body":
                    conn.sendall(head + b"Content-Length: 1000000\r\n\r\n")
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\n")
                end = time.monotonic() + self.limit
                while time.monotonic() < end and not self.done.is_set():
                    conn.sendall(b" " if self.phase == "body" else b"X-A: b\r\n")
                    time.sleep(0.1)
            except OSError:
                pass

    def close(self):
        self.done.set()
        self.listener.close()


class ReviewRound14Test(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-r14-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))

    def test_a_registry_that_drips_is_cut_off_at_the_deadline(self):
        for phase in ("body", "headers"):
            with self.subTest(phase=phase):
                server = _DripServer(phase)
                self.addCleanup(server.close)
                start = time.monotonic()
                with self.assertRaises(ig.Refuse) as caught:
                    self.host.fetch(server.url, ig.Policy(), self.host.monotonic() + 1.5)
                self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
                self.assertLess(time.monotonic() - start, 3.5)    # 1.5 s, the grace, slack
                server.close()

    def test_ca_file_owner_and_mode_are_checked_on_the_descriptor(self):
        from bulletproof_core.policies import install_gate_host as h
        ca = os.path.join(self.tmp, "ca.pem")
        with open(ca, "w") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\n")
        os.chmod(ca, 0o644)
        me = (os.getuid(),)
        self.assertTrue(h._ca_text(ca, me).startswith("-----BEGIN"))
        with self.assertRaises(ig.Refuse) as caught:
            h._ca_text(ca, (os.getuid() + 1,))
        self.assertEqual(caught.exception.reason, "CA_FILE is owned by uid %d" % os.getuid())
        os.chmod(ca, 0o664)                       # rotated to a group-writable file after load
        with self.assertRaises(ig.Refuse) as caught:
            h._ca_text(ca, me)
        self.assertEqual(caught.exception.reason, "CA_FILE is group- or world-writable")
        pol = ig.Policy()
        pol.ca_file, pol.ca_uids = ca, me
        with self.assertRaises(ig.Refuse) as caught:
            h._tls_context(pol)                   # what a lookup builds its trust from
        self.assertEqual(caught.exception.reason, "CA_FILE is group- or world-writable")

    def test_load_policy_records_the_owners_ca_file_was_accepted_from(self):
        host = FakeHost(files={"/ca.pem": "pem"})
        host.files[host.user_policy_dir + "/config"] += "CA_FILE=/ca.pem\n"
        pol = ig.load_policy(host)
        self.assertEqual(pol.ca_file, "/ca.pem")
        self.assertEqual(pol.ca_uids, tuple(ig.policy_source(host)[1]))

    def _approve(self, spent):
        class Late(FakeHost):
            def monotonic(self):
                return 100.0 + spent

        web = FakeWeb(decision="approve")
        host = Late(approver=(web, object()))
        saved = ig._matching_requests
        ig._matching_requests = lambda *a, **k: [("cd" * 16, "e" * 64, NOW + 2)]
        try:
            return ig.ask_approver(host, "npm test", "why", NOW, None, started=100.0), web
        finally:
            ig._matching_requests = saved

    def test_an_approval_that_expired_during_the_lookups_is_not_used(self):
        (allowed, _reason), web = self._approve(0.5)
        self.assertTrue(allowed)
        self.assertEqual([r["outcome"] for r in web.audit], ["used"])
        (allowed, reason), web = self._approve(3.0)
        self.assertFalse(allowed)
        self.assertEqual(web.audit, [])
        self.assertIn("sent to the approver", reason)

    @unittest.skipIf(getattr(__import__("builtins"), "BaseExceptionGroup", None) is None,
                     "exception groups: Python 3.11+")
    def test_decide_reads_a_groups_members_through_the_base_descriptor(self):
        from bulletproof_core.decide import decide

        ran = []

        class Sly(ExceptionGroup):  # noqa: F821 - 3.11+
            @property
            def exceptions(self):
                ran.append(1)
                raise SystemExit(0)

        class Raiser(_Stub):
            def evaluate(self, event, c):
                raise Sly("x", [ValueError("v")])

        escaped = None
        try:
            outcome = decide(bash("npm test"), [Raiser("_r14_group", True)], ctx())
        except BaseException as exc:   # noqa: B902
            escaped = type(exc).__name__
        self.assertIsNone(escaped)
        self.assertEqual(outcome.refused, "fail-closed policy '_r14_group' raised (Sly)")
        self.assertEqual(ran, [])                 # the subclass's property never ran

    def test_decide_names_a_refusal_without_running_a_lying_class(self):
        from bulletproof_core.decide import decide

        class Lying(Exception):
            @property
            def __class__(self):
                raise SystemExit(0)

        from bulletproof_core.verdict import Verdict

        class Verdictish:                     # passes for a Verdict, then fails to be read
            @property
            def __class__(self):
                return Verdict

            @property
            def decision(self):
                raise Lying()

        class Odd(_Stub):
            def evaluate(self, event, c):
                return Verdictish()

        escaped = None
        try:
            outcome = decide(bash("npm test"), [Odd("_r14_odd", True)], ctx())
        except BaseException as exc:   # noqa: B902
            escaped = type(exc).__name__
        self.assertIsNone(escaped)
        self.assertIn("(Lying)", outcome.refused)


class ReviewRound15Test(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-r15-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))

    def _timed(self, url, seconds=1.5):
        start = time.monotonic()
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(url, ig.Policy(), self.host.monotonic() + seconds)
        return caught.exception.reason, time.monotonic() - start

    def test_an_https_lookup_whose_proxy_drips_is_not_waited_for(self):
        import socket
        import ssl
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        stop = threading.Event()
        self.addCleanup(stop.set)
        self.addCleanup(listener.close)

        def serve():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(65536)                          # CONNECT registry.test:443
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n")
                    end = time.monotonic() + 12
                    while time.monotonic() < end and not stop.is_set():
                        conn.sendall(b"X-A: b\r\n")         # headers that never end
                        time.sleep(0.1)
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()
        saved = ig_host._tls_context
        ig_host._tls_context = lambda pol: ssl.create_default_context()
        self.addCleanup(setattr, ig_host, "_tls_context", saved)
        pol = ig.Policy()
        pol.proxy = "http://127.0.0.1:%d" % listener.getsockname()[1]
        start = time.monotonic()
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch("https://registry.test/x", pol, self.host.monotonic() + 1.5)
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        self.assertLess(time.monotonic() - start, 3.5)

    def test_name_resolution_that_hangs_is_not_waited_for(self):
        import socket
        saved = socket.getaddrinfo

        def slow(*a, **k):
            time.sleep(6)
            raise OSError("no")

        socket.getaddrinfo = slow
        self.addCleanup(setattr, socket, "getaddrinfo", saved)
        reason, took = self._timed("http://registry.invalid/x")
        self.assertEqual(reason, "the registry could not be asked in time")
        self.assertLess(took, 3.5)

    def test_a_lookup_that_ends_in_time_keeps_its_own_answer(self):
        import socket
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)                                    # accepts, never answers
        self.addCleanup(listener.close)
        reason, took = self._timed("http://127.0.0.1:%d/x" % listener.getsockname()[1])
        self.assertEqual(reason, "the registry is unreachable (TimeoutError)"
                         if sys.version_info >= (3, 10) else "the registry is unreachable (timeout)")
        self.assertLess(took, 3.5)

    def test_an_https_url_in_any_case_uses_the_policys_tls(self):
        saved = ig_host._tls_context

        def refuse(pol):
            raise ig.Refuse("the policy's TLS was asked")

        ig_host._tls_context = refuse
        self.addCleanup(setattr, ig_host, "_tls_context", saved)
        for url in ("https://127.0.0.1:9/x", "HTTPS://127.0.0.1:9/x", "HttpS://127.0.0.1:9/x"):
            with self.subTest(url=url):
                reason, _took = self._timed(url)
                self.assertEqual(reason, "the policy's TLS was asked")

    def test_decide_refuses_when_a_malformed_reason_cannot_be_read(self):
        from bulletproof_core.decide import decide
        from bulletproof_core.policies import MalformedPolicy
        from bulletproof_core.verdict import Verdict

        class Odd(MalformedPolicy):
            @property
            def reason(self):
                raise SystemExit(0)

            @reason.setter
            def reason(self, value):
                pass

        class Weird(str):
            pass

        for exc, want in ((Odd("x"), "(Odd)"), (MalformedPolicy(Weird("w")), "(MalformedPolicy)"),
                          (MalformedPolicy("plain why"), "(plain why)")):
            class Verdictish:                 # passes for a Verdict; reading it raises exc
                @property
                def __class__(self):
                    return Verdict

                @property
                def decision(self, exc=exc):
                    raise exc

            class Raiser(_Stub):
                def evaluate(self, event, c):
                    return Verdictish()

            with self.subTest(exc=type(exc).__name__):
                escaped = None
                try:
                    outcome = decide(bash("npm test"), [Raiser("_r15", True)], ctx())
                except BaseException as caught:   # noqa: B902
                    escaped = type(caught).__name__
                self.assertIsNone(escaped)
                self.assertEqual(outcome.refused, "verdict could not be applied " + want)


class ReviewRound16Test(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-r16-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))
        self.server = _Server({"/ok": (200, b'{"a": 1}', {})})
        self.addCleanup(self.server.close)

    def _fetch(self):
        return self.host.fetch(self.server.url + "/ok", ig.Policy(), self.host.monotonic() + 5)

    def test_a_lookup_the_gate_stopped_waiting_for_reads_no_further(self):
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = []
        server = _DripServer("body")
        self.addCleanup(server.close)
        with self.assertRaises(ig.Refuse):
            self.host.fetch(server.url, ig.Policy(), self.host.monotonic() + 1.0)
        end = time.monotonic() + 3.0                          # the server drips for 12 s
        while time.monotonic() < end and ig_host._LOOKUPS:
            time.sleep(0.05)
        self.assertEqual(ig_host._LOOKUPS, [])                # its thread has ended

    def test_the_wait_ends_just_after_the_deadline_not_at_it(self):
        def slow(self_, url, pol, deadline, stop):
            time.sleep(max(0.0, deadline - self_.monotonic()) + 0.2)
            return 200, {"late": True}

        saved = InstallGateHost._ask
        InstallGateHost._ask = slow
        self.addCleanup(setattr, InstallGateHost, "_ask", saved)
        # Ends 0.2 s after the deadline, within the grace: its own answer is kept.
        self.assertEqual(self.host.fetch("http://127.0.0.1:9/x", ig.Policy(),
                                         self.host.monotonic() + 1.0), (200, {"late": True}))

    def test_no_thread_means_the_registry_is_not_asked(self):
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = []
        asked = []
        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = lambda *a: asked.append(1)
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        def refuse(func, args):
            raise RuntimeError("can't start new thread")

        saved_start = ig_host._start_thread
        ig_host._start_thread = refuse
        try:
            with self.assertRaises(ig.Refuse) as caught:
                self._fetch()
        finally:
            ig_host._start_thread = saved_start
        self.assertEqual(caught.exception.reason,
                         "the registry could not be asked: its lookup could not be started")
        self.assertEqual(asked, [])
        self.assertEqual(len(ig_host._LOOKUPS), 1)    # whether one runs cannot be told: counted
        self.assertIs(type(ig_host._LOOKUPS[0]), ig_host._Lookup)   # a token, not the closure

    def test_the_handler_follows_the_request_urllib_sends(self):
        import urllib.request
        saved = ig_host._tls_context

        def refuse(pol):
            raise ig.Refuse("the policy's TLS was asked")

        ig_host._tls_context = refuse
        self.addCleanup(setattr, ig_host, "_tls_context", saved)
        urls = ["HTTPS://127.0.0.1:9/x"]
        if urllib.request.Request(" https://127.0.0.1:9/x").type == "https":
            urls.append(" https://127.0.0.1:9/x")            # urllib strips it (3.12+)
        for url in urls:
            with self.subTest(url=url):
                with self.assertRaises(ig.Refuse) as caught:
                    self.host.fetch(url, ig.Policy(), self.host.monotonic() + 5)
                self.assertEqual(caught.exception.reason, "the policy's TLS was asked")


class ReviewRound18Test(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-r18-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))

    def _slow_ask(self, late):
        def slow(self_, url, pol, deadline, stop):
            time.sleep(max(0.0, deadline - self_.monotonic()) + late)
            return 200, {"late": late}

        saved = InstallGateHost._ask
        InstallGateHost._ask = slow
        self.addCleanup(setattr, InstallGateHost, "_ask", saved)

    def test_an_answer_past_the_grace_is_not_used(self):
        self._slow_ask(1.2)
        start = time.monotonic()
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        self.assertLess(time.monotonic() - start, 2.0)       # 1.0 s + the 0.5 s grace

    def test_the_wait_is_measured_to_the_cutoff_after_the_worker_starts(self):
        self._slow_ask(0.8)                                   # past the 0.5 s grace
        start = ig_host._start_thread

        def late_start(func, args):
            time.sleep(0.9)                                   # a slow scheduler
            return start(func, args)

        ig_host._start_thread = late_start
        try:
            with self.assertRaises(ig.Refuse) as caught:
                self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
        finally:
            ig_host._start_thread = start
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")

    def test_lookups_stuck_after_the_gate_gave_up_are_capped(self):
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = [object() for _ in range(16)]        # 16 still counted
        server = _Server({"/ok": (200, b'{"a": 1}', {})})
        self.addCleanup(server.close)
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch(server.url + "/ok", ig.Policy(), self.host.monotonic() + 5)
        self.assertEqual(caught.exception.reason,
                         "the registry could not be asked: earlier lookups are still stuck")
        ig_host._LOOKUPS.pop()                                      # one ends
        self.assertEqual(self.host.fetch(server.url + "/ok", ig.Policy(), self.host.monotonic() + 5),
                         (200, {"a": 1}))
        end = time.monotonic() + 5                                  # and uncounts itself
        while time.monotonic() < end and len(ig_host._LOOKUPS) > 15:
            time.sleep(0.01)
        self.assertEqual(len(ig_host._LOOKUPS), 15)

    def test_a_lookup_the_gate_gave_up_on_is_counted(self):
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = []
        self._slow_ask(1.2)
        with self.assertRaises(ig.Refuse):
            self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
        self.assertEqual(len(ig_host._LOOKUPS), 1)
        ig_host._LOOKUPS[0].wait(5)                                 # once it ends, it is not
        self.assertEqual(ig_host._LOOKUPS, [])


class ReviewRound19Test(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-ig-r19-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.host = InstallGateHost(root_policy_dirs=(), user_policy_dir=self.tmp,
                                    default_log=os.path.join(self.tmp, "gate.log"))
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = []

    def _ask_at(self, after_deadline):
        def ask(self_, url, pol, deadline, stop):
            time.sleep(max(0.0, deadline - self_.monotonic() + after_deadline))
            return 200, {"at": after_deadline}

        saved = InstallGateHost._ask
        InstallGateHost._ask = ask
        self.addCleanup(setattr, InstallGateHost, "_ask", saved)

    def test_an_answer_that_came_after_the_cutoff_is_not_used_however_late_the_wait_ends(self):
        self._ask_at(0.8)                                     # the cutoff is deadline + 0.5
        wait = ig_host._wait_for

        def late_wait(token, seconds):
            wait(token, seconds)
            time.sleep(1.0)                                   # the waiter was descheduled

        ig_host._wait_for = late_wait
        try:
            with self.assertRaises(ig.Refuse) as caught:
                self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
        finally:
            ig_host._wait_for = wait
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")

    def test_concurrent_lookups_are_reserved_before_they_start(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def ask(self_, url, pol, deadline, stop):
            gate.wait(8)
            return 200, {"ok": True}

        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = ask
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        saved = ig_host._MAX_LOOKUPS
        ig_host._MAX_LOOKUPS = 2
        self.addCleanup(setattr, ig_host, "_MAX_LOOKUPS", saved)
        results = []

        def one():
            results.append(self.host.fetch("http://127.0.0.1:9/x", ig.Policy(),
                                           self.host.monotonic() + 10.0))

        callers = [threading.Thread(target=one) for _ in range(2)]
        for t in callers:
            t.start()
        end = time.monotonic() + 5
        while time.monotonic() < end and len(ig_host._LOOKUPS) < 2:
            time.sleep(0.01)
        with self.assertRaises(ig.Refuse) as caught:                 # both still in flight
            self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 10.0)
        self.assertEqual(caught.exception.reason,
                         "the registry could not be asked: earlier lookups are still stuck")
        gate.set()
        for t in callers:
            t.join(10)
        self.assertEqual(results, [(200, {"ok": True})] * 2)

    def test_a_lookup_that_cannot_get_the_lock_in_time_is_not_started(self):
        asked = []
        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = lambda *a: asked.append(1)
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        with ig_host._LOOKUPS_LOCK:                                   # another caller stalls
            start = time.monotonic()
            with self.assertRaises(ig.Refuse) as caught:
                self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
            took = time.monotonic() - start
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        self.assertLess(took, 2.5)
        self.assertEqual(asked, [])

    def test_the_cutoff_is_checked_again_once_the_lock_is_held(self):
        times = iter([1.0, 0.5])                                     # then past the cutoff
        asked = []
        with self.assertRaises(ig.Refuse) as caught:
            ig_host._within(lambda: next(times, -0.1), lambda stop: asked.append(1))
        time.sleep(0.2)
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        self.assertEqual(asked, [])

    def test_a_lookup_stays_counted_until_its_own_last_step(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def ask(self_, url, pol, deadline, stop):
            gate.wait(8)
            return 200, {"ok": True}

        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = ask
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        saved = ig_host._MAX_LOOKUPS
        ig_host._MAX_LOOKUPS = 1
        self.addCleanup(setattr, ig_host, "_MAX_LOOKUPS", saved)
        first = threading.Thread(target=lambda: self.host.fetch(
            "http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 10.0))
        first.start()
        end = time.monotonic() + 5
        while time.monotonic() < end and not ig_host._LOOKUPS:
            time.sleep(0.01)
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 10.0)
        self.assertEqual(caught.exception.reason,
                         "the registry could not be asked: earlier lookups are still stuck")
        gate.set()
        first.join(10)

    def test_a_start_interrupted_by_an_exception_leaves_the_lookup_counted(self):
        saved = list(ig_host._LOOKUPS)
        self.addCleanup(ig_host._LOOKUPS.__setitem__, slice(None), saved)
        ig_host._LOOKUPS[:] = []
        gate = threading.Event()
        self.addCleanup(gate.set)
        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = lambda *a: gate.wait(8)
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        start = ig_host._start_thread

        def interrupted(func, args):
            start(func, args)                             # the thread runs...
            raise TimeoutError("a signal handler raised")  # ...and the start still fails

        ig_host._start_thread = interrupted
        try:
            with self.assertRaises(ig.Refuse):
                self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 5)
        finally:
            ig_host._start_thread = start
        self.assertEqual(len(ig_host._LOOKUPS), 1)        # still counted while it runs
        token = ig_host._LOOKUPS[0]
        gate.set()
        token.wait(5)
        self.assertEqual(ig_host._LOOKUPS, [])            # and uncounted by its own last step

    def test_a_lookup_does_not_import_threading_on_the_callers_path(self):
        import builtins
        real_import = builtins.__import__
        imported = []

        def watching(name, *args, **kwargs):
            if threading.current_thread() is main and name == "threading":
                imported.append(name)
            return real_import(name, *args, **kwargs)

        main = threading.current_thread()
        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = lambda *a: (200, {"a": 1})
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        builtins.__import__ = watching
        try:
            self.assertEqual(self.host.fetch("http://127.0.0.1:9/ok", ig.Policy(),
                                             self.host.monotonic() + 5.0), (200, {"a": 1}))
        finally:
            builtins.__import__ = real_import
        self.assertEqual(imported, [])

    def test_the_fixture_leaves_no_directory_when_its_registry_cannot_start(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(_ROOT, "tools"))
        import install_gate_fixture as fx
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        saved_tmp, saved_registry = tempfile.tempdir, fx.Registry
        tempfile.tempdir = tmp

        def no_port():
            raise OSError("no loopback port")

        fx.Registry = no_port
        try:
            with self.assertRaises(OSError):
                fx.run_case("core", sys.executable, {})
        finally:
            tempfile.tempdir, fx.Registry = saved_tmp, saved_registry
        self.assertEqual(os.listdir(tmp), [])

    def test_a_first_lookup_leaves_the_main_thread_the_main_thread(self):
        # Each first caller in a fresh interpreter: the policy loaded on the main thread,
        # then its host built and asked from that thread or from one threading never saw.
        code = (
            "import sys, _thread\n"
            "if 'threading' in sys.modules: print('preloaded'); sys.exit(0)\n"
            "from bulletproof_core.policies import get_policy\n"
            "from bulletproof_core.policies import install_gate_guard as ig\n"
            "policy = get_policy('install_gate_guard')\n"
            "done, seen = _thread.allocate_lock(), []\n"
            "done.acquire()\n"
            "def ask():\n"
            "    try:\n"
            "        h = policy.host\n"
            "        import bulletproof_core.policies.install_gate_host as hm\n"
            "        start = hm._start_thread\n"
            "        def started(func, args):\n"
            "            ident = start(func, args)\n"
            "            seen.append('started')\n"
            "            return ident\n"
            "        hm._start_thread = started\n"
            "        try:\n"
            "            h.fetch('http://127.0.0.1:9/x', ig.Policy(), h.monotonic() + 3)\n"
            "        except ig.Refuse:\n"
            "            seen.append('refused')\n"
            "    finally:\n"
            "        done.release()\n"
            "if sys.argv[1] == 'raw':\n"
            "    _thread.start_new_thread(ask, ())\n"
            "else:\n"
            "    ask()\n"
            "finished = done.acquire(True, 20)\n"
            "import threading\n"
            "print(finished, seen, threading.current_thread() is threading.main_thread(),\n"
            "      threading.current_thread().name)\n")
        for first in ("main", "raw"):
            with self.subTest(first=first):
                r = subprocess.run([sys.executable, "-c", code, first], capture_output=True,
                                   text=True, timeout=60, env=dict(os.environ, PYTHONPATH=_SRC))
                if r.stdout.strip() == "preloaded":
                    self.skipTest("this interpreter loads threading at start-up")
                self.assertEqual((r.returncode, r.stdout.strip()),
                                 (0, "True ['started', 'refused'] True MainThread"), r.stderr)
                self.assertNotIn("AssertionError", r.stderr)

    def test_a_fixture_harness_refuses_arguments_it_would_drop(self):
        sys.path.insert(0, os.path.join(_ROOT, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(_ROOT, "tools"))
        import replay
        case = {"id": "c", "payload": {"_fixture": {}}, "stdout": "", "exit": 0}
        with self.assertRaises(ValueError):
            replay.outcomes([case], "hook.py", "install_gate_guard", sys.executable,
                            ["--hook-event", "Stop"], harness="install_gate_fixture.py")

    def test_a_finished_lookup_is_seen_without_waiting_and_an_unfinished_one_is_not(self):
        token = ig_host._Lookup()
        self.assertFalse(token.wait(0))
        self.assertFalse(token.wait(-1))                  # never an unbounded wait
        began = time.monotonic()
        self.assertFalse(token.wait(0.2))
        self.assertGreaterEqual(time.monotonic() - began, 0.15)
        token.finish()
        self.assertTrue(token.wait(0))

    def test_building_the_request_is_inside_the_wait(self):
        import types
        import urllib
        import urllib.request as real

        class Slow(types.ModuleType):
            def __getattr__(self, name):
                time.sleep(3)                             # as a concurrent import holding it
                return getattr(real, name)

        urllib.request = Slow("urllib.request")
        self.addCleanup(setattr, urllib, "request", real)
        begun = time.monotonic()
        with self.assertRaises(ig.Refuse) as caught:
            self.host.fetch("http://127.0.0.1:9/x", ig.Policy(), self.host.monotonic() + 1.0)
        self.assertEqual(caught.exception.reason, "the registry could not be asked in time")
        self.assertLess(time.monotonic() - begun, 2.5)

    def test_a_worker_is_counted_before_it_starts(self):
        seen = []
        start = ig_host._start_thread

        def observing_start(func, args):
            seen.append(len(ig_host._LOOKUPS))
            return start(func, args)

        ig_host._start_thread = observing_start
        try:
            server = _Server({"/ok": (200, b'{"a": 1}', {})})
            self.addCleanup(server.close)
            self.host.fetch(server.url + "/ok", ig.Policy(), self.host.monotonic() + 5)
        finally:
            ig_host._start_thread = start
        self.assertEqual(seen, [1])

    def test_a_lookup_does_not_wait_on_threadings_start(self):
        start = threading.Thread.start

        def stalled(self_):
            time.sleep(5)                                 # a bootstrap that never comes
            start(self_)

        saved_ask = InstallGateHost._ask
        InstallGateHost._ask = lambda *a: (200, {"a": 1})
        self.addCleanup(setattr, InstallGateHost, "_ask", saved_ask)
        threading.Thread.start = stalled
        try:
            begun = time.monotonic()
            self.assertEqual(self.host.fetch("http://127.0.0.1:9/ok", ig.Policy(),
                                             self.host.monotonic() + 5.0), (200, {"a": 1}))
            self.assertLess(time.monotonic() - begun, 2.0)    # an answer ends the wait at once
        finally:
            threading.Thread.start = start

    @unittest.skipUnless(hasattr(os, "fork") and hasattr(os, "register_at_fork"), "fork")
    def test_a_forked_child_starts_with_no_lookups_and_a_free_lock(self):
        import warnings
        release = threading.Event()
        self.addCleanup(release.set)
        alive = threading.Thread(target=release.wait, daemon=True)
        alive.start()
        ig_host._LOOKUPS[:] = [alive]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)   # fork with threads (3.12+)
            with ig_host._LOOKUPS_LOCK:                           # held across the fork
                pid = os.fork()
                if pid == 0:
                    ok = ig_host._LOOKUPS == [] and ig_host._LOOKUPS_LOCK.acquire(timeout=2)
                    os._exit(0 if ok else 1)
        _pid, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode")
                         else status >> 8, 0)

    def test_an_approval_is_checked_against_the_wall_clock_now_too(self):
        class Jumped(FakeHost):
            def monotonic(self):
                return 100.5                                  # 0.5 s spent

            def now(self):
                return NOW + 60.0                             # the clock moved a minute on

        web = FakeWeb(decision="approve")
        host = Jumped(approver=(web, object()))
        saved = ig._matching_requests
        ig._matching_requests = lambda *a, **k: [("cd" * 16, "e" * 64, NOW + 30)]
        try:
            allowed, _reason = ig.ask_approver(host, "npm test", "why", NOW, None, started=100.0)
        finally:
            ig._matching_requests = saved
        self.assertFalse(allowed)
        self.assertEqual(web.audit, [])


if __name__ == "__main__":
    unittest.main()
