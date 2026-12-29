"""The ``approval_gate`` policy: decisions, the approval channel interface, state, and
the Claude Code parity replay.

The core replay always runs (``tools/approval_gate_golden.py replay --core``). The
baseline self-check needs a governance checkout at ``governance--v0.5.0``: point
``BULLETPROOF_GOVERNANCE_GUARDS`` at its ``guards`` directory (the hook is
``../hooks/approval_gate_hook.py`` from there) to run it.
"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_TOOLS = os.path.join(_ROOT, "tools")
for _p in (_SRC, _TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bulletproof_core.adapters import claude_code  # noqa: E402
from bulletproof_core.adapters.claude_code import category_for  # noqa: E402
from bulletproof_core.events import CoreEvent, EventKind, ToolRef  # noqa: E402
from bulletproof_core.policies import PolicyContext, get_policy, policy_names  # noqa: E402
from bulletproof_core.policies import approval_gate as ag  # noqa: E402
from bulletproof_core.policies import approval_gate_lib as agl  # noqa: E402
from bulletproof_core.verdict import Decision, Verdict  # noqa: E402

_BASELINE_ENV = "BULLETPROOF_GOVERNANCE_GUARDS"
T0 = 1766300000.0
H = "ab" * 32


def _event(name, tool_input, kind=EventKind.PRE_TOOL):
    return CoreEvent(kind=kind, session_id="s", framework="test", adapter_version="0",
                     tool=ToolRef(name=name, category=category_for(name), input=tool_input))


class Box(unittest.TestCase):
    """A temporary state directory and work directory; the policy's context points there."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="ag-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home = os.path.join(self.root, "home")
        self.state = os.path.join(self.home, ".claude", "state")
        os.makedirs(self.home)
        self.cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.cwd)

    def ctx(self, **env):
        base = {"HOME": self.home}
        base.update(env)
        return PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable,
                             env=base, state_dir=self.state, clock=lambda: T0)

    def run_gate(self, name, tool_input, policy=None, **env):
        return (policy or ag.POLICY).evaluate(_event(name, tool_input), self.ctx(**env))

    def write(self, rel, data=b"x"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path


class Registry(unittest.TestCase):
    def test_built_in(self):
        self.assertIn("approval_gate", policy_names())
        policy = get_policy("approval_gate")
        self.assertIs(policy, ag.POLICY)
        self.assertEqual(policy.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_other_kinds_pass(self):
        ev = _event("mcp__claude_ai_Gmail__send_message", {"body": "x"}, kind=EventKind.POST_TOOL)
        self.assertEqual(ag.POLICY.evaluate(ev, None).decision, Decision.ALLOW)


class Outbound(Box):
    def test_not_outbound_passes(self):
        for name, ti in (("Read", {"file_path": "x"}), ("Bash", {"command": "grep -rn curl ."}),
                         ("mcp__claude_ai_Gmail__get_message", {}), ("Artifact", {"action": "read"})):
            with self.subTest(name=name):
                self.assertEqual(self.run_gate(name, ti).decision, Decision.ALLOW)

    def test_enforce_tier_without_a_channel_denies_with_the_hash(self):
        ti = {"to": ["a@example.com"], "body": "hi"}
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", ti)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("Content SHA-256: " + agl.display_hash(agl.payload_digest(ti)), v.reason)
        self.assertIn(agl.CHANNEL_NOT_ASKED, v.reason)
        self.assertIn("approval channel not configured: %s must define" %
                      os.path.join(self.state, "governance-approval-bot.env"), v.reason)
        self.assertFalse(os.path.exists(self.state))     # the decision path wrote nothing

    def test_observe_tier_is_allowed_and_logged(self):
        ti = {"url": "https://example.com/"}
        v = self.run_gate("WebFetch", ti)
        self.assertEqual(v.decision, Decision.ALLOW)
        with open(os.path.join(self.state, "outbound-observed.log"), encoding="utf-8") as fh:
            row = json.loads(fh.read())
        self.assertEqual(row, {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(T0)),
                               "tool": "WebFetch", "sha256": agl.payload_digest(ti), "tier": "observe"})

    def test_observation_log_failure_is_not_a_deny(self):
        os.makedirs(os.path.join(self.root, "logdir"))
        v = self.run_gate("WebFetch", {"url": "u"}, GOVERNANCE_OBSERVED_LOG=os.path.join(self.root, "logdir"))
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_receipts_never_release_a_send(self):
        ti = {"body": "receipt"}
        d = agl.payload_digest(ti)
        self.write("home/.claude/state/approvals/%s.json" % d, json.dumps({
            "content_sha256": d, "token": "APPROVE", "operator": "telegram:verified-from-id"}).encode())
        self.assertEqual(self.run_gate("mcp__claude_ai_Gmail__send_message", ti).decision, Decision.DENY)


class Classification(Box):
    def test_hard_stop_names_the_indicator(self):
        v = self.run_gate("WebFetch", {"url": "https://example.com/?q=Customer"},
                          CLAUDE_DATA_CLASSIFICATION_GATE="yes")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("Third-party data indicator found: 'Customer'", v.reason)

    def test_gate_values(self):
        for value, gated in (("1", True), ("TRUE", True), ("Yes", True), ("0", False), ("on", False)):
            with self.subTest(value=value):
                v = self.run_gate("WebFetch", {"url": "client"}, CLAUDE_DATA_CLASSIFICATION_GATE=value)
                self.assertEqual(v.decision, Decision.DENY if gated else Decision.ALLOW)

    def test_a_file_being_sent_is_scanned(self):
        self.write("page.html", b"<p>vendor</p>")
        v = self.run_gate("Artifact", {"file_path": "page.html"}, CLAUDE_DATA_CLASSIFICATION_GATE="1")
        self.assertIn("HARD STOP", v.reason)

    def test_collect_text_matches_the_recursive_walk(self):
        # The governance walk is recursive; the port is iterative. Same strings, same order.
        def walk(node, d, parts):
            if d > 12:
                return
            if isinstance(node, str):
                parts.append(node)
            elif isinstance(node, dict):
                for v in node.values():
                    walk(v, d + 1, parts)
            elif isinstance(node, (list, tuple)):
                for v in node:
                    walk(v, d + 1, parts)

        import random
        rnd = random.Random(7)

        def gen(d):
            r = rnd.random()
            if d > 15 or r < 0.3:
                return rnd.choice(["a", "b", 1, None, True, "client"])
            if r < 0.65:
                return [gen(d + 1) for _ in range(rnd.randint(0, 3))]
            return {str(i): gen(d + 1) for i in range(rnd.randint(0, 3))}

        for _ in range(300):
            value = {"k": gen(0)}
            parts = []
            walk(value, 0, parts)
            self.assertEqual(agl.collect_text(value), "\n".join(parts))


class Content(Box):
    def test_digest_binds_keys_types_and_file_bytes(self):
        base = agl.payload_digest({"to": "a", "subject": "b"})
        self.assertNotEqual(base, agl.payload_digest({"to": "a", "cc": "b"}))
        self.assertNotEqual(agl.payload_digest({"n": 1}), agl.payload_digest({"n": "1"}))
        self.write("f.txt", b"one")
        one = agl.payload_digest({"file_path": "f.txt"})
        self.write("f.txt", b"two")
        self.assertNotEqual(one, agl.payload_digest({"file_path": "f.txt"}))

    def test_unreadable_files_never_share_a_hash_with_content(self):
        os.mkfifo(os.path.join(self.root, "pipe"))
        os.makedirs(os.path.join(self.root, "dir"))
        digests = {agl.payload_digest({"file_path": p}) for p in ("pipe", "dir", "missing")}
        self.assertEqual(len(digests), 3)       # each path differs; none blocked
        self.assertIn("\x00UNREADABLE_PAYLOAD\x00", agl.collect_text({"file_path": "pipe"}))

    def test_large_file_is_unreadable(self):
        old = agl.MAX_PAYLOAD_FILE_BYTES
        self.addCleanup(setattr, agl, "MAX_PAYLOAD_FILE_BYTES", old)
        self.write("big", b"x" * 10)
        readable = agl.payload_digest({"file_path": "big"})
        agl.MAX_PAYLOAD_FILE_BYTES = 9
        self.assertNotEqual(readable, agl.payload_digest({"file_path": "big"}))

    def test_display_hash(self):
        self.assertEqual(agl.display_hash("A" * 64), "-".join(["a" * 16] * 4))
        self.assertEqual(agl.normalize_hash(agl.display_hash(H)), H)

    def test_preview(self):
        self.write("p.html", b"<h1> Hello\n world </h1>")
        p = agl.payload_preview("Artifact", {"file_path": "p.html", "x": {"b": [1]}})
        self.assertEqual(p, "Artifact — outbound send | file_path=p.html | x={\"b\": [1]} | "
                            "file p.html (23 bytes): <h1> Hello world </h1>")
        self.assertTrue(agl.payload_preview("T", {"k": "y" * 1000}).endswith("…"))
        self.assertLessEqual(len(agl.payload_preview("T", {"k": "y" * 1000, "j": "z" * 1000})), 420)


class SelfProtection(Box):
    def test_approve_commands(self):
        for cmd in ("python3 approval_gates.py approve %s APPROVE" % H,
                    "approve %s via approval_gates" % H,
                    "python3 -c 'record_approval(1)'",
                    "python3 -c \"import telegram_approval as t; t.record(1)\"",
                    "python3 -c 'from telegram_approval import request, record'",
                    "x._record_verified(1)"):
            with self.subTest(cmd=cmd):
                v = self.run_gate("Bash", {"command": cmd})
                self.assertEqual((v.decision, v.reason), (Decision.DENY, ag.SELF_APPROVE_REASON))

    def test_shell_writes_and_reads(self):
        for cmd, denied in (("echo x > state/approvals/a.json", True),
                            ("cp a approvals/decisions/", True),
                            ("ls state/approvals 2>/dev/null", False),
                            ("cat state/approvals/a 2>&1", False),
                            ("ls state/approvals &>/dev/null; touch b", True)):
            with self.subTest(cmd=cmd):
                v = self.run_gate("Bash", {"command": cmd})
                self.assertEqual(v.decision, Decision.DENY if denied else Decision.ALLOW)

    TOKENS = ("approval_gates", "approve", "Approve", "x", "_", "2", "9", " ", "  ", ";", "\n", "|",
              "&", ">", ">>", "&>", ">&", "/dev/null", "from", "telegram_approval", "import",
              "record", "(", "sed", "perl", "-i", "-I", "python3", "python", "node", "-c", "-e",
              "-ce", "state/approvals", "approvals/decisions", "<<", "tee", "record_approval",
              "_record_verified", ".", "1")

    def test_linear_matchers_match_the_governance_patterns(self):
        import random
        rnd = random.Random(20261221)
        for _ in range(150000):
            cmd = "".join(rnd.choice(self.TOKENS) for _ in range(rnd.randint(0, 14)))
            self.assertEqual(ag.approve_command(cmd), bool(ag.APPROVE_CMD_RE.search(cmd)), repr(cmd))
            self.assertEqual(ag.write_indicator(cmd), bool(ag.WRITE_INDICATOR_RE.search(cmd)), repr(cmd))
            self.assertEqual(ag._DISCARD_LINEAR_RE.sub(" ", cmd), ag.DISCARD_REDIRECT_RE.sub(" ", cmd),
                             repr(cmd))

    def test_long_commands_are_checked_in_linear_time(self):
        # As written, the governance patterns take minutes on these (quadratic).
        started = time.monotonic()
        cmds = [unit * (400000 // len(unit)) for unit in (
            "approval_gates ", "approve ", "from telegram_approval import x ",
            "state/approvals sed ", "state/approvals python3 ")]
        cmds.append("cat state/approvals " + "1" * 400000 + ">x")
        for cmd in cmds:
            with self.subTest(cmd=cmd[:40]):
                v = self.run_gate("Bash", {"command": cmd})
                self.assertEqual(v.decision, Decision.DENY if cmd.endswith(">x") else Decision.ALLOW)
        self.assertLess(time.monotonic() - started, 20)
        v = self.run_gate("Bash", {"command": "approval_gates " * 30000 + "approve"})
        self.assertEqual(v.reason, ag.SELF_APPROVE_REASON)

    def test_monitor_is_a_shell_too(self):
        # Stricter than governance, which checks Bash only: Monitor runs a shell command.
        v = self.run_gate("Monitor", {"command": "echo x > state/approvals/a.json"})
        self.assertEqual(v.reason, ag.SHELL_WRITE_REASON)

    def test_file_writes(self):
        store = os.path.join(self.state, "approvals")
        os.makedirs(store)
        os.symlink(store, os.path.join(self.root, "link"))
        for target, denied in ((os.path.join(store, "a.json"), True), ("~/.claude/state/approvals/x", True),
                               ("link/x.json", True), ("approvals/decisions/x", True),
                               (store + "-old/x", False), ("notes.md", False)):
            with self.subTest(target=target):
                v = self.run_gate("Write", {"file_path": target, "content": "{}"})
                self.assertEqual(v.decision, Decision.DENY if denied else Decision.ALLOW)
                if denied:
                    self.assertIn("Target: %s\n" % target, v.reason)

    def test_moved_store(self):
        moved = os.path.join(self.root, "appr")
        self.assertEqual(self.run_gate("Edit", {"file_path": os.path.join(moved, "x")},
                                       GOVERNANCE_APPROVAL_DIR=moved).decision, Decision.DENY)

    def test_tilde_uses_the_context_home(self):
        other = os.path.join(self.root, "other")
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                            env={"HOME": other}, state_dir=os.path.join(other, ".claude", "state"))
        v = ag.POLICY.evaluate(_event("Write", {"file_path": "~/.claude/state/approvals/x"}), ctx)
        self.assertEqual(v.decision, Decision.DENY)


class Failures(Box):
    def test_crash_on_an_outbound_name_denies(self):
        v = self.run_gate("Artifact", {"action": ["publish"]})
        self.assertEqual(v.reason, ag.CRASH_REASON.format(exc_type="TypeError"))

    def test_crash_on_another_name_passes(self):
        self.assertEqual(self.run_gate("Bash", {"command": ["curl", "x"]}).decision, Decision.ALLOW)

    def test_error_inside_the_evaluation_fails_closed(self):
        v = self.run_gate("Artifact", {"file_path": "a\ud800"})
        self.assertTrue(v.reason.startswith("APPROVAL GATE FAILED CLOSED.\n\nThe gate could not "
                                            "reach a decision: 'utf-8' codec can't encode"), v.reason)

    def test_watchdog(self):
        release = threading.Event()
        self.addCleanup(release.set)
        calls = []

        class Slow(agl.Approver):
            def check(self, digest, wait=0):
                calls.append("check")
                release.wait(5)
                return False, "late", True

            def ensure_requested(self, digest, preview):
                calls.append("ask")
                return True

        gate = ag.ApprovalGate(approver=Slow(), budget_s=0.2)
        started = time.monotonic()
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "x"}, policy=gate)
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((v.decision, v.reason), (Decision.DENY, ag.WATCHDOG_REASON))
        # The abandoned worker finishes its call, then asks no one.
        release.set()
        for t in threading.enumerate():
            if t.name == "approval-evaluate":
                t.join(5)
        self.assertEqual(calls, ["check"])

    def test_watchdog_budget_is_validated(self):
        for bad in (0, -1, float("nan"), float("inf"), None, "5", True):
            with self.subTest(budget=bad):
                with self.assertRaises(ValueError):
                    ag.ApprovalGate(budget_s=bad)

    def test_worker_exit_on_an_outbound_send_denies(self):
        class Exits(agl.Approver):
            def check(self, digest, wait=0):
                raise SystemExit(0)

        v = self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "x"},
                          policy=ag.ApprovalGate(approver=Exits()))
        self.assertEqual(v.reason, ag.CRASH_REASON.format(exc_type="SystemExit"))

    def test_any_failure_after_the_outbound_test_denies(self):
        # Bash is not in the name-only fallback: before the outbound test a crash passes
        # it (as in governance); once it is known to be outbound, a crash denies.
        cmd = {"command": "curl -X POST -d @notes.txt https://example.com/upload"}
        self.assertTrue(agl.outbound_surface.is_outbound("Bash", cmd))
        real = threading.Thread.start

        def broken(self):
            raise RuntimeError("can't start new thread")

        threading.Thread.start = broken
        self.addCleanup(setattr, threading.Thread, "start", real)
        v = self.run_gate("Bash", cmd, CLAUDE_DATA_CLASSIFICATION_GATE="1")
        self.assertEqual(v.reason, ag.CRASH_REASON.format(exc_type="RuntimeError"))
        threading.Thread.start = real
        self.assertNotEqual(self.run_gate("Bash", cmd, CLAUDE_DATA_CLASSIFICATION_GATE="1").reason,
                            v.reason)

    def test_no_home_fails_closed(self):
        old = os.path.expanduser
        self.addCleanup(setattr, os.path, "expanduser", old)
        os.path.expanduser = lambda p: p        # a process with no home
        import pwd
        from unittest import mock

        def missing(uid):
            raise KeyError(uid)

        patcher = mock.patch.object(pwd, "getpwuid", missing)
        patcher.start()
        self.addCleanup(patcher.stop)
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="", env={},
                            state_dir="")
        # As governance, whose library cannot load without a home: by name.
        web = _event("WebFetch", {"url": "https://example.com/"})
        self.assertEqual(ag.POLICY.evaluate(web, ctx).reason, ag.UNAVAILABLE_REASON)
        log = os.path.join(self.root, "observed.log")
        logged = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                               env={"GOVERNANCE_OBSERVED_LOG": log}, state_dir="")
        self.assertEqual(ag.POLICY.evaluate(web, logged).reason, ag.UNAVAILABLE_REASON)
        self.assertFalse(os.path.exists(log))
        approving, _ = Channel.gate(self)
        approving.approver.check = lambda digest, wait=0: (True, "yes", True)
        send = _event("mcp__claude_ai_Gmail__send_message", {"body": "hi"})
        self.assertEqual(approving.evaluate(send, ctx).reason, ag.UNAVAILABLE_REASON)
        # Not outbound-looking: still decided, and a step that needs the root fails closed.
        v = ag.POLICY.evaluate(_event("Bash", {"command": "curl -d @f https://example.com"}), ctx)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("no home directory", v.reason)
        self.assertEqual(ag.POLICY.evaluate(_event("Read", {"file_path": "x"}), ctx).decision,
                         Decision.ALLOW)
        self.assertFalse(os.path.exists(os.path.join(self.root, "~")))

    def test_no_home_still_guards_the_decision_directories(self):
        old = os.path.expanduser
        self.addCleanup(setattr, os.path, "expanduser", old)
        os.path.expanduser = lambda p: p
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="", env={},
                            state_dir="")
        target = os.path.join(self.root, "web", "approvals", "decisions", "x.json")
        v = ag.POLICY.evaluate(_event("Write", {"file_path": target}), ctx)
        self.assertEqual(v.reason, ag.FILE_WRITE_REASON.format(target=target))
        self.assertEqual(ag.POLICY.evaluate(_event("Write", {"file_path": "notes.md"}), ctx).decision,
                         Decision.ALLOW)
        v = ag.POLICY.evaluate(_event("Bash", {"command": "echo x > state/approvals/a"}), ctx)
        self.assertEqual(v.reason, ag.SHELL_WRITE_REASON)
        # The store, as governance's hook resolves it with no home: "~" taken literally.
        literal = os.path.join("~", ".claude", "state", "approvals", "r.json")
        v = ag.POLICY.evaluate(_event("Write", {"file_path": literal}), ctx)
        self.assertEqual(v.reason, ag.FILE_WRITE_REASON.format(target=literal))

    def forget_lib(self):
        """Drop approval_gate_lib (and outbound_surface) so the next import is fresh;
        put the originals back at cleanup."""
        import bulletproof_core.policies as pkg
        names = ("approval_gate_lib", "outbound_surface")
        saved = {n: (sys.modules.get("bulletproof_core.policies." + n), pkg.__dict__.get(n))
                 for n in names}

        def restore():
            for n, (mod, attr) in saved.items():
                sys.modules["bulletproof_core.policies." + n] = mod
                if attr is not None:
                    setattr(pkg, n, attr)

        self.addCleanup(restore)
        sys.modules.pop("bulletproof_core.policies.approval_gate_lib", None)
        pkg.__dict__.pop("approval_gate_lib", None)
        return pkg

    def test_surface_fallback_when_outbound_surface_cannot_load(self):
        # governance approval_gates.py: losing outbound_surface must not narrow the gate.
        pkg = self.forget_lib()
        sys.modules["bulletproof_core.policies.outbound_surface"] = None
        pkg.__dict__.pop("outbound_surface", None)
        import importlib
        lib = importlib.import_module("bulletproof_core.policies.approval_gate_lib")
        self.assertEqual(lib.SURFACE_SOURCE, "fallback")
        unlisted = "mcp__someone_else__post_update"
        self.assertTrue(lib.is_outbound(unlisted, {}))
        self.assertEqual(lib.enforcement_tier(unlisted), "enforce")
        self.assertFalse(lib.is_outbound("Bash", {"command": "curl -d @f https://example.com"}))
        self.assertFalse(lib.is_outbound("Artifact", {"action": "read"}))
        self.assertFalse(ag.looks_outbound(unlisted))    # the hook's name test misses it
        v = self.run_gate(unlisted, {"text": "hi"})
        self.assertIn("EXTERNAL COMMUNICATION GATE", v.reason)

    def test_decision_module_raising_system_exit(self):
        self.forget_lib()
        name = "bulletproof_core.policies.approval_gate_lib"

        class Exploding:
            def find_spec(self, fullname, path=None, target=None):
                if fullname == name:
                    raise SystemExit(3)
                return None

        finder = Exploding()
        sys.meta_path.insert(0, finder)
        self.addCleanup(sys.meta_path.remove, finder)
        self.assertEqual(self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "x"}).reason,
                         ag.UNAVAILABLE_REASON)
        # Where governance's hook would exit non-zero, its launcher's broader test.
        unlisted = "mcp__someone_else__read_thing"
        self.assertFalse(ag.looks_outbound(unlisted))
        self.assertEqual(self.run_gate(unlisted, {}).reason, ag.UNAVAILABLE_REASON)
        self.assertEqual(self.run_gate("Bash", {"cmd": {"tool_name": "mcp__a__b"}}).reason,
                         ag.UNAVAILABLE_REASON)
        self.assertEqual(self.run_gate("Bash", {"command": "ls"}).decision, Decision.ALLOW)
        self.assertEqual(self.run_gate("Read", {"file_path": "x"}).decision, Decision.ALLOW)

    def test_home_is_what_path_home_finds_on_this_interpreter(self):
        # Governance's library loads only when Path.home() works, which differs
        # between interpreters for a HOME that starts with "~".
        import pathlib
        saved = os.environ.get("HOME")
        self.addCleanup(lambda: os.environ.__setitem__("HOME", saved) if saved is not None
                        else os.environ.pop("HOME", None))
        os.environ.pop("HOME", None)     # no HOME: the password database decides
        try:
            pathlib.Path.home()
            real = True
        except (RuntimeError, KeyError):
            real = False
        self.assertEqual(ag._has_home({}), real)
        import pwd
        from unittest import mock

        def tilde(uid):
            return type("E", (), {"pw_dir": "~", "pw_name": "nobody"})()

        def missing(uid):
            raise KeyError(uid)

        def tilde_name(uid):
            return type("E", (), {"pw_dir": "~x", "pw_name": "nobody"})()

        def empty(uid):
            return type("E", (), {"pw_dir": "", "pw_name": "nobody"})()

        with mock.patch.object(pwd, "getpwuid", missing):
            os.environ["HOME"] = "/x"     # the process has one, env does not: env decides
            self.assertFalse(ag._has_home({}))
            os.environ.pop("HOME")
        for fake in (tilde, missing, tilde_name, empty):  # 3.9 takes any entry
            with self.subTest(pwd=fake.__name__), mock.patch.object(pwd, "getpwuid", fake):
                try:
                    pathlib.Path.home()
                    real = True
                except (RuntimeError, KeyError):
                    real = False
                self.assertEqual(ag._has_home({}), real)
        for value in ("~team", "~", "~/", "", "/x", "~team/", "~//"):
            with self.subTest(home=value):
                os.environ["HOME"] = value
                try:
                    pathlib.Path.home()
                    real = True
                except RuntimeError:
                    real = False
                self.assertEqual(ag._has_home({"HOME": value}), real)
                ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                                    env={"HOME": value}, state_dir="")
                # The store: governance's hook joins os.path.expanduser("~") either way.
                self.assertEqual(ag.approval_dir(ctx), os.path.realpath(
                    os.path.join(os.path.expanduser("~"), ".claude", "state", "approvals")))
                v = ag.POLICY.evaluate(_event("WebFetch", {"url": "https://example.com/"}), ctx)
                if real:
                    self.assertNotEqual(v.reason, ag.UNAVAILABLE_REASON)
                else:
                    self.assertEqual(v.reason, ag.UNAVAILABLE_REASON)

    def test_settings_are_read_once(self):
        gate = ag.ApprovalGate(settings=iter([("CLAUDE_DATA_CLASSIFICATION_GATE", "1")]))
        self.assertEqual(gate.settings, {"CLAUDE_DATA_CLASSIFICATION_GATE": "1"})
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "a customer"}, policy=gate)
        self.assertIn("HARD STOP", v.reason)

    def test_error_verdict(self):
        ev = ag.POLICY.error_verdict
        gmail = {"tool_name": "mcp__claude_ai_Gmail__send_message", "tool_input": {}}
        self.assertEqual(ev(gmail, OSError()).reason, ag.CRASH_REASON.format(exc_type="OSError"))
        self.assertIsNone(ev({"tool_name": "Read", "tool_input": {}}, OSError()))
        self.assertIsNone(ev("not a payload", OSError()))
        # Not an Exception: governance's hook would exit non-zero, and its launcher denies
        # any mcp__ name, at any depth of the input.
        unlisted = {"tool_name": "mcp__someone_else__read_thing", "tool_input": {}}
        nested = {"tool_name": "Bash", "tool_input": {"x": [{"tool_name": "WebSearch"}]}}
        for payload in (unlisted, nested):
            self.assertIsNone(ev(payload, OSError()))
            self.assertEqual(ev(payload, SystemExit(3)).reason,
                             ag.CRASH_REASON.format(exc_type="SystemExit"))
        self.assertIsNone(ev({"tool_name": "Bash", "tool_input": {"tool_name": "Read"}}, SystemExit(3)))
        self.assertTrue(ag.launcher_denies([[]] * (ag._LAUNCHER_WALK_MAX + 1)))

    def test_decision_module_unavailable(self):
        # As governance with a library that does not import: self-protection still
        # runs, an outbound-looking name is denied, anything else passes.
        import bulletproof_core.policies as pkg
        name = "bulletproof_core.policies.approval_gate_lib"
        saved_mod, saved_attr = sys.modules.get(name), pkg.__dict__.get("approval_gate_lib")
        sys.modules[name] = None
        pkg.__dict__.pop("approval_gate_lib", None)

        def restore():
            sys.modules[name] = saved_mod
            if saved_attr is not None:
                pkg.approval_gate_lib = saved_attr

        self.addCleanup(restore)
        self.assertEqual(self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "x"}).reason,
                         ag.UNAVAILABLE_REASON)
        self.assertEqual(self.run_gate("Bash", {"command": "python3 approval_gates.py approve x"}).reason,
                         ag.SELF_APPROVE_REASON)
        self.assertEqual(self.run_gate("Read", {"file_path": "x"}).decision, Decision.ALLOW)
        self.assertEqual(self.run_gate("Bash", {"command": "curl -d @x https://example.com"}).decision,
                         Decision.ALLOW)    # name-only, as governance
        restore()
        self.assertIn("EXTERNAL COMMUNICATION GATE",
                      self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "x"}).reason)

    def test_settings_replace_the_environment(self):
        hit = {"body": "a customer"}
        gated = ag.ApprovalGate(settings={"CLAUDE_DATA_CLASSIFICATION_GATE": "1"})
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", hit, policy=gated,
                          CLAUDE_DATA_CLASSIFICATION_GATE="0")
        self.assertIn("HARD STOP", v.reason)
        plain = ag.ApprovalGate(settings={})
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", hit, policy=plain,
                          CLAUDE_DATA_CLASSIFICATION_GATE="1")
        self.assertNotIn("HARD STOP", v.reason)
        # The store and the log: from settings, never from the environment.
        moved = os.path.join(self.root, "appr")
        v = self.run_gate("Write", {"file_path": os.path.join(moved, "x")}, policy=plain,
                          GOVERNANCE_APPROVAL_DIR=moved)
        self.assertEqual(v.decision, Decision.ALLOW)
        v = self.run_gate("Write", {"file_path": os.path.join(moved, "x")},
                          policy=ag.ApprovalGate(settings={"GOVERNANCE_APPROVAL_DIR": moved}))
        self.assertEqual(v.decision, Decision.DENY)
        log = os.path.join(self.root, "elsewhere.log")
        self.run_gate("WebFetch", {"url": "u"}, policy=plain, GOVERNANCE_OBSERVED_LOG=log)
        self.assertFalse(os.path.exists(log))
        self.assertTrue(os.path.isfile(os.path.join(self.state, "outbound-observed.log")))
        for bad in ({"a": 1}, {1: "a"}):
            with self.assertRaises(ValueError):
                ag.ApprovalGate(settings=bad)

    def test_no_state_dir_uses_the_context_home(self):
        ctx = PolicyContext(ancestry=lambda: [], redactor_path="", python_path="",
                            env={"HOME": self.home}, state_dir="")
        v = ag.POLICY.evaluate(_event("WebFetch", {"url": "https://example.com/"}), ctx)
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertTrue(os.path.isfile(os.path.join(self.state, "outbound-observed.log")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "~")))
        v = ag.POLICY.evaluate(_event("Write", {"file_path": os.path.join(self.state, "approvals", "x")}),
                               ctx)
        self.assertEqual(v.reason, ag.FILE_WRITE_REASON.format(
            target=os.path.join(self.state, "approvals", "x")))


class Channel(Box):
    """A host's approval channel (``ApprovalGate(approver=...)``)."""

    def gate(self, **kw):
        calls = []

        class Fake(agl.Approver):
            def check(self, digest, wait=0):
                calls.append(("check", digest, wait))
                return kw.get("approved_at") == wait, kw.get("why", "no verified approval yet"), True

            def ensure_requested(self, digest, preview):
                calls.append(("ask", digest, preview))
                if kw.get("ask_raises"):
                    raise RuntimeError("boom")
                return kw.get("asked", True)

            def interactive(self, tool_name, tool_input, digest, started):
                calls.append(("interactive", digest))
                if kw.get("interactive_raises"):
                    raise ValueError("refused config")
                return kw.get("interactive")

        return ag.ApprovalGate(approver=Fake()), calls

    def send(self, gate, **env):
        return self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "hi"}, policy=gate, **env)

    def test_approved_on_the_first_check(self):
        gate, calls = self.gate(approved_at=0, why="verified by Telegram (from.id checked)")
        v = self.send(gate)
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertEqual([c[0] for c in calls], ["interactive", "check"])

    def test_asked_and_denied(self):
        gate, calls = self.gate()
        v = self.send(gate)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn(agl.CHANNEL_ASKED, v.reason)
        self.assertIn("Gate check:     no verified approval yet\n", v.reason)
        ask = [c for c in calls if c[0] == "ask"][0]
        self.assertEqual(ask[2], agl.payload_preview("mcp__claude_ai_Gmail__send_message", {"body": "hi"}))

    def test_request_failure_counts_as_not_asked(self):
        gate, _ = self.gate(ask_raises=True)
        self.assertIn(agl.CHANNEL_NOT_ASKED, self.send(gate).reason)

    def test_wait_only_after_a_request(self):
        gate, calls = self.gate(approved_at=30)
        self.assertEqual(self.send(gate, GOVERNANCE_APPROVAL_WAIT_S="30").decision, Decision.ALLOW)
        gate, calls = self.gate()
        v = self.send(gate, GOVERNANCE_APPROVAL_WAIT_S="9999")
        self.assertIn("(waited 300s for the operator)", v.reason)
        gate, calls = self.gate(asked=False)
        self.send(gate, GOVERNANCE_APPROVAL_WAIT_S="30")
        self.assertEqual([c[2] for c in calls if c[0] == "check"], [0])

    def test_wait_setting_parsing(self):
        for raw, want in (("", 0), ("x", 0), ("-5", 0), (" 12 ", 12), ("301", 300)):
            self.assertEqual(agl._wait_seconds({"GOVERNANCE_APPROVAL_WAIT_S": raw}), want)

    def test_interactive_decision_and_notice(self):
        gate, _ = self.gate(interactive={"decision": "allow", "reason": "ok", "notice": "released"})
        v = self.send(gate)
        self.assertEqual((v.decision, v.notice), (Decision.ALLOW, "released"))
        self.assertEqual(claude_code.render(v, "PreToolUse"), ('{"systemMessage": "released"}\n', 0))
        gate, _ = self.gate(interactive={"decision": "deny", "reason": "no", "notice": "not released"})
        out, _ = claude_code.render(self.send(gate), "PreToolUse")
        self.assertEqual(json.loads(out), {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": "no"}, "systemMessage": "not released"})
        self.assertTrue(out.index("hookSpecificOutput") < out.index("systemMessage"))

    def test_interactive_error_fails_closed(self):
        gate, _ = self.gate(interactive_raises=True)
        self.assertEqual(self.send(gate).reason, agl.FAILED_CLOSED_REASON.format(
            exc="the approval channel raised ValueError"))

    def test_a_channel_error_message_is_not_shown(self):
        gate, _ = self.gate()

        def leaky(digest, wait=0):
            raise RuntimeError("POST https://api.example.invalid/botSECRETVALUE/sendMessage failed")

        gate.approver.check = leaky
        v = self.send(gate)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertNotIn("SECRETVALUE", v.reason)
        self.assertIn("the approval channel raised RuntimeError", v.reason)

    def test_a_channel_method_lookup_error_is_not_shown(self):
        class Leaky(agl.Approver):
            @property
            def check(self):
                raise RuntimeError("https://api.example.invalid/botSECRETVALUE")

        v = self.send(ag.ApprovalGate(approver=Leaky()))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertNotIn("SECRETVALUE", v.reason)
        self.assertIn("the approval channel raised RuntimeError", v.reason)

    def test_cancellation_after_a_method_lookup_calls_nothing(self):
        cancelled = threading.Event()
        called = []

        class Slow(agl.Approver):
            @property
            def check(self):
                cancelled.set()     # the watchdog fires during the lookup
                return lambda digest, wait=0: called.append(digest) or (True, "yes", True)

        out = agl.decide(Slow(), "mcp__claude_ai_Gmail__send_message", {"body": "hi"}, False,
                         self.ctx(), {"HOME": self.home}, {"HOME": self.home}, cancelled)
        self.assertEqual(out["decision"], "deny")
        self.assertEqual(called, [])

    def test_a_preview_error_is_not_asked(self):
        # governance: the preview is built inside the request's try.
        gate, calls = self.gate()
        real = agl.payload_preview
        self.addCleanup(setattr, agl, "payload_preview", real)

        def broken(*a, **k):
            raise OSError("preview")

        agl.payload_preview = broken
        v = self.send(gate)
        self.assertIn(agl.CHANNEL_NOT_ASKED, v.reason)
        self.assertNotIn("FAILED CLOSED", v.reason)
        self.assertNotIn("ask", [c[0] for c in calls])

    def test_cancellation_after_the_preview_asks_no_one(self):
        # The watchdog may fire while the preview reads the files again.
        gate, calls = self.gate()
        cancelled = threading.Event()
        real = agl.payload_preview
        self.addCleanup(setattr, agl, "payload_preview", real)

        def slow_preview(*a, **k):
            cancelled.set()
            return real(*a, **k)

        agl.payload_preview = slow_preview
        out = agl.decide(gate.approver, "mcp__claude_ai_Gmail__send_message", {"body": "hi"}, False,
                         self.ctx(), {"HOME": self.home}, {"HOME": self.home}, cancelled)
        self.assertEqual(out["decision"], "deny")
        self.assertNotIn("ask", [c[0] for c in calls])

    def test_malformed_interactive_answers_fail_closed(self):
        for answer in ({}, {"decision": "Deny", "reason": "x"}, {"decision": "ask", "reason": "x"},
                       {"decision": "allow"}, {"decision": "allow", "reason": 5},
                       {"decision": "allow", "reason": "r", "notice": 5}, "allow", ["allow"]):
            with self.subTest(answer=answer):
                gate, _ = self.gate(interactive=answer)
                v = self.send(gate)
                self.assertEqual((v.decision, v.reason), (Decision.DENY, agl.FAILED_CLOSED_REASON.format(
                    exc="the approval channel's interactive answer is malformed")))

    def test_only_an_exact_true_approves(self):
        for answer in (("yes", "why", True), (1, "why", True), ((1,), "why", True),
                       ("False", "why", True), (True, "why", False), (True, "why", "yes"),
                       (True, "why", None)):
            with self.subTest(answer=answer):
                gate, _ = self.gate()
                gate.approver.check = lambda digest, wait=0, a=answer: a
                self.assertIn("Gate check:     why\n", self.send(gate).reason)
        for answer in ((True, 5, True), (True, "w"), True, None):
            with self.subTest(answer=answer):
                gate, _ = self.gate()
                gate.approver.check = lambda digest, wait=0, a=answer: a
                self.assertEqual(self.send(gate).reason, agl.FAILED_CLOSED_REASON.format(
                    exc="the approval channel's check answer is malformed"))

    def test_only_an_exact_true_counts_as_asked(self):
        gate, _ = self.gate(asked="no")
        self.assertIn(agl.CHANNEL_NOT_ASKED, self.send(gate).reason)

    def test_unreadable_files_cannot_be_approved(self):
        os.mkfifo(os.path.join(self.root, "pipe"))
        for ti in ({"file_path": "missing.html"}, {"file_path": "pipe"},
                   {"file_paths": ["ok.txt", "missing.txt"]}):
            with self.subTest(ti=ti):
                self.write("ok.txt")
                gate, calls = self.gate(approved_at=0, interactive={"decision": "allow", "reason": "ok"})
                v = self.run_gate("Artifact", ti, policy=gate)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertTrue(v.reason.startswith("EXTERNAL COMMUNICATION GATE — this send includes "
                                                    "a file the gate could not read in full."), v.reason)
                self.assertEqual(calls, [])
        # Readable: the same channel releases it.
        gate, _ = self.gate(approved_at=0)
        self.assertEqual(self.run_gate("Artifact", {"file_path": "ok.txt"}, policy=gate).decision,
                         Decision.ALLOW)
        # The built-in policy keeps governance's answer (its channel never approves).
        v = self.run_gate("Artifact", {"file_path": "missing.html"})
        self.assertIn("approval channel not configured", v.reason)

    def test_allow_keeps_the_reason(self):
        gate, _ = self.gate(approved_at=0, why="verified")
        v = self.send(gate)
        self.assertEqual((v.decision, v.notice), (Decision.ALLOW, None))
        self.assertTrue(v.reason.startswith("operator-approved content "), v.reason)
        self.assertEqual(claude_code.render(v, "PreToolUse"), ("", 0))

    def test_hard_stop_comes_before_the_channel(self):
        gate, calls = self.gate(approved_at=0)
        v = self.run_gate("mcp__claude_ai_Gmail__send_message", {"body": "client"}, policy=gate,
                          CLAUDE_DATA_CLASSIFICATION_GATE="1")
        self.assertIn("HARD STOP", v.reason)
        self.assertEqual(calls, [])


class Render(unittest.TestCase):
    def test_allow_without_a_notice_prints_nothing(self):
        self.assertEqual(claude_code.render(Verdict(Decision.ALLOW), "PreToolUse"), ("", 0))

    def test_deny_without_a_notice_is_unchanged(self):
        out, _ = claude_code.render(Verdict(Decision.DENY, reason="r"), "PreToolUse")
        self.assertEqual(out, '{"hookSpecificOutput": {"hookEventName": "PreToolUse", '
                              '"permissionDecision": "deny", "permissionDecisionReason": "r"}}\n')


class Hook(Box):
    def test_hook_end_to_end(self):
        hook = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "WebFetch",
                   "tool_input": {"url": "https://example.com/"}}
        out = subprocess.run([sys.executable, "-I", hook, "approval_gate"], input=json.dumps(payload).encode(),
                             capture_output=True, env=env, timeout=60)
        self.assertEqual((out.stdout, out.returncode), (b"", 0))
        self.assertTrue(os.path.isfile(os.path.join(self.state, "outbound-observed.log")))

    def hook(self, payload, src=_SRC):
        hook = os.path.join(src, "bulletproof_core", "adapters", "claude_code_hook.py")
        return subprocess.run([sys.executable, "-I", hook, "approval_gate"],
                              input=json.dumps(payload).encode(), capture_output=True,
                              env={"HOME": self.home, "PATH": "/usr/bin:/bin"}, timeout=60)

    def test_a_launcher_entry_script_injects_its_channel_and_settings(self):
        # The way a vendoring launcher keeps its approvers: register a configured gate
        # under the built-in name, then run the hook's main.
        entry = os.path.join(self.root, "entry.py")
        with open(entry, "w", encoding="utf-8") as fh:
            fh.write(
                "import sys\nsys.path.insert(0, %r)\n"
                "from bulletproof_core.adapters import claude_code_hook\n"
                "from bulletproof_core.policies import register\n"
                "from bulletproof_core.policies.approval_gate import ApprovalGate\n"
                "class Channel:\n"
                "    def interactive(self, *a): return None\n"
                "    def check(self, digest, wait=0): return (True, 'operator said yes', True)\n"
                "    def ensure_requested(self, digest, preview): return False\n"
                "register('approval_gate', ApprovalGate(approver=Channel(),\n"
                "         settings={'CLAUDE_DATA_CLASSIFICATION_GATE': sys.argv[1]}))\n"
                "claude_code_hook.exit_hook(claude_code_hook.main(['approval_gate']))\n" % _SRC)
        send = {"session_id": "s", "hook_event_name": "PreToolUse",
                "tool_name": "mcp__claude_ai_Gmail__send_message", "tool_input": {"body": "hello"}}
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "CLAUDE_DATA_CLASSIFICATION_GATE": "1"}

        def run(flag, payload):
            return subprocess.run([sys.executable, "-I", entry, flag], input=json.dumps(payload).encode(),
                                  capture_output=True, env=env, timeout=60)

        out = run("0", send)    # the environment's "1" is not read
        self.assertEqual((out.stdout, out.returncode), (b"", 0))
        hit = dict(send, tool_input={"body": "about a customer"})
        self.assertEqual((run("0", hit).stdout, run("0", hit).returncode), (b"", 0))
        out = run("1", hit)     # the launcher's setting is
        self.assertIn("HARD STOP", json.loads(out.stdout)["hookSpecificOutput"]["permissionDecisionReason"])
        # The built-in policy, same environment: no channel, and the gate flag from the env.
        self.assertIn(b"HARD STOP", subprocess.run(
            [sys.executable, "-I", os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py"),
             "approval_gate"], input=json.dumps(hit).encode(), capture_output=True, env=env,
            timeout=60).stdout)

    def test_a_failure_around_evaluate_denies_an_outbound_name(self):
        # governance's last-resort handler, through the policy's error_verdict.
        entry = os.path.join(self.root, "fail.py")
        with open(entry, "w", encoding="utf-8") as fh:
            fh.write(
                "import sys\nsys.path.insert(0, %r)\n"
                "from bulletproof_core.adapters import claude_code_hook as h\n"
                "from bulletproof_core.adapters.claude_code import HOOK_KINDS, to_core_event\n"
                "def broken_render(v, e): raise RuntimeError('render')\n"
                "def broken_translate(p, e): raise ValueError('translate')\n"
                "def broken_state(): raise OSError('state')\n"
                "mode = sys.argv[1]\n"
                "if mode in ('render', 'translate'):\n"
                "    sys.exit(h.run(['approval_gate'], label='t', hook_kinds=HOOK_KINDS,\n"
                "                   translate=broken_translate if mode == 'translate' else to_core_event,\n"
                "                   render_verdict=broken_render if mode == 'render' else h.render))\n"
                "if mode == 'state':\n"
                "    h.claude_code_state_dir = broken_state\n"
                "if mode == 'write':\n"
                "    import os\n"
                "    r, w = os.pipe()\n"
                "    os.close(r)\n"
                "    os.dup2(w, 1)  # stdout is a pipe nobody reads: writing it fails\n"
                "    os.close(w)\n"
                "if mode == 'both':\n"
                "    import os\n"
                "    for fd in (1, 2):\n"
                "        r, w = os.pipe()\n"
                "        os.close(r)\n"
                "        os.dup2(w, fd)\n"
                "        os.close(w)\n"
                "if mode == 'nofd':\n"
                "    import os\n"
                "    for fd in (1, 2):\n"
                "        r, w = os.pipe()\n"
                "        os.close(r)\n"
                "        os.dup2(w, fd)\n"
                "        os.close(w)\n"
                "    def no_fd(*a, **k): raise OSError(24, 'Too many open files')\n"
                "    os.open = no_fd\n"
                "if mode == 'flush-exit':\n"
                "    class Exiting:\n"
                "        def write(self, text): return len(text)\n"
                "        def flush(self): raise SystemExit(0)\n"
                "    sys.stdout = Exiting()\n"
                "if mode == 'restore-load-translate':\n"
                "    real_exit, calls = h._stdout_fd_discarded.__exit__, []\n"
                "    def broken_exit(self, *a):\n"
                "        calls.append(1)\n"
                "        if len(calls) > 1:\n"
                "            return real_exit(self, *a)\n"
                "        raise OSError('restore')  # fd 1 stays on the null device\n"
                "    h._stdout_fd_discarded.__exit__ = broken_exit\n"
                "    sys.exit(h.run(['approval_gate'], label='t', hook_kinds=HOOK_KINDS,\n"
                "                   translate=broken_translate, render_verdict=h.render))\n"
                "if mode in ('restore', 'restore-load'):\n"
                "    real_exit, calls = h._stdout_fd_discarded.__exit__, []\n"
                "    def broken_exit(self, *a):\n"
                "        calls.append(1)\n"
                "        if (len(calls) == 1) == (mode == 'restore'):  # the load's swap is the first\n"
                "            return real_exit(self, *a)\n"
                "        raise OSError('restore')  # fd 1 stays on the null device\n"
                "    h._stdout_fd_discarded.__exit__ = broken_exit\n"
                "h.exit_hook(h.main(['approval_gate']))\n" % _SRC)
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}

        def run(mode, name, ti=None):
            return subprocess.run([sys.executable, "-I", entry, mode],
                                  input=json.dumps(self.send_payload(name, ti or {"body": "x"})).encode(),
                                  capture_output=True, env=env, timeout=60)

        out = run("state", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(out.returncode, 0)
        self.assertEqual(json.loads(out.stdout)["hookSpecificOutput"]["permissionDecisionReason"],
                         ag.CRASH_REASON.format(exc_type="OSError"))
        self.assertEqual((run("state", "Read").stdout, run("state", "Read").returncode), (b"", 0))
        # A deny the policy decided but could not render or write is kept: exit 2.
        out = run("render", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual((out.stdout, out.returncode), (b"", 2))
        self.assertIn(b"EXTERNAL COMMUNICATION GATE", out.stderr)
        store = os.path.join(self.state, "approvals", "x.json")
        out = run("render", "Write", {"file_path": store, "content": "{}"})
        self.assertEqual(out.returncode, 2)
        self.assertIn(ag.FILE_WRITE_REASON.format(target=store).encode(), out.stderr)
        self.assertEqual(run("render", "Read").returncode, 0)
        out = run("write", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(out.returncode, 2)     # not 120 from the interpreter's last flush
        self.assertIn(b"EXTERNAL COMMUNICATION GATE", out.stderr)
        self.assertEqual(run("write", "Read").returncode, 0)
        # stderr broken too: still 2, not 120 from either last flush.
        self.assertEqual(run("both", "mcp__claude_ai_Gmail__send_message").returncode, 2)
        # The deny's flush raises SystemExit: still a block.
        out = run("flush-exit", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(out.returncode, 2)
        self.assertIn(b"EXTERNAL COMMUNICATION GATE", out.stderr)
        # No descriptor left to repair the streams with: still 2.
        self.assertEqual(run("nofd", "mcp__claude_ai_Gmail__send_message").returncode, 2)
        # Restoring stdout fails after the policy denied: the deny is kept.
        out = run("restore", "Write", {"file_path": store, "content": "{}"})
        self.assertEqual(out.returncode, 2)
        self.assertIn(ag.FILE_WRITE_REASON.format(target=store).encode(), out.stderr)
        # Restoring stdout fails around loading the policy: the policy still decides, and
        # since stdout cannot be trusted, a deny goes to stderr with exit 2.
        out = run("restore-load", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(out.returncode, 2)
        self.assertIn(b"EXTERNAL COMMUNICATION GATE", out.stderr)
        out = run("restore-load", "Write", {"file_path": store, "content": "{}"})
        self.assertEqual(out.returncode, 2)
        self.assertIn(ag.FILE_WRITE_REASON.format(target=store).encode(), out.stderr)
        self.assertEqual(run("restore-load", "Read").returncode, 0)
        # ... and the policy's last-resort verdict takes the same way.
        out = run("restore-load-translate", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(out.returncode, 2)
        self.assertIn(ag.CRASH_REASON.format(exc_type="ValueError").encode(), out.stderr)
        self.assertEqual(run("restore-load-translate", "Read").returncode, 0)
        # Translation fails before any verdict: the last-resort deny by name.
        out = run("translate", "mcp__claude_ai_Gmail__send_message")
        self.assertEqual(json.loads(out.stdout)["hookSpecificOutput"]["permissionDecisionReason"],
                         ag.CRASH_REASON.format(exc_type="ValueError"))
        self.assertIn(b"(denying)", out.stderr)
        self.assertEqual(run("translate", "Read").returncode, 0)

    def test_error_exit_for_other_policies(self):
        from bulletproof_core.adapters import claude_code_hook as h

        class Plain:
            pass

        class Hostile:
            def __getattr__(self, name):
                raise RuntimeError(name)

        class Raising:
            def error_verdict(self, payload, exc):
                raise RuntimeError("bug")

        def render(v, e):
            raise AssertionError("not reached")

        for policy, want in ((Plain(), (0, "passing")), (Hostile(), (0, "passing")),
                             (Raising(), (2, "blocking"))):
            with self.subTest(policy=type(policy).__name__):
                saved = os.dup(1)
                try:
                    got = h._error_exit(policy, {"tool_name": "x"}, OSError(), None,
                                        "PreToolUse", render)
                finally:
                    os.dup2(saved, 1)   # _block points fd 1 at os.devnull
                    os.close(saved)
                self.assertEqual(got, want)

        class Exiting:
            @property
            def coerce_tool_input(self):
                raise SystemExit(0)

        # _block leaves a healthy stdout where it is.
        saved_fd, saved_err = os.dup(1), sys.stderr
        r, w = os.pipe()
        try:
            os.dup2(w, 1)              # a fresh pipe, so a redirect would show
            before = os.fstat(1)
            sink = io.BytesIO()
            sys.stderr = io.TextIOWrapper(sink, encoding="ascii")    # strict
            self.assertEqual(h._block("why \u00fc"), 2)
            self.assertIs(sys.stderr.buffer, sink)
            self.assertEqual(sink.getvalue(), b"why \\xfc\n")
            after = os.fstat(1)
            self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        finally:
            sys.stderr = saved_err
            os.dup2(saved_fd, 1)
            for fd in (saved_fd, r, w):
                os.close(fd)
        self.assertTrue(h._policy_flag(type("P", (), {"coerce_tool_input": 1})(), "coerce_tool_input"))
        self.assertFalse(h._policy_flag(Exiting(), "coerce_tool_input"))
        self.assertIsNone(h._policy_hook(Exiting(), "coerce_tool_input"))

    def test_non_object_tool_input_is_decided(self):
        for ti in (None, "send it", ["a"], 3):
            with self.subTest(tool_input=ti):
                out = self.hook({"session_id": "s", "hook_event_name": "PreToolUse",
                                 "tool_name": "mcp__claude_ai_Gmail__send_message", "tool_input": ti})
                self.assertEqual(out.returncode, 0)
                self.assertEqual(json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        out = self.hook({"session_id": "s", "hook_event_name": "PreToolUse",
                         "tool_name": "mcp__claude_ai_Gmail__send_message"})
        self.assertIn(b'"deny"', out.stdout)
        # Another policy still refuses to translate it (the option is the policy's).
        hook = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
        other = subprocess.run([sys.executable, "-I", hook, "credential_write_guard"], input=json.dumps(
            {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Write",
             "tool_input": "x"}).encode(), capture_output=True, timeout=60)
        self.assertEqual((other.stdout, other.returncode), (b"", 0))
        self.assertIn(b"could not translate the event", other.stderr)

    def broken_copy(self, module, line):
        src = os.path.join(self.root, "src-" + module + str(abs(hash(line))))
        shutil.copytree(_SRC, src, ignore=shutil.ignore_patterns("__pycache__"))
        with open(os.path.join(src, "bulletproof_core", "policies", module + ".py"), "a",
                  encoding="utf-8") as fh:
            fh.write("\n" + line + "\n")
        return src

    def send_payload(self, name, ti):
        return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": name, "tool_input": ti}

    def test_a_policy_that_cannot_load_does_what_the_launcher_does(self):
        # approval_gate_run.sh on a non-zero hook exit: deny when the input it captured
        # names an outbound-looking tool (any depth), else pass. Here the deny is a block
        # (stderr, exit 2), whatever the failed import left on stdout. A KeyError raised
        # while importing is a load failure, not an unknown policy.
        from bulletproof_core.adapters import claude_code_hook as h
        reason = (h._LOAD_FAILURE_REASON % "approval_gate").encode()
        for line in ("raise ImportError('simulated')", "raise KeyError('simulated')",
                     "del POLICY", "raise SystemExit(3)", "raise SystemExit(0)",
                     "print('noise'); import os; os.write(1, b'more'); raise ImportError('x')",
                     "import atexit; atexit.register(print, 'late'); raise ImportError('x')",
                     "import sys; sys.stdin.buffer.read(); raise ImportError('x')"):
            with self.subTest(line=line):
                src = self.broken_copy("approval_gate", line)
                out = self.hook(self.send_payload("mcp__claude_ai_Gmail__send_message", {}), src)
                self.assertEqual(out.returncode, 2)
                self.assertIn(reason, out.stderr)
                self.assertIn(b"built-in policy 'approval_gate' could not be loaded", out.stderr)
                self.assertIn(b"(blocking)", out.stderr)
                nested = self.hook(self.send_payload("Bash", {"x": {"tool_name": "mcp__a__b"}}), src)
                self.assertEqual(nested.returncode, 2)
                out = self.hook(self.send_payload("Read", {"file_path": "x"}), src)
                self.assertEqual(out.returncode, 0)
                self.assertNotIn(b"deny", out.stdout)

    def test_a_load_failure_reads_what_it_can_and_answers_only_pretooluse(self):
        from bulletproof_core.adapters import claude_code_hook as h
        src = self.broken_copy("approval_gate", "raise ImportError('simulated')")
        hook = os.path.join(src, "bulletproof_core", "adapters", "claude_code_hook.py")
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin"}
        send = json.dumps(self.send_payload("mcp__claude_ai_Gmail__send_message", {})).encode()

        def run(args, data=None, stdin=None, **kw):
            return subprocess.run([sys.executable, "-I", hook] + args, input=data, stdin=stdin,
                                  capture_output=True, env=env, timeout=60, **kw)

        # Another hook event: exit 1, as for every other policy (the launcher is PreToolUse).
        out = run(["approval_gate", "--hook-event", "Stop"], send)
        self.assertEqual((out.stdout, out.returncode), (b"", 1))
        # Unreadable input: as the launcher with nothing captured, a pass.
        r, w = os.pipe()                 # reading the write end fails
        try:
            out = run(["approval_gate"], stdin=w)
        finally:
            os.close(r)
            os.close(w)
        self.assertEqual((out.stdout, out.returncode), (b"", 0))
        # NUL bytes are dropped first, as bash does; other spaces than C-locale ones do not count.
        out = run(["approval_gate"], b'{"tool_name"\x00: "mcp__a__b"}')
        self.assertEqual(out.returncode, 2)
        out = run(["approval_gate"], b'{"tool_name"\xc2\xa0: "mcp__a__b"}')
        self.assertEqual((out.stdout, out.returncode), (b"", 0))
        # stdout is a closed pipe: still exit 2 with the reason on stderr.
        r, w = os.pipe()
        os.close(r)
        try:
            out = subprocess.run([sys.executable, "-I", hook, "approval_gate"], input=send,
                                 stdout=w, stderr=subprocess.PIPE, env=env, timeout=60)
        finally:
            os.close(w)
        self.assertEqual(out.returncode, 2)
        self.assertIn((h._LOAD_FAILURE_REASON % "approval_gate").encode(), out.stderr)
        # A failed import that writes at exit, with stdout a closed pipe: still exit 2.
        late = self.broken_copy("approval_gate",
                                "import atexit; atexit.register(print, 'late'); raise ImportError('x')")
        r, w = os.pipe()
        os.close(r)
        try:
            out = subprocess.run([sys.executable, "-I",
                                  os.path.join(late, "bulletproof_core", "adapters",
                                               "claude_code_hook.py"), "approval_gate"],
                                 input=send, stdout=w, stderr=subprocess.PIPE, env=env, timeout=60)
        finally:
            os.close(w)
        self.assertEqual(out.returncode, 2)
        # stderr is broken too: still exit 2, not 120 from the last flush.
        r, w = os.pipe()
        os.close(r)
        try:
            out = subprocess.run([sys.executable, "-I", hook, "approval_gate"], input=send,
                                 stdout=subprocess.PIPE, stderr=w, env=env, timeout=60)
        finally:
            os.close(w)
        self.assertEqual(out.returncode, 2)

    def test_other_policies_keep_their_final_write_behaviour(self):
        # Only a policy with error_verdict turns a failed final write into a block; for
        # the rest an Exception passes and anything else propagates, as before.
        from bulletproof_core.adapters import claude_code_hook as h
        from bulletproof_core.policies import register, unregister
        from bulletproof_core.verdict import Decision, Verdict
        from unittest import mock

        class Denier:
            name = "test_denier"
            kinds = frozenset(k for k in h.HOOK_KINDS.values())

            def evaluate(self, event, ctx):
                return Verdict(Decision.DENY, reason="no", policy=self.name)

        register("test_denier", Denier())
        self.addCleanup(unregister, "test_denier")

        def failing(exc):
            class Out:
                def write(self, text):
                    raise exc

                def flush(self):
                    pass
            return Out()

        payload = json.dumps({"session_id": "s", "hook_event_name": "PreToolUse",
                              "tool_name": "Bash", "tool_input": {"command": "ls"}})
        for exc, outcome in ((OSError("x"), 0), (SystemExit(2), SystemExit)):
            with self.subTest(exc=type(exc).__name__):
                saved = sys.stdin, sys.stdout
                try:
                    sys.stdin = io.TextIOWrapper(io.BytesIO(payload.encode()))
                    with mock.patch.object(h, "_sys_stdout_discarded") as quiet, \
                            mock.patch.object(h, "_stdout_fd_discarded") as fd_quiet:
                        quiet.return_value.__enter__.return_value = None
                        fd_quiet.return_value.__enter__.return_value = None
                        quiet.return_value.__exit__.return_value = False
                        fd_quiet.return_value.__exit__.return_value = False
                        sys.stdout = failing(exc)
                        if outcome is SystemExit:
                            with self.assertRaises(SystemExit):
                                h.main(["test_denier"])
                        else:
                            self.assertEqual(h.main(["test_denier"]), outcome)
                finally:
                    sys.stdin, sys.stdout = saved

    def test_the_codex_hook_ends_through_exit_hook(self):
        import runpy
        from unittest import mock
        from bulletproof_core.adapters import claude_code_hook as h
        saved = sys.stdout, sys.stderr, sys.argv, sys.path[:]
        try:
            sys.argv = ["codex_hook.py", "approval_gate"]
            with mock.patch.object(h, "run", lambda *a, **k: 2), \
                    self.assertRaises(SystemExit) as caught:
                runpy.run_module("bulletproof_core.adapters.codex_hook", run_name="__main__")
            self.assertEqual(caught.exception.code, 2)
            self.assertIsInstance(sys.stdout, h._FlushShield)
        finally:
            sys.stdout, sys.stderr, sys.argv = saved[:3]
            sys.path[:] = saved[3]

    def test_exit_hook_shields_only_a_block(self):
        from bulletproof_core.adapters import claude_code_hook as h
        for code, shielded in ((2, True), (0, False), (1, False)):
            saved = sys.stdout, sys.stderr
            try:
                with self.assertRaises(SystemExit) as caught:
                    h.exit_hook(code)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(isinstance(sys.stdout, h._FlushShield), shielded)
            finally:
                sys.stdout, sys.stderr = saved

    def test_a_stray_byte_does_not_turn_a_send_into_a_pass(self):
        # Kept (surrogateescape), as the governance hook's stdin keeps it in the C locale.
        raw = json.dumps(self.send_payload("mcp__claude_ai_Gmail__send_message",
                                           {"body": "PLACEHOLDER"})).encode().replace(b"PLACEHOLDER", b"\xff")
        out = subprocess.run([sys.executable, "-I", os.path.join(_SRC, "bulletproof_core", "adapters",
                                                                 "claude_code_hook.py"),
                              "approval_gate"], input=raw, capture_output=True,
                             env={"HOME": self.home, "PATH": "/usr/bin:/bin"}, timeout=60)
        self.assertIn(b'"deny"', out.stdout)
        self.assertIn(b"EXTERNAL COMMUNICATION GATE", out.stdout)   # decided, not a crash
        self.assertNotIn(b"CRASHED", out.stdout)

    def test_nul_bytes_are_dropped_as_bash_drops_them(self):
        raw = json.dumps(self.send_payload("mcp__claude_ai_Gmail__send_message",
                                           {"body": "x"})).encode().replace(b'"tool_name"',
                                                                             b'"tool\x00_name"')
        out = subprocess.run([sys.executable, "-I", os.path.join(_SRC, "bulletproof_core", "adapters",
                                                                 "claude_code_hook.py"),
                              "approval_gate"], input=raw, capture_output=True,
                             env={"HOME": self.home, "PATH": "/usr/bin:/bin"}, timeout=60)
        self.assertIn(b'"deny"', out.stdout)

    def test_reading_stdin_keeps_what_it_read(self):
        from bulletproof_core.adapters import claude_code_hook as h

        class Failing:          # a match split over two reads, then an error
            def __init__(self):
                self.parts = [b'{"tool_name": "mc', b'p__a__b"}']

            def read1(self, n):
                if self.parts:
                    return self.parts.pop(0)
                raise OSError("gone")

        class ReadOnly:         # no read1, as an unbuffered stream
            def __init__(self):
                self.parts = [b"abc", b"def", b""]

            def read(self, n):
                return self.parts.pop(0)

        saved = sys.stdin
        self.addCleanup(setattr, sys, "stdin", saved)
        for stream, want in ((Failing(), b'{"tool_name": "mcp__a__b"}'), (ReadOnly(), b"abcdef")):
            sys.stdin = type("S", (), {"buffer": stream})()
            self.assertEqual(h._read_stdin(), want)
        sys.stdin = None
        self.assertEqual(h._read_stdin(), b"")

    def test_discarding_a_stream_touches_only_its_own_descriptor(self):
        from bulletproof_core.adapters import claude_code_hook as h
        saved_fd, saved_err = os.dup(2), sys.stderr
        r, w = os.pipe()
        try:
            os.dup2(w, 2)
            before = os.fstat(2)
            sys.stderr = None                 # broken in Python, fd 2 healthy
            h._note("x")
            after = os.fstat(2)
            self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
            self.assertIsNone(sys.stderr)

            class Odd:              # cannot take this text, otherwise fine
                def write(self, text):
                    raise RuntimeError("odd")

                def flush(self):
                    pass

            class Stuck(Odd):       # takes text, but flushing always fails
                def write(self, text):
                    return len(text)

                def flush(self):
                    raise RuntimeError("stuck")

            odd = Odd()
            sys.stderr = odd
            h._note("x")
            self.assertIs(sys.stderr, odd)

            class Exiting(Odd):     # its write raises SystemExit: the note must not end the hook
                def write(self, text):
                    raise SystemExit(3)

            exiting = Exiting()
            sys.stderr = exiting
            h._note("x")
            self.assertIs(sys.stderr, exiting)
            sys.stderr = Stuck()
            h._note("x")
            self.assertIsNone(sys.stderr)
            # After a block both streams are shielded: a stream that only fails later
            # (a write at exit to a closed pipe) cannot fail the interpreter's last flush.
            class Later(Stuck):
                def __init__(self):
                    self.flushed = 0

                def flush(self):
                    self.flushed += 1
                    if self.flushed > 1:
                        raise RuntimeError("later")

            saved_out = sys.stdout
            try:
                out, err = Later(), Later()
                sys.stdout, sys.stderr = out, err
                self.assertEqual(h._block("why"), 2)
                # _block leaves a caller's streams as they are ...
                self.assertIs(sys.stdout, out)
                self.assertIs(sys.stderr, err)
                # ... the shield is exit_hook's, at the end of the process.
                h._shield_std_streams()
                self.assertIsInstance(sys.stdout, h._FlushShield)
                self.assertIsInstance(sys.stderr, h._FlushShield)
                sys.stdout.write("late")
                sys.stdout.flush()
                sys.stderr.flush()

                class Exiting(Later):
                    def flush(self):
                        raise SystemExit(0)

                h._FlushShield(Exiting()).flush()      # not even SystemExit gets out
                sink = io.StringIO()
                with h._FlushShield(sink) as shielded:  # the context protocol works
                    print("in", file=shielded)
                    self.assertEqual(sink.getvalue(), "in\n")
                self.assertTrue(sink.closed)
                other = io.StringIO()

                class Elsewhere(io.StringIO):
                    def __enter__(self):
                        return other

                with h._FlushShield(Elsewhere()) as entered:
                    self.assertIs(entered, other)
                # C12-1: a flush that raises SystemExit on the retry is still discarded.
                saved_fd1 = os.dup(1)
                try:
                    class Owning:
                        def fileno(self):
                            return 1

                        def flush(self):
                            raise SystemExit(0)

                    sys.stdout = Owning()
                    h._discard_stream("stdout", 1)
                    self.assertIsNone(sys.stdout)

                    class NoFileno(Owning):     # even its descriptor lookup raises SystemExit
                        def fileno(self):
                            raise SystemExit(0)

                    sys.stdout = NoFileno()
                    h._discard_stream("stdout", 1)
                    self.assertIsNone(sys.stdout)
                finally:
                    os.dup2(saved_fd1, 1)
                    os.close(saved_fd1)
                import copy
                self.assertIsInstance(copy.copy(h._FlushShield(io.StringIO())), h._FlushShield)
            finally:
                sys.stdout = saved_out
        finally:
            os.dup2(saved_fd, 2)
            sys.stderr = saved_err
            for fd in (saved_fd, r, w):
                os.close(fd)

    def test_other_policies_that_cannot_load_exit_1(self):
        src = self.broken_copy("self_kill_guard", "raise ImportError('simulated')")
        hook = os.path.join(src, "bulletproof_core", "adapters", "claude_code_hook.py")
        out = subprocess.run([sys.executable, "-I", hook, "self_kill_guard"],
                             input=json.dumps(self.send_payload("Bash", {"command": "ls"})).encode(),
                             capture_output=True, env={"HOME": self.home, "PATH": "/usr/bin:/bin"},
                             timeout=60)
        self.assertEqual((out.stdout, out.returncode), (b"", 1))
        self.assertIn(b"(exit 1)", out.stderr)

    def test_a_decision_module_that_cannot_load_still_guards(self):
        for line in ("raise ImportError('simulated')", "raise SystemExit(3)"):
            with self.subTest(line=line):
                src = self.broken_copy("approval_gate_lib", line)
                out = self.hook(self.send_payload("mcp__claude_ai_Gmail__send_message", {"body": "x"}), src)
                self.assertEqual(out.returncode, 0)
                self.assertEqual(json.loads(out.stdout)["hookSpecificOutput"]["permissionDecisionReason"],
                                 ag.UNAVAILABLE_REASON)
                out = self.hook(self.send_payload("Bash", {"command": "python3 approval_gates.py approve x"}),
                                src)
                self.assertEqual(json.loads(out.stdout)["hookSpecificOutput"]["permissionDecisionReason"],
                                 ag.SELF_APPROVE_REASON)
                out = self.hook(self.send_payload("Read", {"file_path": "x"}), src)
                self.assertEqual((out.stdout, out.returncode), (b"", 0))


class Harness(unittest.TestCase):
    def setUp(self):
        import approval_gate_golden as golden
        self.golden = golden

    def test_check_ids(self):
        payloads = [{"id": "a"}, {"id": "b"}]
        self.golden.check_ids([{"id": "a"}, {"id": "b"}], payloads)
        for cases in ([], [{"id": "a"}], [{"id": "b"}, {"id": "a"}], [{"id": "a"}] * 2):
            with self.assertRaises(ValueError):
                self.golden.check_ids(cases, payloads)

    def test_snapshot_excludes_only_the_plugin_paths(self):
        root = os.path.realpath(tempfile.mkdtemp(prefix="ag-snap-"))
        self.addCleanup(shutil.rmtree, root, True)
        for rel in ("home/.claude/governance/audit.db", "home/.claude/state/approval-pending/x.json",
                    "home/.claude/governanceX/y", "home/.claude/state/outbound-observed.log"):
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w") as fh:
                fh.write(root)
        os.mkfifo(os.path.join(root, "fifo"))
        os.chmod(os.path.join(root, "fifo"), 0o600)
        os.chmod(os.path.join(root, "home/.claude/governanceX"), 0o750)
        os.chmod(os.path.join(root, "home/.claude/governanceX/y"), 0o640)
        snap = self.golden.snapshot(root)
        self.assertEqual(sorted(snap), ["fifo", "home/.claude/governanceX", "home/.claude/governanceX/y",
                                        "home/.claude/state/outbound-observed.log"])
        self.assertEqual(snap["home/.claude/governanceX/y"],
                         {"type": "file", "mode": 0o640, "text": "<ROOT>"})
        self.assertEqual(snap["home/.claude/governanceX"], {"type": "dir", "mode": 0o750})
        self.assertEqual(snap["fifo"], {"type": "other", "mode": 0o600})
        self.assertEqual(sorted(self.golden.snapshot(root, only_excluded=True)), [
            "home/.claude/governance", "home/.claude/governance/audit.db",
            "home/.claude/state/approval-pending", "home/.claude/state/approval-pending/x.json"])

    def test_core_writes_to_plugin_paths_are_caught(self):
        script = os.path.join(tempfile.mkdtemp(prefix="ag-writer-"), "w.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(script), True)
        with open(script, "w") as fh:
            fh.write("import os\np = os.path.join(os.environ['HOME'], '.claude', 'governance')\n"
                     "os.makedirs(p)\nopen(os.path.join(p, 'a'), 'w').close()\n")
        case = {"id": "w", "steps": [{"clock": 1.0, "stdin": ""}]}
        watched = self.golden.run_case(case, sys.executable, [script], watch_plugin_only=True)
        self.assertEqual(watched["steps"][0]["plugin_only_changed"],
                         ["home/.claude/governance", "home/.claude/governance/a"])
        plain = self.golden.run_case(case, sys.executable, [script])
        self.assertNotIn("plugin_only_changed", plain["steps"][0])
        self.assertNotIn("home/.claude/governance/a", plain["steps"][0]["files"])
        # Raw bytes: a file rewritten to the literal "<ROOT>" its snapshot would show
        # is still a change; so is a fixture-made parent's mode.
        with open(script, "w") as fh:
            fh.write("import os\nh = os.environ['HOME']\n"
                     "open(os.path.join(h, '.claude', 'governance', 'a'), 'w').write('<ROOT>')\n"
                     "os.chmod(os.path.join(h, '.claude', 'state'), 0o700)\n")
        case = {"id": "w", "steps": [{"clock": 1.0, "stdin": ""}], "setup": {
            "files": {"home/.claude/governance/a": {"content": "{ROOT}"}},
            "dirs": ["home/.claude/state"]}}
        watched = self.golden.run_case(case, sys.executable, [script], watch_plugin_only=True)
        self.assertEqual(watched["steps"][0]["plugin_only_changed"],
                         ["home/.claude/governance/a", "home/.claude/state"])

    def test_a_new_parent_that_is_not_a_directory_is_a_change(self):
        script = os.path.join(tempfile.mkdtemp(prefix="ag-parent-"), "p.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(script), True)
        with open(script, "w") as fh:
            fh.write("import os\nc = os.path.join(os.environ['HOME'], '.claude')\nos.makedirs(c)\n"
                     "open(os.path.join(c, 'state'), 'w').close()\n")
        out = self.golden.run_case({"id": "p", "steps": [{"clock": 1.0, "stdin": ""}]},
                                   sys.executable, [script], watch_plugin_only=True)
        self.assertEqual(out["steps"][0]["plugin_only_changed"], ["home/.claude/state"])

    def test_approver_config_paths_are_checked_as_they_resolve(self):
        state = "home/.claude/state/"
        for setup in ({"dirs": [state + "governance-approver.env"]},
                      {"fifos": [state + "governance-approval-bot.env"]}):
            with self.subTest(setup=setup):
                with self.assertRaises(ValueError):
                    self.golden.run_case({"id": "x", "steps": [], "setup": setup}, sys.executable, [])
        # A differently cased name is the same file on a case-insensitive file system.
        probe = tempfile.mkdtemp(prefix="ag-case-")
        self.addCleanup(shutil.rmtree, probe, True)
        open(os.path.join(probe, "a"), "w").close()
        folded = {"id": "x", "steps": [], "setup": {"files": {
            state + "Governance-Approver.ENV": {"content": ""}}}}
        if os.path.exists(os.path.join(probe, "A")):
            with self.assertRaises(ValueError):
                self.golden.run_case(folded, sys.executable, [])
        else:
            self.golden.run_case(folded, sys.executable, [])
        # One made by an earlier step stops the next.
        script = os.path.join(probe, "w.py")
        with open(script, "w") as fh:
            fh.write("import os\ns = os.path.join(os.environ['HOME'], '.claude', 'state')\n"
                     "os.makedirs(s, exist_ok=True)\n"
                     "open(os.path.join(s, 'governance-approver' + '.env'), 'w').close()\n")
        two = {"id": "x", "steps": [{"clock": 1.0, "stdin": ""}, {"clock": 2.0, "stdin": ""}]}
        with self.assertRaises(ValueError):
            self.golden.run_case(two, sys.executable, [script])

    def test_the_bot_override_is_checked_as_governance_builds_it(self):
        for value in ("{ROOT}/cfg/b/", ""):     # Path drops the slash; "" is "."
            with self.subTest(value=value):
                case = {"id": "x", "steps": [], "env": {"GOVERNANCE_APPROVAL_BOT_ENV": value},
                        "setup": {"files": {"cfg/b": {"content": ""}}}}
                with self.assertRaises(ValueError):
                    self.golden.run_case(case, sys.executable, [])

    def test_a_long_number_does_not_skip_the_path_check(self):
        stdin = ('{"tool_name": "Artifact", "tool_input": {"file_path": "/etc/hosts", "n": %s}}'
                 % ("1" * 6000))
        with self.assertRaises(ValueError):
            self.golden.run_case({"id": "x", "steps": [{"clock": 1.0, "stdin": stdin}]},
                                 sys.executable, [])

    def test_payload_paths_are_checked_as_each_hook_reads_them(self):
        def case(stdin):
            return {"id": "x", "steps": [{"clock": 1.0, "stdin": json.dumps(stdin)}]}

        noop = os.path.join(tempfile.mkdtemp(prefix="ag-noop-"), "n.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(noop), True)
        open(noop, "w").close()
        # Inside the sandbox read literally, outside with ~ expanded: refused.
        with self.assertRaises(ValueError):
            self.golden.run_case(case({"tool_name": "Write", "tool_input": {"file_path": "~/../../x"}}),
                                 sys.executable, [noop])
        # Raw stdin is sent as it is, so "{ROOT}" there is a literal directory name.
        self.golden.run_case(case({"tool_name": "Artifact", "tool_input": {"file_path": "{ROOT}/../x"}}),
                             sys.executable, [noop])

    def test_the_hook_runs_offline(self):
        script = os.path.join(tempfile.mkdtemp(prefix="ag-env-"), "e.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(script), True)
        with open(script, "w") as fh:
            fh.write("import os\nprint(os.environ.get('https_proxy'), os.environ.get('HTTPS_PROXY'))\n")
        out = self.golden.run_case({"id": "e", "steps": [{"clock": 1.0, "stdin": ""}]},
                                   sys.executable, [script])
        self.assertEqual(out["steps"][0]["stdout"], "%s %s\n" % ((self.golden.DEAD_PROXY,) * 2))

    def test_record_refuses_the_core_hook(self):
        before = os.stat(self.golden.CASES).st_mtime_ns
        hook = os.path.join(_SRC, "bulletproof_core", "adapters", "claude_code_hook.py")
        for guard in (hook, os.path.join(_TOOLS, "approval_gate_golden.py")):
            with self.subTest(guard=guard):
                with self.assertRaises(SystemExit) as cm:
                    with open(os.devnull, "w") as null:
                        old, sys.stderr = sys.stderr, null
                        try:
                            self.golden.main(["record", "--guard", guard])
                        finally:
                            sys.stderr = old
                self.assertEqual(cm.exception.code, 2)
        self.assertEqual(os.stat(self.golden.CASES).st_mtime_ns, before)

    def test_plugin_only_paths_are_documented(self):
        with open(os.path.join(_ROOT, "tests", "golden", "KNOWN_DIFFS.md"), encoding="utf-8") as fh:
            text = fh.read()
        for rel in self.golden.PLUGIN_ONLY:
            self.assertIn("`<ROOT>/%s/`" % rel, text)

    def test_fixture_refusals(self):
        for case in ({"id": "x", "steps": [], "env": {"PATH": "/tmp"}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_APPROVAL_DIR": 1}},
                     {"id": "x", "steps": [], "setup": {"files": {"../out": {"content": ""}}}},
                     {"id": "x", "steps": [], "setup": {"files": {"/abs": {"content": ""}}}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_APPROVAL_DIR": "/tmp/appr"}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_OBSERVED_LOG": "../../../x.log"}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_APPROVAL_BOT_ENV": "~root/bot"}},
                     {"id": "x", "steps": [], "setup": {"links": {"l": "/etc"}}},
                     {"id": "x", "steps": [], "setup": {"links": {"l": "../.."}}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_OBSERVED_LOG": "~/x.log"}},
                     {"id": "x", "steps": [], "setup": {"files": {
                         "home/.claude/state/governance-approval-bot.env": {"content": ""}}}},
                     {"id": "x", "steps": [], "setup": {"links": {
                         "cfg/governance-approver.env": "{ROOT}/work"}}},
                     {"id": "x", "steps": [], "env": {"GOVERNANCE_APPROVAL_BOT_ENV": "{ROOT}/work/b"},
                      "setup": {"files": {"work/b": {"content": ""}}}},
                     {"id": "x", "steps": [{"clock": 1.0, "payload": {
                         "tool_name": "Artifact", "tool_input": {"file_path": "/etc/hosts"}}}]},
                     {"id": "x", "steps": [{"clock": 1.0, "payload": {
                         "tool_name": "Artifact", "tool_input": {"file_paths": ["a", "../../x"]}}}]},
                     {"id": "x", "steps": [{"clock": 1.0, "stdin": json.dumps({
                         "tool_name": "Write", "tool_input": {"file_path": "~root/x"}})}]}):
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.golden.run_case(case, sys.executable, [])

    def test_runner_fixes_the_clock(self):
        out = subprocess.run([sys.executable, "-I", "-c", self.golden.RUNNER, "1766300000.0", "-c"],
                             capture_output=True, text=True, timeout=60)
        # runpy needs a path; a missing one proves argv handling without running anything.
        self.assertNotEqual(out.returncode, 0)
        probe = os.path.join(tempfile.mkdtemp(prefix="ag-runner-"), "p.py")
        self.addCleanup(shutil.rmtree, os.path.dirname(probe), True)
        with open(probe, "w") as fh:
            fh.write("import time; print(time.time(), time.strftime('%Y-%m-%dT%H:%M:%S%z'))")
        out = subprocess.run([sys.executable, "-I", "-c", self.golden.RUNNER, "1766300000.0", probe],
                             capture_output=True, text=True, timeout=60, env={"TZ": "UTC"})
        self.assertEqual(out.stdout.strip(), "1766300000.0 2025-12-21T06:53:20+0000")


class Parity(unittest.TestCase):
    def test_core_replay_is_identical(self):
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "approval_gate_golden.py"),
                              "replay", "--core", _ROOT], capture_output=True, text=True, timeout=900)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertRegex(out.stdout, r"\d+ cases \(\d+ steps\): identical=\d+ mismatch=0")
        with open(os.path.join(_ROOT, "tests", "golden", "claude_code", "approval_gate",
                               "payloads.jsonl"), encoding="utf-8") as fh:
            n = len([line for line in fh if line.strip()])
        self.assertIn("%d cases" % n, out.stdout)

    def test_surface_fallback_is_governance_text(self):
        guards = os.environ.get(_BASELINE_ENV)
        lib = os.path.join(guards or "", os.pardir, "governance", "lib", "approval_gates.py")
        if not guards or not os.path.isfile(lib):
            self.skipTest("needs %s (see test_baseline_self_check)" % _BASELINE_ENV)
        # The whole fallback, the regex, the inbound set and both functions, byte for byte.
        pick = re.compile(r'(    # The shared module is the broader surface\..*?'
                          r'        return "enforce" if OUTBOUND_RE\.match\(tool_name or ""\) else None\n)',
                          re.S)
        with open(lib, encoding="utf-8") as fh:
            theirs = pick.search(fh.read())
        with open(agl.__file__, encoding="utf-8") as fh:
            ours = pick.search(fh.read())
        self.assertIsNotNone(theirs)
        self.assertIsNotNone(ours)
        self.assertEqual(ours.group(1), theirs.group(1))
        self.assertIn("def is_outbound(tool_name, tool_input=None)", ours.group(1))

    def test_monitor_is_the_one_stricter_shell(self):
        # KNOWN_DIFFS: governance checks Bash only; the core checks Monitor as a shell.
        import approval_gate_golden as golden
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Monitor",
                   "tool_input": {"command": "echo x > state/approvals/a.json"}}
        case = {"id": "monitor", "steps": [{"clock": 1.0, "payload": payload}]}
        core = golden.run_case(case, sys.executable, golden.core_entry(_ROOT))["steps"][0]
        self.assertEqual(json.loads(core["stdout"])["hookSpecificOutput"]["permissionDecisionReason"],
                         ag.SHELL_WRITE_REASON)
        guards = os.environ.get(_BASELINE_ENV)
        hook = os.path.join(guards or "", os.pardir, "hooks", "approval_gate_hook.py")
        if not guards or not os.path.isfile(hook) or golden.hermetic_problem():
            self.skipTest("governance's side needs %s (see test_baseline_self_check)" % _BASELINE_ENV)
        base = golden.run_case(case, sys.executable, [os.path.abspath(hook)])["steps"][0]
        self.assertEqual((base["stdout"], base["exit"]), ("", 0))
        payload["tool_name"] = "Bash"
        base = golden.run_case(case, sys.executable, [os.path.abspath(hook)])["steps"][0]
        self.assertEqual(base["stdout"], core["stdout"])

    def test_baseline_self_check(self):
        guards = os.environ.get(_BASELINE_ENV)
        hook = os.path.join(guards or "", os.pardir, "hooks", "approval_gate_hook.py")
        if not guards or not os.path.isfile(hook):
            self.skipTest("set %s to a governance guards directory whose ../hooks has "
                          "approval_gate_hook.py" % _BASELINE_ENV)
        import approval_gate_golden as golden
        if golden.hermetic_problem():
            self.skipTest(golden.hermetic_problem())
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "approval_gate_golden.py"),
                              "replay", "--guard", os.path.abspath(hook)], capture_output=True,
                             text=True, timeout=900)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
