"""The registered policies through one in-process adapter: the cases both live tests share.

A test class mixes in ``PolicyCases`` and gives ``run_calls``, which runs the calls in a
real agent of its framework, one turn after the other, with a scripted model. Each case
asserts on which tools ran and with what input, not on what the adapter reported.
"""

import os
import shutil
import tempfile

from bulletproof_core import policies
from bulletproof_core.policies.approval_gate import ApprovalGate
from bulletproof_core.policies.approval_gate_lib import Approver

FAKE_KEY = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
MAIL_TOOL = "mcp__claude_ai_Gmail__send_message"
FILES = {"read": "file_read", "write": "file_write"}


def older_core(folder, adapter, call, wrapper):
    """A copy of ``src`` in ``folder`` whose adapter entry point ``call`` is ``wrapper``, an older signature."""
    src = os.path.join(folder, "older-src")
    shutil.copytree(os.path.dirname(os.path.dirname(policies.__path__[0])), src,
                    ignore=shutil.ignore_patterns("__pycache__"))
    with open(os.path.join(src, "bulletproof_core", "adapters", adapter + ".py"), "a", encoding="utf-8") as f:
        f.write("\n\n_current = %s\n\n\n%s" % (call, wrapper))
    return src


class Approves(Approver):
    """A host's approval channel that has approved everything it is asked about."""

    def interactive(self, tool_name, tool_input, digest, started):
        return None

    def check(self, digest, wait):
        return True, "approved by the test", True

    def ensure_requested(self, digest, preview):
        return True


class PolicyCases:
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory(prefix="bp")
        self.addCleanup(folder.cleanup)
        self.dir = os.path.realpath(folder.name)

    def run_calls(self, policy, calls, categories, act=None, **settings):
        """Run ``calls``, ``(tool name, arguments)`` each; return those that ran, as they ran.

        ``act(name)`` runs inside each tool body. ``settings`` go to the adapter.
        """
        raise NotImplementedError

    def shell(self, policy, command, **settings):
        return [args["command"] for _, args in
                self.run_calls(policy, [("sh", {"command": command})], {"sh": "shell"}, **settings)]

    def test_shell_policies(self):
        for policy, flaw, fine in (
            ("destructive_action_guard", "git push --force origin main", "git status"),
            ("self_kill_guard", "kill $PPID", "ls"),
            ("install_gate_guard", "npm install left-pad", "ls -l"),
        ):
            with self.subTest(policy=policy):
                self.assertEqual(self.shell(policy, flaw), [])
                self.assertEqual(self.shell(policy, fine), [fine])

    def test_a_policy_reads_a_renamed_argument_through_input_map(self):
        call, kinds = [("run", {"cmd": "git push --force origin main"})], {"run": "shell"}
        self.assertEqual(self.run_calls("destructive_action_guard", call, kinds,
                                        input_map={"run": {"command": "cmd"}}), [])
        self.assertEqual(self.run_calls("destructive_action_guard", call, kinds), call)

    def test_credential_write_guard(self):
        path = os.path.join(self.dir, "c.py")
        flaw = [("write", {"file_path": path, "content": 'KEY = "%s"' % FAKE_KEY})]
        fine = [("write", {"file_path": path, "content": 'KEY = os.environ["KEY"]'})]
        self.assertEqual(self.run_calls("credential_write_guard", flaw, FILES), [])
        self.assertEqual(self.run_calls("credential_write_guard", fine, FILES), fine)

    def test_policy_engine_refuses_without_a_policy(self):
        self.assertEqual(self.shell("policy_engine", "ls"), [])

    def test_approval_gate_asks_the_hosts_channel(self):
        call = [(MAIL_TOOL, {"to": "a@example.com", "body": "hi"})]
        self.assertEqual(self.run_calls("approval_gate", call, {}), [])
        builtin = policies.get_policy("approval_gate")
        policies.unregister("approval_gate")
        policies.register("approval_gate", ApprovalGate(approver=Approves()))
        try:
            self.assertEqual(self.run_calls("approval_gate", call, {}, state_dir=self.dir), call)
        finally:
            policies.unregister("approval_gate")
            policies.register("approval_gate", builtin)

    def _collision(self, **settings):
        """Read a file, have someone else change it, write it: the calls that ran."""
        path = os.path.join(self.dir, "f.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("one")

        def act(name):
            if name == "other":
                with open(path, "a", encoding="utf-8") as f:
                    f.write(" and two")

        ran = self.run_calls("session_collision_guard", [
            ("read", {"file_path": path}), ("other", {"x": 1}), ("write", {"file_path": path, "content": "z"}),
        ], FILES, act, **settings)
        return [name for name, _ in ran]

    def test_session_collision_guard(self):
        enforce = {"SESSION_COLLISION_ENFORCE": "1"}
        self.assertEqual(self._collision(state_dir=self.dir, env=enforce), ["read", "other"])
        # Without a place for its state the policy allows everything.
        self.assertEqual(self._collision(env=enforce), ["read", "other", "write"])
