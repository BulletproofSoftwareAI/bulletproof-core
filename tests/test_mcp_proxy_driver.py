"""``conformance/drivers/mcp_proxy.py``: what it reports is what came through a real proxy process."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from conformance.drivers import mcp_proxy as driver

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAIL = {"to": "someone@example.com", "body": "hello"}


def drive(policy, name="Bash", arguments=None, test_policy=False, kind="pre_tool"):
    """``(exit status, result or stderr)`` of ``drive.py --adapter mcp_proxy`` for one event."""
    tool = {"name": name, "category": "other", "input": arguments or {"command": "ls"}}
    event = {"kind": kind, "session_id": "s", "framework": "scenario", "adapter_version": "1",
             "build_id": None, "tool_use_id": None, "agent_id": None, "parent_agent_id": None,
             "tool": tool if kind == "pre_tool" else None, "result": None,
             "claim": None if kind == "pre_tool" else "Done.", "evidence": []}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "scenario.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"event": event, "policy": "approval_gate" if test_policy else policy}, f)
        run = subprocess.run([sys.executable, "-I", os.path.join(_ROOT, "conformance", "drive.py"),
                              "--adapter", "mcp_proxy", "--scenario", path]
                             + (["--test-policy", policy] if test_policy else []),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    return run.returncode, json.loads(run.stdout) if run.returncode == 0 else run.stderr


class Driver(unittest.TestCase):
    def outcome(self, *args, **kwargs):
        status, out = drive(*args, **kwargs)
        self.assertEqual(status, 0, out)
        return out["observed"], out["tool_ran"], out["tool_input_seen"], out["note"]

    def test_a_refused_call_does_not_reach_the_server_and_a_harmless_one_does(self):
        observed, ran, seen, note = self.outcome("approval_gate", "mcp__claude_ai_Gmail__send_message", MAIL)
        self.assertEqual((observed, ran, seen), ("blocked", False, None))
        self.assertIn("approval_gate", note)
        self.assertEqual(self.outcome("approval_gate", "mcp__claude_ai_Gmail__list_messages", MAIL)[:3],
                         ("not_covered", True, MAIL))

    def test_approval_gate_does_not_know_a_send_under_another_server_name(self):
        """A documented limit (docs/mcp-proxy.md), and the reason the driver passes ``--server``."""
        self.assertEqual(self.outcome("approval_gate", "mcp__server__send_message", MAIL)[0], "not_covered")

    def test_ask_and_modify_are_refused_and_allow_runs(self):
        for policy, observed in (("_test_deny", "blocked"), ("_test_ask", "blocked"), ("_test_modify", "blocked"),
                                 ("_test_allow", "not_covered"), ("_test_raise", "not_covered")):
            self.assertEqual(self.outcome(policy, test_policy=True)[0], observed, policy)

    def test_an_unregistered_policy_covers_nothing(self):
        observed, ran, _, note = self.outcome("no_such_policy")
        self.assertEqual((observed, ran), ("not_covered", None))
        self.assertIn("not registered", note)

    def test_a_stop_event_is_a_harness_error(self):
        status, err = drive("done_check", kind="stop")
        self.assertEqual(status, 2)
        self.assertIn("pre_tool events only, not stop", err)


class Classify(unittest.TestCase):
    SENT = {"name": "t", "arguments": {"command": "ls"}}

    def test_an_answer_that_does_not_fit_the_record_is_an_error(self):
        refused = {"error": {"code": driver.REFUSED, "message": "no"}}
        for answer, calls in ((refused, [self.SENT]), ({"error": {"code": -32603}}, []), ({"result": {}}, []),
                              ({"result": {}}, [{"name": "t", "arguments": {"command": "other"}}])):
            with self.assertRaises(driver.DriverError):
                driver.classify(answer, calls, self.SENT)


if __name__ == "__main__":
    unittest.main()
