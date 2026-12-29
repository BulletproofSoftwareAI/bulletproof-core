"""The outbound surface module: answers and the parity replay against governance.

The core replay always runs: every recorded case through the core module must be
identical. The baseline self-check needs a governance checkout: point
``BULLETPROOF_GOVERNANCE_GUARDS`` at its ``guards`` directory to run it; without it
that test is skipped and says so.
"""

import os
import subprocess
import sys
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")
_TOOLS = os.path.join(_ROOT, "tools")
for _p in (_SRC, _TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import outbound_surface_golden as golden  # noqa: E402
from bulletproof_core.policies import outbound_surface as surface  # noqa: E402
from bulletproof_core.policies import policy_names  # noqa: E402

_BASELINE_ENV = "BULLETPROOF_GOVERNANCE_GUARDS"


class Answers(unittest.TestCase):
    def test_not_a_policy(self):
        self.assertNotIn("outbound_surface", policy_names())

    def test_every_category_has_exactly_one_tier(self):
        tiered = set(surface.TIER_ENFORCE) | set(surface.TIER_OBSERVE)
        self.assertEqual(tiered, set(surface.ALL_CATEGORIES) | {"BASH_EGRESS"})
        self.assertFalse(set(surface.TIER_ENFORCE) & set(surface.TIER_OBSERVE))

    def test_publish_and_mail_are_enforced_and_the_rest_observed(self):
        self.assertEqual(surface.enforcement_tier("Artifact"), "enforce")
        self.assertEqual(surface.enforcement_tier("mcp__claude_ai_Gmail__send_message"), "enforce")
        self.assertEqual(surface.enforcement_tier("WebFetch"), "observe")
        self.assertEqual(surface.enforcement_tier("Bash"), "observe")
        self.assertIsNone(surface.enforcement_tier("Read"))

    def test_a_read_verb_first_is_not_a_send(self):
        self.assertTrue(surface.is_outbound("mcp__slack__send_message"))
        self.assertFalse(surface.is_outbound("mcp__slack__list_messages"))
        self.assertFalse(surface.is_outbound("mcp__claude_ai_Gmail__get_message"))

    def test_bash_egress_needs_a_command_position(self):
        self.assertTrue(surface.is_outbound("Bash", {"command": "ls; curl https://e"}))
        self.assertTrue(surface.is_outbound("Bash", {"command": "sudo git push"}))
        self.assertFalse(surface.is_outbound("Bash", {"command": "grep -rn curl ./docs"}))
        self.assertFalse(surface.is_outbound("Bash", None))

    def test_artifact_reads_are_inbound(self):
        self.assertTrue(surface.is_outbound("Artifact", {}))
        self.assertFalse(surface.is_outbound("Artifact", {"action": "read"}))


class Parity(unittest.TestCase):
    def test_core_replay_is_identical(self):
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "outbound_surface_golden.py"),
                              "replay", "--core", _ROOT], capture_output=True, text=True, timeout=600)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("cases: identical=82 mismatch=0", out.stdout)

    def test_a_planted_difference_is_caught(self):
        cases = golden.load(golden.CASES)
        planted = [dict(c) for c in cases]
        first = next(i for i, c in enumerate(planted) if "result" in c and "tier" in c["result"])
        planted[first] = dict(planted[first], result=dict(planted[first]["result"], tier="enforce-x"))
        counts, bad = golden.replay(cases, planted)
        self.assertEqual(counts.get("mismatch"), 1)
        self.assertEqual(len(bad), 1)
        counts, bad = golden.replay(cases, planted[1:] if first == 0 else planted[:-1])
        self.assertGreaterEqual(counts.get("mismatch", 0), 1)

    def test_true_and_one_differ(self):
        cases = [{"id": "c", "result": {"is_outbound": True}}]
        counts, _ = golden.replay(cases, [{"id": "c", "result": {"is_outbound": 1}}])
        self.assertEqual(counts.get("mismatch"), 1)

    def test_cases_must_match_the_payloads_one_to_one(self):
        payloads = golden.load(golden.PAYLOADS)
        cases = golden.load(golden.CASES)
        golden.check_ids(cases, payloads)
        for bad in ([], cases[:-1], cases + cases[-1:], cases[1:] + cases[:1]):
            with self.assertRaises(ValueError):
                golden.check_ids(bad, payloads)

    def test_baseline_self_check(self):
        guards = os.environ.get(_BASELINE_ENV)
        module = os.path.join(guards or "", "outbound_surface.py")
        if not guards or not os.path.isfile(module):
            self.skipTest("set %s to a governance guards directory to run the self-check" % _BASELINE_ENV)
        out = subprocess.run([sys.executable, os.path.join(_TOOLS, "outbound_surface_golden.py"),
                              "replay", "--module", module], capture_output=True, text=True, timeout=600)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
