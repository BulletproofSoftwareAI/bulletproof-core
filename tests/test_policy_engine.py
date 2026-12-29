"""policy_engine: governance's per-tool policy engine decision, ported from governance--v0.5.0.

The decision tests pin each branch of the engine. ``GoldenRecordingTest`` checks the
core's decisions against tests/golden/claude_code/policy_engine without a governance
checkout: for every recorded call that reached the engine, the core is given the inputs
the engine was given and must produce the hook's recorded stdout, the audit rows the
hook wrote (in order) and, where the engine raised, the same exception.
``GovernanceReplayTest`` runs the whole replay (``tools/policy_engine_golden.py``) when
``BULLETPROOF_GOVERNANCE_ROOT`` names a governance checkout at the tag.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import types
import unittest
from unittest import mock

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.policies import policy_engine as pe
from bulletproof_core.verdict import ALLOW, Decision

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CORPUS = os.path.join(_ROOT, "tests", "golden", "claude_code", "policy_engine")
_HOOK = os.path.join(_ROOT, "src", "bulletproof_core", "adapters", "claude_code_hook.py")
_GOLDEN_TOOL = os.path.join(_ROOT, "tools", "policy_engine_golden.py")
_LAUNCHER = os.path.join(_ROOT, "tools", "policy_engine_launcher.py")
_GOV_ENV = "BULLETPROOF_GOVERNANCE_ROOT"

TIERS = {"exempt": ["Read", "Glob"], "standard": ["Bash", "Write", "Task"],
         "elevated": ["NotebookEdit"], "elevated_patterns": ["mcp__danger__*"]}
OPEN = {"agent_id": "a", "permitted_tools": ["*"], "human_required": False, "max_autonomy_depth": 5}


def _ctx():
    return PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable)


def _event(tool, kind=EventKind.PRE_TOOL, tool_input=None):
    return CoreEvent(kind=kind, session_id="s", framework="claude_code", adapter_version="0",
                     tool=None if tool is None else ToolRef(tool, ToolCategory.OTHER, tool_input or {}))


def _read(name):
    with open(os.path.join(_CORPUS, name), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class RegistrationTest(unittest.TestCase):
    def test_registered_as_a_built_in(self):
        self.assertIn("policy_engine", policy_names())
        policy = get_policy("policy_engine")
        self.assertIs(policy, pe.POLICY)
        self.assertEqual(policy.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_unconfigured_built_in_is_strict(self):
        # No tool tiers (every tool elevated) and the restrictive manifest: nothing passes.
        for tool in ("Bash", "Read", "mcp__x__y"):
            v = pe.POLICY.evaluate(_event(tool), _ctx())
            self.assertEqual(v.decision, Decision.DENY, tool)
            self.assertEqual(v.reason, "[Governance] Tool not in agent's permitted_tools")
            self.assertEqual(v.policy, "policy_engine")

    def test_core_hook_renders_the_strict_deny(self):
        payload = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}
        proc = subprocess.run([sys.executable, "-I", _HOOK, "policy_engine"],
                              input=json.dumps(payload).encode(), capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout), {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": "[Governance] Tool not in agent's permitted_tools"}})

    def test_a_pre_tool_event_without_a_tool_is_an_empty_tool_name(self):
        # As governance's hook read a payload without tool_name: evaluate and answer agree.
        policy = pe.PolicyEngine()
        v = policy.evaluate(_event(None), _ctx())
        self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(v, policy.answer(_event(None)).verdict)
        self.assertIs(pe.PolicyEngine(manifest=dict(OPEN)).evaluate(_event(None), _ctx()), ALLOW)

    def test_other_events_pass(self):
        policy = pe.PolicyEngine(tool_tiers=TIERS, manifest=dict(OPEN))
        self.assertIs(policy.evaluate(_event("Bash", EventKind.POST_TOOL), _ctx()), ALLOW)
        self.assertIs(policy.evaluate(_event(None, EventKind.STOP), _ctx()), ALLOW)


class ClassifyTest(unittest.TestCase):
    def test_tiers(self):
        cases = {"Read": "exempt", "Bash": "standard", "NotebookEdit": "elevated",
                 "mcp__danger__rm": "elevated", "Unknown": "elevated", "": "elevated"}
        for tool, tier in cases.items():
            self.assertEqual(pe.classify_tool(tool, TIERS), tier, tool)

    def test_order_exempt_then_elevated_then_pattern_then_standard(self):
        both = {"exempt": ["X"], "elevated": ["X"]}
        self.assertEqual(pe.classify_tool("X", both), "exempt")
        self.assertEqual(pe.classify_tool("X", {"elevated": ["X"], "standard": ["X"]}), "elevated")
        self.assertEqual(pe.classify_tool("mcp__danger__x", {"standard": ["mcp__danger__x"],
                                                            "elevated_patterns": ["mcp__danger__*"]}),
                         "elevated")

    def test_no_tiers_is_all_elevated(self):
        self.assertEqual(pe.classify_tool("Read", {}), "elevated")

    def test_engine_quirks_are_kept(self):
        # A string list is a substring test, as in the engine.
        self.assertEqual(pe.classify_tool("Glob", {"exempt": "Read Glob"}), "exempt")
        with self.assertRaises(TypeError):
            pe.classify_tool("Bash", {"exempt": None})
        with self.assertRaises(TypeError):
            pe.classify_tool(5, TIERS)  # fnmatch on a non-string name


class PermittedTest(unittest.TestCase):
    def test_globs(self):
        m = {"permitted_tools": ["Bash", "mcp__gh__*", "[EW]*"]}
        for tool, ok in (("Bash", True), ("mcp__gh__issue", True), ("Edit", True), ("Write", True),
                         ("Read", False), ("bash", False)):
            self.assertEqual(pe.tool_permitted(m, tool), ok, tool)

    def test_empty_or_missing_is_not_permitted(self):
        for m in ({}, {"permitted_tools": []}, {"permitted_tools": None}, {"permitted_tools": ""}):
            self.assertFalse(pe.tool_permitted(m, "Bash"))


class ConductorTierTest(unittest.TestCase):
    def test_reads_governance_conductor_tier(self):
        self.assertEqual(pe.conductor_tier_from_state({"governance": {"conductor_tier": "MAJOR"}}),
                         "MAJOR")
        self.assertEqual(pe.conductor_tier_from_state({"governance": {"conductor_tier": 5}}), 5)

    def test_anything_else_is_none(self):
        for state in (None, [], "MAJOR", {}, {"governance": None}, {"governance": ["MAJOR"]},
                      {"governance": {}}):
            self.assertIsNone(pe.conductor_tier_from_state(state), state)


def _steps(decision):
    return [(s.call, s.event_type, s.outcome, s.detail, s.gate_reason, s.gate_kind)
            for s in decision.steps]


class DecideTest(unittest.TestCase):
    def test_exempt_allows_without_waiting(self):
        d = pe.decide({}, "Read", TIERS, "MAJOR")
        self.assertEqual((d.action, d.reason, d.gate_type), ("allow", "", ""))
        self.assertEqual(_steps(d), [("emit_nowait", "tool_invoked", "allow", None, "", "")])

    def test_not_permitted_denies(self):
        d = pe.decide({"permitted_tools": ["Read"]}, "Bash", TIERS, None)
        self.assertEqual((d.action, d.reason, d.gate_type),
                         ("deny", "Tool not in agent's permitted_tools", "permitted_tools"))
        self.assertEqual(_steps(d), [("emit", "policy_deny", "deny",
                                      {"deny_reason": "tool_not_permitted"}, "", "")])

    def test_depth_exhausted_is_an_unscheduled_gate(self):
        for depth in (0, -1, None):
            m = {"agent_id": "a", "permitted_tools": ["*"], "human_required": True}
            if depth is not None:
                m["max_autonomy_depth"] = depth
            d = pe.decide(m, "Bash", TIERS, None)
            self.assertEqual((d.action, d.reason, d.gate_type),
                             ("human_gate", "Autonomy depth exhausted", "depth_exhausted"))
            self.assertEqual(_steps(d), [
                ("emit", "circuit_break", "escalate", None, "", ""),
                ("emit", "agent_escalate", "escalate", {
                    "escalation_kind": "boundary", "from_agent": "a", "task_description_hash": "",
                    "retry_count": 0, "operator_action_requested": "extend autonomy depth or take over"},
                 "", ""),
                ("human_gate", "", "", None, "autonomy_depth_exhausted", "unscheduled")])

    def test_human_required_is_a_scheduled_gate(self):
        d = pe.decide(dict(OPEN, human_required=True), "Bash", TIERS, "MAJOR")
        self.assertEqual((d.action, d.reason, d.gate_type),
                         ("human_gate", "Agent manifest requires human approval", "manifest_required"))
        self.assertEqual(_steps(d), [("human_gate", "", "", None, "manifest_required", "scheduled")])

    def test_major_elevated_is_the_tier_matrix_gate(self):
        for tool in ("NotebookEdit", "mcp__danger__x", "Unlisted"):
            d = pe.decide(dict(OPEN), tool, TIERS, "MAJOR")
            self.assertEqual((d.action, d.reason, d.gate_type),
                             ("human_gate", "MAJOR task + elevated tool requires human approval",
                              "tier_matrix"))
            self.assertEqual(_steps(d), [("human_gate", "", "", {"conductor_tier": "MAJOR"},
                                          "major_tier_elevated_tool", "scheduled")])

    def test_allow_audits_synchronously_when_elevated_or_standard_or_major(self):
        for tool, tier, expect in (
                ("Bash", None, ("emit", "policy_check", "allow", {"conductor_tier": "STANDARD"}, "", "")),
                ("Bash", "", ("emit", "policy_check", "allow", {"conductor_tier": "STANDARD"}, "", "")),
                ("Bash", "MAJOR", ("emit", "policy_check", "allow", {"conductor_tier": "MAJOR"}, "", "")),
                ("NotebookEdit", "MINOR", ("emit", "policy_check", "allow", {"conductor_tier": "MINOR"}, "", "")),
                ("NotebookEdit", "major", ("emit", "policy_check", "allow", {"conductor_tier": "major"}, "", "")),
                ("Bash", "MINOR", ("emit_nowait", "tool_invoked", "allow", None, "", "")),
                ("Bash", 5, ("emit_nowait", "tool_invoked", "allow", None, "", ""))):
            d = pe.decide(dict(OPEN), tool, TIERS, tier)
            self.assertEqual(d.action, "allow", (tool, tier))
            self.assertEqual(_steps(d), [expect], (tool, tier))

    def test_order_of_checks(self):
        # exempt before the manifest; permitted before depth; depth before human_required;
        # human_required before the tier matrix.
        self.assertEqual(pe.decide({"permitted_tools": []}, "Read", TIERS, None).action, "allow")
        self.assertEqual(pe.decide({"permitted_tools": [], "max_autonomy_depth": 0}, "Bash", TIERS,
                                   None).gate_type, "permitted_tools")
        self.assertEqual(pe.decide(dict(OPEN, max_autonomy_depth=0, human_required=True), "Bash",
                                   TIERS, None).gate_type, "depth_exhausted")
        self.assertEqual(pe.decide(dict(OPEN, human_required=True), "NotebookEdit", TIERS,
                                   "MAJOR").gate_type, "manifest_required")

    def test_record_sees_each_step_before_the_next_check(self):
        seen = []
        with self.assertRaises(TypeError):
            pe.decide({"permitted_tools": ["*"], "max_autonomy_depth": "5"}, "Bash", TIERS, None,
                      record=seen.append)
        self.assertEqual(seen, [])
        seen = []
        d = pe.decide(dict(OPEN, max_autonomy_depth=0), "Bash", TIERS, None, record=seen.append)
        self.assertEqual(seen, list(d.steps))


class AnswerTest(unittest.TestCase):
    def gate(self, reason="Agent manifest requires human approval"):
        return pe.EngineDecision("human_gate", reason, "manifest_required")

    def test_allow(self):
        a = pe.answer(pe.EngineDecision("allow"))
        self.assertIs(a.verdict, ALLOW)
        self.assertEqual((a.action, a.audit_reason), ("allow", ""))

    def test_deny(self):
        a = pe.answer(pe.EngineDecision("deny", "Tool not in agent's permitted_tools", "permitted_tools"))
        self.assertEqual(a.verdict.decision, Decision.DENY)
        self.assertEqual(a.verdict.reason, "[Governance] Tool not in agent's permitted_tools")
        self.assertEqual((a.action, a.audit_reason), ("deny", "Tool not in agent's permitted_tools"))

    def test_human_gate_blocks_with_the_operator_text(self):
        a = pe.answer(self.gate())
        self.assertEqual(a.verdict.decision, Decision.DENY)
        self.assertEqual(a.verdict.reason, (
            "[Governance] Human approval required: Agent manifest requires human approval. "
            "This is an operator decision; there is no in-session approval. Tell the operator "
            "what you were about to do and stop. (Operator: adjust the agent manifest or "
            "conductor tier, or set GOVERNANCE_HUMAN_GATE_MODE=audit to record human gates "
            "without blocking.)"))
        self.assertEqual((a.action, a.audit_reason),
                         ("human_gate", "Agent manifest requires human approval"))

    def test_audit_mode_allows_a_human_gate(self):
        for mode in ("audit", " AUDIT ", "Audit\n"):
            a = pe.answer(self.gate(), mode)
            self.assertIs(a.verdict, ALLOW, mode)
            self.assertEqual(a.action, "human_gate_audit")

    def test_other_modes_block(self):
        for mode in ("", "allow", "audit-only", None, 1):
            self.assertEqual(pe.answer(self.gate(), mode).verdict.decision, Decision.DENY, mode)

    def test_policy_mode_ignores_audit_mode(self):
        # Root-owned policy mode: the agent can set the variable, so it must not lift a gate.
        a = pe.answer(self.gate(), "audit", policy_mode=True)
        self.assertEqual(a.verdict.decision, Decision.DENY)
        self.assertEqual(a.action, "human_gate")

    def test_audit_mode_never_lifts_a_deny(self):
        a = pe.answer(pe.EngineDecision("deny", "x"), "audit")
        self.assertEqual(a.verdict.decision, Decision.DENY)

    def test_unknown_action_raises(self):
        with self.assertRaises(ValueError):
            pe.answer(pe.EngineDecision("maybe"))


class PolicyTest(unittest.TestCase):
    def test_configured_policy(self):
        seen = []
        policy = pe.PolicyEngine(tool_tiers=TIERS, manifest=dict(OPEN, human_required=True),
                                 conductor_tier="MAJOR", human_gate_mode="audit", record=seen.append)
        self.assertIs(policy.evaluate(_event("Bash"), _ctx()), ALLOW)
        self.assertEqual([s.gate_reason for s in seen], ["manifest_required"])
        policy.policy_mode = True
        self.assertEqual(policy.evaluate(_event("Bash"), _ctx()).decision, Decision.DENY)

    def test_manifest_callable_gets_the_event(self):
        got = []
        policy = pe.PolicyEngine(tool_tiers=TIERS,
                                 manifest=lambda ev: got.append(ev.tool.name) or dict(OPEN))
        self.assertIs(policy.evaluate(_event("Bash"), _ctx()), ALLOW)
        self.assertEqual(got, ["Bash"])

    def test_manifest_none_is_restrictive(self):
        policy = pe.PolicyEngine(tool_tiers=TIERS, manifest=lambda ev: None)
        self.assertEqual(policy.evaluate(_event("Bash"), _ctx()).decision, Decision.DENY)
        self.assertIs(policy.evaluate(_event("Read"), _ctx()), ALLOW)

    def test_restrictive_manifest_is_not_shared(self):
        policy = pe.PolicyEngine()
        policy._manifest_for(_event("Bash"))["permitted_tools"].append("*")
        self.assertEqual(pe.RESTRICTIVE_MANIFEST["permitted_tools"], [])


# Rows and calls the trust broker makes for Task and Agent before the engine runs.
_TRUST_EVENTS = ("delegation_event", "trust_check", "trust_deny")


def _expected_calls(decision, ans):
    """The audit-bus calls (method, event type, outcome) the hook makes for ``decision``."""
    calls = []
    for s in decision.steps:
        if s.call == pe.HUMAN_GATE:
            calls.append(["emit", "human_gate", "escalate"])
        else:
            calls.append([s.call, s.event_type, s.outcome])
    blocked = ans.verdict.decision != Decision.ALLOW
    calls.append(["emit", "refusal" if blocked else "decision", "deny" if blocked else "allow"])
    return calls


def _expected_rows(inputs, decision, ans):
    """The (event_type, outcome, tool_name, detail) rows the hook writes for ``decision``."""
    rows = []
    tool = inputs["tool_name"]
    for s in decision.steps:
        if s.call == pe.HUMAN_GATE:
            detail = {"gate_id": "<UUID-n>", "gate_reason": s.gate_reason, "gate_kind": s.gate_kind,
                      "prompt_shown": s.gate_reason, "wait_start": "<TS>"}
            detail.update(s.detail or {})
            rows.append(("human_gate", "escalate", tool, json.dumps(detail)))
        else:
            rows.append((s.event_type, s.outcome, tool, json.dumps(s.detail) if s.detail else None))
    blocked = ans.verdict.decision != Decision.ALLOW
    rows.append(("refusal" if blocked else "decision", "deny" if blocked else "allow", tool,
                 json.dumps({"hook": "pre_tool_check", "action": ans.action,
                             "reason": ans.audit_reason[:1024]})))
    return ([r for r in rows if r[0] != "tool_invoked"] + [r for r in rows if r[0] == "tool_invoked"])


class LauncherWiringTest(unittest.TestCase):
    """The reference launcher's dispatch (``_core_answer``) with governance stubbed: what
    it hands the core and writes back. Root-owned policy mode cannot be set up in the
    golden sandbox (the policy directory must be root-owned), so its wiring is pinned here."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("pe_launcher_under_test", _LAUNCHER)
        self.launcher = importlib.util.module_from_spec(spec)
        argv, path = sys.argv[:], sys.path[:]
        sys.argv = [_LAUNCHER, os.path.abspath(os.sep)]
        try:
            spec.loader.exec_module(self.launcher)
        finally:
            sys.argv[:], sys.path[:] = argv, path
        self.calls = []
        calls = self.calls

        class Bus:
            def emit(self, event_type, manifest, **kw):
                calls.append(("emit", event_type, kw))

            def emit_nowait(self, event_type, manifest, **kw):
                calls.append(("emit_nowait", event_type, kw))

        def emit_human_gate(audit_bus, manifest, tool_name, gate_reason, gate_kind,
                            extra_detail=None):  # governance's signature at the tag
            calls.append(("human_gate", tool_name, {"gate_reason": gate_reason,
                                                    "gate_kind": gate_kind,
                                                    "extra_detail": extra_detail}))

        audit_bus = types.ModuleType("governance.lib.audit_bus")
        audit_bus.EventType = lambda value: "EventType(%s)" % value
        engine_mod = types.ModuleType("governance.lib.policy_engine")
        engine_mod._emit_human_gate = emit_human_gate
        stubs = {"governance": types.ModuleType("governance"),
                 "governance.lib": types.ModuleType("governance.lib"),
                 "governance.lib.audit_bus": audit_bus,
                 "governance.lib.policy_engine": engine_mod}
        patcher = mock.patch.dict(sys.modules, stubs)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.engine = types.SimpleNamespace(audit_bus=Bus(), tool_tiers=TIERS)

    def run_launcher(self, manifest, tool, state=None, **env):
        names = ("GOVERNANCE_HUMAN_GATE_MODE", "GOVERNANCE_POLICY_DIR")
        clean = {k: v for k, v in os.environ.items() if k not in names}
        clean.update(env)
        with mock.patch.dict(os.environ, clean, clear=True):
            return self.launcher._core_answer(self.engine, manifest, tool, state)

    def test_steps_go_through_the_bus_in_order(self):
        a = self.run_launcher(dict(OPEN, max_autonomy_depth=0), "Bash")
        self.assertEqual(a.action, "human_gate")
        self.assertEqual([c[0] for c in self.calls], ["emit", "emit", "human_gate"])
        self.assertEqual(self.calls[0][1], "EventType(circuit_break)")
        self.assertEqual(self.calls[2][2], {"gate_reason": "autonomy_depth_exhausted",
                                            "gate_kind": "unscheduled", "extra_detail": None})
        self.calls[:] = []
        self.run_launcher(dict(OPEN), "NotebookEdit", {"governance": {"conductor_tier": "MAJOR"}})
        self.assertEqual(self.calls[0], ("human_gate", "NotebookEdit", {
            "gate_reason": "major_tier_elevated_tool", "gate_kind": "scheduled",
            "extra_detail": {"conductor_tier": "MAJOR"}}))
        self.calls[:] = []
        a = self.run_launcher(dict(OPEN), "Bash", {"governance": {"conductor_tier": "MINOR"}})
        self.assertEqual(a.action, "allow")
        self.assertEqual(self.calls, [("emit_nowait", "EventType(tool_invoked)",
                                       {"tool_name": "Bash", "outcome": "allow"})])

    def test_audit_mode_allows_a_gate_outside_policy_mode(self):
        a = self.run_launcher(dict(OPEN, human_required=True), "Bash",
                              GOVERNANCE_HUMAN_GATE_MODE=" Audit ")
        self.assertIs(a.verdict, ALLOW)
        self.assertEqual(a.action, "human_gate_audit")

    def test_gate_variables_are_read_after_the_decision(self):
        # As the hook: the mode is read once the gate is recorded, not before the decision.
        def set_mode(*args, **kwargs):
            os.environ["GOVERNANCE_HUMAN_GATE_MODE"] = "audit"

        sys.modules["governance.lib.policy_engine"]._emit_human_gate = set_mode
        a = self.run_launcher(dict(OPEN, human_required=True), "Bash")
        self.assertEqual(a.action, "human_gate_audit")

    def test_policy_mode_ignores_audit_mode(self):
        # GOVERNANCE_POLICY_DIR set (even empty) is root-owned policy mode.
        for policy_dir in ("", "/etc/governance"):
            a = self.run_launcher(dict(OPEN, human_required=True), "Bash",
                                  GOVERNANCE_HUMAN_GATE_MODE="audit",
                                  GOVERNANCE_POLICY_DIR=policy_dir)
            self.assertEqual(a.verdict.decision, Decision.DENY, policy_dir)
            self.assertEqual(a.action, "human_gate")


class GoldenRecordingTest(unittest.TestCase):
    """The core against the recording, in process: no governance checkout needed."""

    @classmethod
    def setUpClass(cls):
        cls.payloads = _read("payloads.jsonl")
        cls.cases = _read("cases.jsonl")

    def test_one_case_per_payload_in_order(self):
        ids = [p["id"] for p in self.payloads]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual([c["id"] for c in self.cases], ids)

    def test_corpus_covers_every_decision(self):
        engine = [c for c in self.cases if c.get("engine")]
        self.assertGreaterEqual(len(engine), 90)
        reasons = set()
        for c in engine:
            d = c["stdout"]
            for text in ("Tool not in agent's permitted_tools", "Autonomy depth exhausted",
                         "Agent manifest requires human approval",
                         "MAJOR task + elevated tool requires human approval"):
                if text in d:
                    reasons.add(text)
        self.assertEqual(len(reasons), 4)
        actions = {json.loads(r["detail"])["action"] for c in engine if c["audit"]
                   for r in c["audit"]["rows"] if r["event_type"] in ("decision", "refusal")}
        self.assertEqual(actions, {"allow", "deny", "human_gate", "human_gate_audit"})

    def test_core_decides_as_recorded(self):
        checked, bad = _differences(self.cases, pe.decide)
        self.assertEqual(bad, [])
        self.assertGreaterEqual(checked, 90)

    def test_a_changed_decision_is_caught(self):
        # Negative controls for the check above: a core that ignores the conductor tier,
        # or allows every human gate, is reported on exactly the cases it changes.
        def no_tier(manifest, tool_name, tool_tiers, conductor_tier, record=None):
            return pe.decide(manifest, tool_name, tool_tiers, None, record)

        _, bad = _differences(self.cases, no_tier)
        self.assertIn("conductor: MAJOR + elevated", bad)
        self.assertIn("conductor: MINOR + standard", bad)
        self.assertNotIn("tier: exempt Read", bad)

        def depth_ignored(manifest, tool_name, tool_tiers, conductor_tier, record=None):
            return pe.decide(dict(manifest, max_autonomy_depth=9), tool_name, tool_tiers,
                             conductor_tier, record)

        _, bad = _differences(self.cases, depth_ignored)
        self.assertIn("manifest: depth 0", bad)
        self.assertIn("manifest: depth a string", bad)

        def no_circuit_break(manifest, tool_name, tool_tiers, conductor_tier, record=None):
            d = pe.decide(manifest, tool_name, tool_tiers, conductor_tier, record)
            return pe.EngineDecision(d.action, d.reason, d.gate_type,
                                     tuple(s for s in d.steps if s.event_type != pe.CIRCUIT_BREAK))

        _, bad = _differences(self.cases, no_circuit_break)
        self.assertIn("manifest: depth 0", bad)
        self.assertNotIn("manifest: human_required", bad)

        # A recording whose leading circuit_break row is gone (calls kept) is caught too:
        # the whole row sequence is compared, not its tail.
        cut = json.loads(json.dumps(self.cases))
        for case in cut:
            if case["id"] == "manifest: depth 0":
                case["audit"]["rows"] = [r for r in case["audit"]["rows"]
                                         if r["event_type"] != pe.CIRCUIT_BREAK]
        _, bad = _differences(cut, pe.decide)
        self.assertEqual(bad, ["manifest: depth 0"])

        def queued_check(manifest, tool_name, tool_tiers, conductor_tier, record=None):
            d = pe.decide(manifest, tool_name, tool_tiers, conductor_tier, record)
            return pe.EngineDecision(d.action, d.reason, d.gate_type, tuple(
                pe.AuditStep(pe.EMIT_NOWAIT, s.event_type, s.outcome, s.detail)
                if s.event_type == pe.POLICY_CHECK else s for s in d.steps))

        def swapped(manifest, tool_name, tool_tiers, conductor_tier, record=None):
            d = pe.decide(manifest, tool_name, tool_tiers, conductor_tier, record)
            steps = list(d.steps)
            if len(steps) > 1 and steps[0].event_type == pe.CIRCUIT_BREAK:
                steps[0], steps[1] = steps[1], steps[0]
            return pe.EngineDecision(d.action, d.reason, d.gate_type, tuple(steps))

        _, bad = _differences(self.cases, swapped)
        self.assertIn("manifest: depth 0", bad)
        self.assertNotIn("manifest: human_required", bad)

        _, bad = _differences(self.cases, queued_check)
        self.assertIn("tier: standard Bash", bad)  # the same row, but queued: calls differ
        self.assertNotIn("tier: exempt Read", bad)


def _differences(cases, decide):
    """``(checked, ids)``: how many recorded engine calls were checked against ``decide``
    (and the core's ``answer``), and the ids of those whose recording it does not match:
    the hook's stdout, the audit rows the engine and the hook wrote (after any trust
    broker rows), or the exception the engine raised."""
    checked, bad = 0, []
    for case in cases:
        seen = case.get("engine")
        if not seen or not seen["exact"]:
            continue
        checked += 1
        inputs = seen["inputs"]
        rows = case["audit"]["rows"] if case["audit"] else []
        try:
            decision = decide(inputs["manifest"], inputs["tool_name"], inputs["tool_tiers"],
                              inputs["conductor_tier"])
        except Exception as exc:
            # CPython 3.13 reworded one TypeError; the recording is 3.9's wording.
            message = re.sub(r"(argument of type '[^']+' is not) a container or iterable",
                             r"\g<1> iterable", str(exc))
            ok = (case["stdout"] == "{}\n" and not rows
                  and ("\n%s: %s\n" % (type(exc).__name__, message)) in case["stderr"])
            if not ok:
                bad.append(case["id"])
            continue
        ans = pe.answer(decision, inputs["human_gate_mode"] or "", inputs["policy_mode"])
        out = {} if ans.verdict.decision == Decision.ALLOW else {
            "decision": "block", "reason": ans.verdict.reason}
        want = _expected_rows(inputs, decision, ans)
        got = [(r["event_type"], r["outcome"], r["tool_name"],
                re.sub(r'("gate_id": ")<UUID-\d+>(")', r"\1<UUID-n>\2", r["detail"]) if r["detail"] else r["detail"])
               for r in rows if r["event_type"] not in _TRUST_EVENTS]
        calls = [c for c in case["calls"] if c[1] not in _TRUST_EVENTS]
        if (case["stdout"] != json.dumps(out) + "\n" or got != want
                or calls != _expected_calls(decision, ans)):
            bad.append(case["id"])
    return checked, bad


class GoldenToolTest(unittest.TestCase):
    def test_uuids_are_numbered_by_identity(self):
        spec = importlib.util.spec_from_file_location("pe_golden_under_test", _GOLDEN_TOOL)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        a, b = "0f8fad5b-d9cb-469f-a165-70867728950e", "7c9e6679-7425-40de-944b-e07fc1f90ae7"
        uuids = tool.Uuids()
        self.assertEqual(tool.normalise("%s %s %s" % (a, b, a), "/r", "/g", uuids),
                         "<UUID-1> <UUID-2> <UUID-1>")
        self.assertEqual(tool.normalise(b, "/r", "/g", uuids), "<UUID-2>")
        self.assertEqual(tool.normalise("%s %s" % (a, b), "/r", "/g"), "<UUID> <UUID>")

    def test_the_sandbox_is_made_under_tmp_whatever_tmpdir_says(self):
        """Three recorded cases hold the name and mode of the sandbox's parent directory."""
        spec = importlib.util.spec_from_file_location("pe_golden_under_test", _GOLDEN_TOOL)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with mock.patch.object(tool.tempfile, "mkdtemp", side_effect=InterruptedError) as made:
            with self.assertRaises(InterruptedError):
                tool.run_case({}, sys.executable, "/g")
        self.assertEqual(made.call_args[1].get("dir"), "/tmp")

    def test_macos_name_of_the_temporary_directory_is_read_as_tmp(self):
        """The recordings were made on macOS, where /tmp resolves to /private/tmp."""
        spec = importlib.util.spec_from_file_location("pe_golden_under_test", _GOLDEN_TOOL)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        said = "governance: policy %s refused (uid 0, mode 1777, group or other can write it)"
        for path in ("/tmp", "/private/tmp"):
            self.assertEqual(tool.normalise(said % path, "/r", "/g"), said % "/tmp")
        self.assertEqual(tool.normalise(said % "/private/tmp/x", "/r", "/g"), said % "/private/tmp/x")


@unittest.skipUnless(os.environ.get(_GOV_ENV), "set %s to a governance--v0.5.0 checkout" % _GOV_ENV)
class GovernanceReplayTest(unittest.TestCase):
    def replay(self, *flags):
        proc = subprocess.run([sys.executable, _GOLDEN_TOOL, "replay", *flags,
                               "--gov", os.environ[_GOV_ENV]], capture_output=True, text=True,
                              timeout=1800)
        self.assertEqual(proc.returncode, 0, proc.stdout[-4000:] + proc.stderr[-2000:])
        self.assertRegex(proc.stdout, r"identical=\d+ mismatch=0")

    def test_core_replay_is_identical(self):
        self.replay("--core")

    def test_the_observing_runner_changes_nothing(self):
        # Without the runner (no calls log), the hook and the launcher still match.
        self.replay("--plain")
        self.replay("--core", "--plain")


if __name__ == "__main__":
    unittest.main()
