#!/usr/bin/env python3
"""Reference launcher: governance's PreToolUse hook with the policy engine decided by
bulletproof-core.

    python -I tools/policy_engine_launcher.py <governance plugin root>  < payload

This is ``hooks/pre_tool_check.py`` of bulletproof-governance-plugin at
``governance--v0.5.0`` (4806b26), byte for byte except for two places, marked
``CORE:`` below:

1. Bootstrap. The hook found its plugin from its own location; this file lives in the
   core repository, so the plugin root it stands in for is its first argument (with
   ``GOVERNANCE_POLICY_DIR`` set it is used as the hook's own root was, and
   ``CLAUDE_PLUGIN_ROOT`` is ignored, as before). The core is this checkout's ``src``.
2. The policy-engine step. Governance still does all the I/O it did: it builds the
   engine (audit bus, then the tool-tier file through its policy reader, root-owned
   mode included), reads the conductor state file, resolves the manifest, writes every
   audit row and the pending-gate record, and prints the hook's answer in its own
   format. ``bulletproof_core.policies.policy_engine`` makes every decision: the
   tool tier, the manifest checks, the conductor tier and tier matrix, which audit rows
   to write and in what order, and how a human gate is answered
   (``GOVERNANCE_HUMAN_GATE_MODE``, ignored in policy mode).

tools/policy_engine_golden.py replays the golden corpus through this file and through
the unmodified hook; byte parity of stdout, exit code, audit rows and side files is the
evidence that the core decides as the engine did. A governance release that vendors the
core changes its hook the same way.

Governance PreToolUse hook — policy and trust evaluation.

Runs trust broker for the subagent-dispatch tool (`Task`, named `Agent` in current
Claude Code) for delegation mediation, then policy engine for all tools.

Terminal actions: `deny` blocks; `human_gate` blocks (set
GOVERNANCE_HUMAN_GATE_MODE=audit to record it and allow instead). An exception inside
this hook fails OPEN and is logged: that is this hook's documented stance
(docs/ADMINISTRATOR.md), because a bug here would otherwise stop every tool call. The
approval gate is the fail-closed hook.
"""

import json
import os
import sys
from pathlib import Path

# CORE: the plugin root is the first argument (see the module docstring); the core is
# this checkout's src. Argument handling is the launcher's, before anything else runs.
if len(sys.argv) != 2 or not os.path.isabs(sys.argv[1]):
    sys.stderr.write("usage: policy_engine_launcher.py <absolute governance plugin root>\n")
    sys.exit(64)
_CORE_SRC = str(Path(__file__).resolve().parent.parent / "src")

# Bootstrap import path
# With a root-owned policy dir (GOVERNANCE_POLICY_DIR set) the environment does not pick
# the code that runs: the hook's own location does (CLAUDE_PLUGIN_ROOT is ignored).
_OWN_ROOT = str(Path(sys.argv[1]).resolve())
PLUGIN_ROOT = Path(_OWN_ROOT if os.environ.get("GOVERNANCE_POLICY_DIR") is not None
                   else os.environ.get("CLAUDE_PLUGIN_ROOT", _OWN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT))
sys.path.insert(1, _CORE_SRC)

DELEGATION_TOOLS = ("Task", "Agent")


# Seconds the decision/refusal record may take before the verdict is printed anyway.
AUDIT_BUDGET_S = 2.0


def _finish(output: dict, manifest, tool_name: str, action: str, reason: str = "") -> None:
    """Print the hook's answer, after recording it on the audit chain as a decision (the
    call goes through) or a refusal (it is blocked), keyed by the call's tool_use_id.
    Recording never changes the answer and this record is bounded by AUDIT_BUDGET_S; a
    failure is reported loudly. (The policy engine's own policy_check write, earlier in the
    hook, still waits on SQLite's busy timeout as it did before this record existed.)"""
    if manifest is not None:
        import threading

        def record() -> None:
            try:
                from governance.lib.audit_bus import EventType
                from governance.lib.singletons import get_audit_bus
                bus = get_audit_bus()
                blocked = output.get("decision") == "block"
                bus.emit(EventType.REFUSAL if blocked else EventType.DECISION, manifest,
                         outcome="deny" if blocked else "allow", tool_name=tool_name,
                         detail={"hook": "pre_tool_check", "action": action,
                                 "reason": reason[:1024]})
            except Exception as exc:  # noqa: BLE001 - recording must not change the decision
                print("governance: pre_tool_check verdict not audited (%s: %s)"
                      % (type(exc).__name__, exc), file=sys.stderr)

        worker = threading.Thread(target=record, daemon=True, name="pre-tool-audit")
        worker.start()
        worker.join(AUDIT_BUDGET_S)
        if worker.is_alive():
            print("governance: pre_tool_check verdict not audited within %.0fs (audit store "
                  "busy); answering anyway" % AUDIT_BUDGET_S, file=sys.stderr)
    print(json.dumps(output))


def _read_conductor_state():
    """CORE: load_conductor_tier's I/O half: the parsed conductor-state.json
    (CONDUCTOR_STATE_PATH), or None when it is missing or cannot be read or parsed. The
    core's conductor_tier_from_state is the other half."""
    state_path = Path(os.environ.get("CONDUCTOR_STATE_PATH", "conductor-state.json"))
    try:
        if not state_path.exists():
            return None
        with open(state_path) as f:
            return json.load(f)
    except Exception:
        return None


def _core_answer(engine, manifest, tool_name, conductor_state):
    """CORE: bulletproof-core's answer for this call; each audit step it makes is written
    through governance's own audit bus as it is made, as the engine wrote it."""
    from governance.lib.audit_bus import EventType
    from governance.lib.policy_engine import _emit_human_gate
    from bulletproof_core.policies import policy_engine as core

    bus = engine.audit_bus

    def record(step):
        if step.call == core.EMIT_NOWAIT:
            bus.emit_nowait(EventType(step.event_type), manifest,
                            tool_name=tool_name, outcome=step.outcome)
        elif step.call == core.EMIT:
            kwargs = {"tool_name": tool_name, "outcome": step.outcome}
            if step.detail is not None:
                kwargs["detail"] = step.detail
            bus.emit(EventType(step.event_type), manifest, **kwargs)
        elif step.call == core.HUMAN_GATE:
            _emit_human_gate(bus, manifest, tool_name, gate_reason=step.gate_reason,
                             gate_kind=step.gate_kind, extra_detail=step.detail)
        else:
            raise ValueError("unknown audit step %r" % (step.call,))

    # The decision and the answer are the core's PolicyEngine.answer() in two steps, so
    # the gate variables are read where the hook read them: after the decision, and only
    # for a human gate (the same values when the environment does not change mid-call).
    decision = core.decide(manifest, tool_name, engine.tool_tiers,
                           core.conductor_tier_from_state(conductor_state), record)
    if decision.action != core.ACTION_HUMAN_GATE:
        return core.answer(decision)
    return core.answer(decision, os.environ.get("GOVERNANCE_HUMAN_GATE_MODE", ""),
                       os.environ.get("GOVERNANCE_POLICY_DIR") is not None)


def main():
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(json.dumps({}))
            return

        input_data = json.loads(raw)
        tool_name = input_data.get("tool_name", "")
        tool_input = input_data.get("tool_input", {})

        from governance.lib.audit_bus import EventType
        from governance.lib.manifest import (
            DEFAULT_RESTRICTIVE_MANIFEST,
            resolve_manifest,
        )
        from governance.lib.policy_engine import load_conductor_tier
        from governance.lib.singletons import (
            get_audit_bus,
            get_policy_engine,
            get_registry,
            get_trust_broker,
            load_session_state,
            session_id_for,
        )
        from governance.lib.trust_broker import _extract_target_agent

        from governance.lib.paths import hook_agent_id
        raw_agent_id = hook_agent_id()
        agent_id = raw_agent_id if raw_agent_id else "unknown"
        session_state = load_session_state()
        session_id = session_id_for(input_data, session_state)

        # Resolve manifest — try registry, then static files, then allow-all fallback
        manifest = None
        if session_id:
            registry = get_registry()
            manifest = registry.get_active(agent_id, session_id)

        if not manifest:
            manifest = resolve_manifest(agent_id)

        # The TOP-LEVEL session (CLAUDE_AGENT_ID unset -> "unknown") falls back to the
        # shipped state/manifests/unknown.yaml, so a fresh install is not a total tool
        # blockage. A NAMED agent with no manifest keeps the restrictive default: it used
        # to be swapped for that same wildcard, trust-5 manifest, which made "no manifest"
        # the most privileged state an agent could be in (2026-11-10 review).
        if not manifest.get("permitted_tools") and agent_id == "unknown":
            manifest = resolve_manifest("unknown")

        manifest["agent_id"] = agent_id
        if session_id:
            manifest["audit_session_id"] = session_id
        # Every row this call emits (policy checks, denials, the final verdict) carries
        # the call's tool_use_id, and the build it belongs to is resolved from its cwd.
        if isinstance(input_data.get("tool_use_id"), str):
            manifest["tool_use_id"] = input_data["tool_use_id"]
        if isinstance(input_data.get("cwd"), str):
            manifest["cwd"] = input_data["cwd"]

        # Trust broker for delegation events
        # Claude Code renamed the subagent tool from Task to Agent; state/tool-tiers.yaml
        # already lists both. Matching only "Task" skipped delegation mediation entirely.
        if tool_name in DELEGATION_TOOLS:
            target_agent_id = _extract_target_agent(tool_input)
            if target_agent_id is None:
                # Unresolvable target — deny
                audit_bus = get_audit_bus()
                audit_bus.emit(
                    EventType.TRUST_DENY, manifest,
                    tool_name=tool_name, outcome="deny",
                    detail={
                        "deny_reason": "unresolvable_target",
                        "tool_input_keys": list(tool_input.keys()),
                    })
                _finish({
                    "decision": "block",
                    "reason": ("[Governance] Cannot resolve delegation "
                               "target — no subagent_type field"),
                }, manifest, tool_name, "trust_deny", "unresolvable_target")
                return

            task_description = tool_input.get("prompt", "")
            broker = get_trust_broker()
            trust_decision = broker.evaluate_delegation(
                manifest, target_agent_id, task_description)

            if trust_decision.action == "deny":
                _finish({
                    "decision": "block",
                    "reason": f"[Governance] {trust_decision.reason}",
                }, manifest, tool_name, "trust_deny", str(trust_decision.reason))
                return
            if trust_decision.action == "escalate":
                _finish({
                    "decision": "block",
                    "reason": f"[Governance] {trust_decision.reason}",
                }, manifest, tool_name, "trust_escalate", str(trust_decision.reason))
                return

        # Policy engine for all tools
        # CORE: governance builds the engine (its audit bus, then the tool tiers through
        # its policy reader) and reads the conductor state file, in the engine's order;
        # bulletproof-core decides, and governance writes each audit step it is handed.
        engine = get_policy_engine()
        conductor_state = _read_conductor_state()
        answer = _core_answer(engine, manifest, tool_name, conductor_state)
        from bulletproof_core.verdict import Decision
        if answer.verdict.decision == Decision.ALLOW:
            _finish({}, manifest, tool_name, answer.action, answer.audit_reason)
        else:
            _finish({
                "decision": "block",
                "reason": answer.verdict.reason,
            }, manifest, tool_name, answer.action, answer.audit_reason)

    except Exception:
        # Fail-open on any exception — but NEVER silently.
        #
        # An unlogged exception here emits exactly the same `{}` as a clean
        # allow, so a CRASHED gate is indistinguishable from a PERMITTING one.
        # That is the actual defect (scanner rule F-05): not that the hook
        # degrades to allow, but that the degradation leaves no trace.
        #
        # The terminal action is deliberately UNCHANGED (still allow) so no
        # caller is stranded by a governance bug. Only visibility is added.
        try:
            import traceback
            from datetime import datetime, timezone

            detail = traceback.format_exc()
            # Deliberately NOT security-errors.log. That file is written by
            # pre_tool_security.py's threat-detection path and reached 616 MB
            # / ~14.4M lines of repeated infra faults. Gate-degradation
            # records for THIS hook are rare and individually important;
            # burying them in that volume is how the last one went unnoticed
            # for four months. Separate file, separate signal.
            from governance.lib import paths
            log_path = paths.log_dir() / "pre-tool-check-failopen.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    "\n=== {ts} pre_tool_check FAIL-OPEN tool={tool!r} ===\n".format(
                        ts=datetime.now(timezone.utc).isoformat(),
                        tool=locals().get("tool_name", "<unset>"),
                    )
                )
                fh.write(detail)
            # stderr so the failure is visible in the current session too,
            # not only to whoever later reads the log.
            print(detail, file=sys.stderr)
        except Exception:
            # Logging must never convert a fail-open into a crash.
            pass
        print(json.dumps({}))


if __name__ == "__main__":
    main()
