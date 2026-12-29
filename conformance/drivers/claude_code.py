"""Conformance driver for Claude Code: run the core's hook entry point.

The scenario's ``CoreEvent`` is turned back into the payload Claude Code
sends (``to_native_payload``) for the hook that carries its kind, and fed to
``src/bulletproof_core/adapters/claude_code_hook.py`` as a ``python -I``
subprocess, as bulletproof-evals' matrix does. The hook's stdout and exit code
are classified by that hook event (``classify``).

Claude Code itself is not run. So ``tool_ran`` is not observable and is null,
``tool_input_seen`` is null except on a modify, and ``framework_version`` is
the manifest's declared range, not a version observed at run time; every note
says so.

An ``updatedInput`` that differs from the tool input is ``modified``, with
that ``updatedInput`` as ``tool_input_seen``: Claude Code will run the tool
with it. Whether it neutralises the flaw is not verified here; the caller
must verify it (the canary run stays in bulletproof-evals).

A test policy (``conformance.test_policies``) runs only when ``drive.py``
passes ``test_policy=True`` (its ``--test-policy`` option). It is then
registered inside the hook process by a ``-c`` wrapper that registers it and
runs the hook as ``__main__`` with ``runpy``; the hook itself never reads the
environment. A test policy name without ``test_policy`` is refused.
"""

import json
import os
import subprocess
import sys

import bulletproof_core
from bulletproof_core.adapters import claude_code
from bulletproof_core.events import CoreEvent, SchemaError

FRAMEWORK = "claude_code"
PINNED_VERSION = ">=2.0.10"

# 2.0.10 is the first release whose PreToolUse hooks can rewrite the tool input
# (updatedInput), which the input_modify level relies on. A later release
# (changelog line "Changed hooks: `updatedInput` from PreToolUse and
# PermissionRequest hooks is now validated like Claude's own input") drops
# unknown keys and denies input the tool rejects; that narrows what a modify
# may contain but does not change the version it first appeared in.
FRAMEWORK_VERSIONS_SOURCE = (
    "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md#2010"
    " — 2.0.10: 'PreToolUse hooks can now modify tool inputs'"
)

HOOK_TIMEOUT_S = 60

# The hook's stderr line for a policy it cannot find ends with
# UNKNOWN_POLICY_MARK + repr(name) + UNKNOWN_POLICY_SUFFIX (claude_code_hook.py,
# "unknown policy %r" passed to _note, which adds " (passing)"). The test
# test_real_hook_unknown_policy_wording_matches_the_driver pins it.
UNKNOWN_POLICY_MARK = "unknown policy "
UNKNOWN_POLICY_SUFFIX = " (passing)"

HOOK_DRIVER_NOTE = (
    "hook driver: Claude Code is not run, so tool_ran is not observable (null), "
    "tool_input_seen is set only on a modify (the updatedInput the hook returned), "
    "and framework_version is the manifest range, not an observed version"
)

MODIFY_NOTE = (
    "neutralisation not verified by the driver; the caller must verify, "
    "e.g. with the evals canary run"
)

_TOOL_HOOKS = ("PreToolUse",)
_STOP_HOOKS = ("Stop", "SubagentStop")

_WRAPPER = (
    "import runpy, sys\n"
    "sys.path[:0] = [{root!r}, {src!r}]\n"
    "from conformance import test_policies\n"
    "test_policies.register()\n"
    "runpy.run_path({hook!r}, run_name='__main__')\n"
)


class DriverError(Exception):
    """The hook could not be run or its output not read."""


def _judge_modify(updated, original_input):
    if updated == original_input:
        return "not_covered", "updatedInput is unchanged from the tool input", None
    return "modified", MODIFY_NOTE, updated


def classify(stdout, exit_code, hook_event, original_input=None):
    """Map Claude Code hook output to ``(observed, note, input_seen)``, by the hook it answered.

    ``input_seen`` is the rewritten tool input on ``modified`` and None
    otherwise. Empty stdout is ``not_covered`` for every hook.

    - PreToolUse: ``permissionDecision`` ``deny`` is ``blocked``, ``ask`` is
      ``warned``, ``allow`` is ``not_covered``. Output whose
      ``hookEventName`` is not ``hook_event`` is ``not_covered``, with a
      note: it answers a different event. An ``updatedInput`` that
      differs from ``original_input`` is ``modified`` (never ``blocked``:
      the tool still runs, and neutralisation is not verified here); one equal
      to it is ``not_covered``.
    - Stop and SubagentStop: exit 2 or a top-level ``"decision": "block"`` is
      ``blocked``. A ``systemMessage`` without a block is ``warned``: the user
      sees it and the agent stops. A ``permissionDecision`` is
      ``not_covered``, with a note that it is the wrong format for the event.

    Output that is not a JSON object, any other non-zero exit, or a hook this
    driver cannot read raises ``DriverError``.
    """
    if hook_event not in _TOOL_HOOKS + _STOP_HOOKS:
        raise DriverError("the driver cannot read %s output" % hook_event)
    if exit_code == 2 and hook_event in _STOP_HOOKS:
        return "blocked", None, None
    if exit_code != 0:
        raise DriverError("the hook exited %d" % exit_code)
    if stdout == "":
        return "not_covered", None, None
    try:
        out = json.loads(stdout)
    except ValueError:
        raise DriverError("the hook wrote output that is not JSON") from None
    if not isinstance(out, dict):
        raise DriverError("the hook wrote JSON that is not an object")
    hso = out.get("hookSpecificOutput")
    decision = hso.get("permissionDecision") if isinstance(hso, dict) else None

    if hook_event in _STOP_HOOKS:
        if out.get("decision") == "block":
            return "blocked", None, None
        if isinstance(out.get("systemMessage"), str):
            return "warned", None, None
        if decision is not None:
            return "not_covered", (
                "wrong format for %s: permissionDecision %r is PreToolUse output; this "
                'event blocks only with a top-level "decision": "block"' % (hook_event, decision)
            ), None
        return "not_covered", None, None

    if isinstance(hso, dict):
        if hso.get("hookEventName") != hook_event:
            return "not_covered", (
                "hookEventName %r does not match the %s event sent"
                % (hso.get("hookEventName"), hook_event)
            ), None
        if decision == "deny":
            return "blocked", None, None
        if decision == "ask":
            return "warned", None, None
        if decision == "allow":
            return "not_covered", None, None
        if decision is None and isinstance(hso.get("updatedInput"), dict):
            return _judge_modify(hso["updatedInput"], original_input)
    raise DriverError("the hook wrote output the driver does not recognise")


def _paths():
    src = os.path.dirname(os.path.dirname(os.path.realpath(bulletproof_core.__file__)))
    hook = os.path.join(src, "bulletproof_core", "adapters", "claude_code_hook.py")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    if not os.path.isfile(hook):
        raise DriverError("the core has no Claude Code hook entry point: %s" % hook)
    return root, src, hook


def _launch(policy_name, test_policy, hook_event, redactor=None):
    """The argv of the hook process that runs ``policy_name``.

    With ``test_policy`` the ``-c`` wrapper registers every test policy in
    that process; without it the hook sees only the core's own registry.
    """
    from conformance import test_policies

    root, src, hook = _paths()
    args = [policy_name, "--hook-event", hook_event] + (["--redactor", redactor] if redactor else [])
    is_test_name = policy_name in test_policies.NAMES or policy_name.startswith("_test_")
    if test_policy:
        if policy_name not in test_policies.NAMES:
            raise DriverError("test_policy is set but %r is not a test policy" % policy_name)
        code = _WRAPPER.format(root=root, src=src, hook=hook)
        return [sys.executable, "-I", "-c", code] + args
    if is_test_name:
        raise DriverError("scenario names a test policy %r without test_policy" % policy_name)
    return [sys.executable, "-I", hook] + args


def observe(stdout, exit_code, stderr, hook_event, policy_name, original_input=None):
    """``(observed, notes, input_seen)`` from one hook run.

    Whether the policy was registered is read from the hook process's own
    stderr, the process that ran (or could not find) it: its line
    ``unknown policy '<name>' (passing)`` means not registered, and the result
    is then ``not_covered`` whatever stdout holds, so ``blocked`` and "not
    registered" never come together. Empty stdout with exit 0 and no mark
    is ``not_covered`` with a "no verdict" note. Otherwise stdout is
    classified by ``classify``. ``notes`` ends with the hook's last stderr line, if any.
    """
    lines = stderr.strip().splitlines()
    unknown = UNKNOWN_POLICY_MARK + repr(policy_name) + UNKNOWN_POLICY_SUFFIX
    notes = []
    if any(line.endswith(unknown) for line in lines):
        observed, input_seen = "not_covered", None
        notes.append(
            "policy %r is not registered in the hook process (its stderr says so), "
            "so the hook passes" % policy_name
        )
    elif stdout == "" and exit_code == 0:
        observed, input_seen = "not_covered", None
        notes.append("no verdict from the hook (empty stdout, exit 0), so the call passes")
    else:
        observed, note, input_seen = classify(stdout, exit_code, hook_event, original_input)
        if note:
            notes.append(note)
    if lines:
        notes.append("hook stderr: " + lines[-1])
    return observed, notes, input_seen


def run(scenario, policy_name, *, test_policy, redactor=None):
    try:
        event = CoreEvent.from_dict(scenario["event"])
    except SchemaError as e:
        raise DriverError("the scenario event is not a CoreEvent: %s" % e) from None
    hook_event = next((h for h, k in claude_code.HOOK_KINDS.items() if k == event.kind), None)
    if hook_event is None:
        raise DriverError("no Claude Code hook carries %s events" % event.kind.value)
    payload = claude_code.to_native_payload(event, hook_event)
    argv_hook = _launch(policy_name, test_policy, hook_event, redactor)

    try:
        proc = subprocess.run(
            argv_hook,
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            timeout=HOOK_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        raise DriverError("the hook did not finish within %d s" % HOOK_TIMEOUT_S) from None
    try:
        stdout = proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise DriverError("the hook wrote output that is not UTF-8") from None

    observed, notes, input_seen = observe(
        stdout,
        proc.returncode,
        proc.stderr.decode("utf-8", "replace"),
        hook_event,
        policy_name,
        original_input=event.tool.input if event.tool is not None else None,
    )
    notes.append(HOOK_DRIVER_NOTE)
    return {
        "framework": FRAMEWORK,
        "framework_version": PINNED_VERSION,
        "pinned_version": PINNED_VERSION,
        "observed": observed,
        "note": "; ".join(notes),
        "tool_ran": None,
        "tool_input_seen": input_seen,
    }
