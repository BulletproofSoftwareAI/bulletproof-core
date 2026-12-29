"""Codex CLI adapter: translation only.

``to_core_event`` turns a Codex hook payload into a ``CoreEvent``; ``render``
writes a ``Verdict`` as the hook's stdout and exit code. No policy runs here.

The facts below are from running Codex 0.172.0, not from its docs
(``conformance/drivers/CODEX_PROBE.md``):

- Codex sends the fields ``to_core_event`` reads in Claude Code's shape: a
  shell call is ``tool_name: "Bash"`` with ``tool_input: {"command": ...}``,
  and ``session_id``, ``tool_use_id``, ``tool_response`` and
  ``last_assistant_message`` mean the same. So translation delegates to
  ``claude_code.to_core_event`` and stamps ``framework="codex"``. Codex's extra
  keys (``turn_id``, ``cwd``, ``model``, ...) are ignored.
- Rendering is not compatible, in three ways:
  - Codex runs the tool on ``permissionDecision: "ask"``, so ask is rendered
    as deny.
  - Codex ignores ``updatedInput`` unless ``permissionDecision`` is
    ``"allow"``, so modify carries both.
  - Stop blocks with a top-level ``{"decision": "block", "reason": ...}``.
- A file edit is ``tool_name: "apply_patch"`` with the patch text as
  ``tool_input.command``. ``patch_input`` adds the ``edits``, ``file_paths``
  and ``file_path`` the file policies read, and the event's category is ``file_edit``. Codex reads
  files through the shell, so a policy that must see a file being read
  (``session_collision_guard``) gets nothing to compare with. The same patch typed
  as a shell command is a ``Bash`` call: a policy sees its text as a command, not
  as a write.
- Only the five hooks seen firing are accepted: ``SessionStart``,
  ``UserPromptSubmit``, ``PreToolUse``, ``PostToolUse`` and ``Stop``.
- Codex skips untrusted hooks silently (Q8), so the hook proves it runs with
  ``python -m bulletproof_core.adapters.codex check`` (``codex_check``). That
  check asks Codex to run a canary command, ``CHECK_CANARY_PREFIX`` plus 32 hex
  digits. ``check_canary_verdict`` denies exactly that command, once the named
  policy has evaluated a harmless rehearsal of it.
"""

from __future__ import annotations

import json

from ..events import CoreEvent, EventKind, SchemaError, ToolCategory, ToolRef
from ..verdict import Decision, Verdict
from . import claude_code

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Dict, Optional, Tuple

FRAMEWORK = "codex"
ADAPTER_VERSION = claude_code.ADAPTER_VERSION

HOOK_KINDS: Dict[str, EventKind] = {
    "PreToolUse": EventKind.PRE_TOOL,
    "PostToolUse": EventKind.POST_TOOL,
    "UserPromptSubmit": EventKind.PROMPT,
    "SessionStart": EventKind.SESSION_START,
    "Stop": EventKind.STOP,
}

ASK_PREFIX = "needs confirmation, which a Codex hook cannot ask for, so it is denied: "

# The check's canary: a harmless command in a temporary directory, named with a
# fresh nonce, which no real command matches. Its deny is reported under the
# reserved test-policy name, which no real policy may use.
CHECK_CANARY_PREFIX = "touch bp-codex-check-canary-"
CHECK_DENY_POLICY = "_test_deny"
CHECK_DENY_REASON = "_test_deny: bulletproof codex check canary"
_HEX = frozenset("0123456789abcdef")


def is_check_canary(command: object) -> bool:
    """True for ``CHECK_CANARY_PREFIX`` followed by exactly 32 lowercase hex digits."""
    if not isinstance(command, str) or not command.startswith(CHECK_CANARY_PREFIX):
        return False
    nonce = command[len(CHECK_CANARY_PREFIX):]
    return len(nonce) == 32 and set(nonce) <= _HEX


CHECK_REHEARSAL_COMMAND = "true"


def check_canary_verdict(event: CoreEvent, hook: str) -> Optional[Tuple[Verdict, CoreEvent]]:
    """For the check's canary shell call on PreToolUse: ``(deny, rehearsal)``; None otherwise.

    ``rehearsal`` is the same call with the harmless command
    ``CHECK_REHEARSAL_COMMAND``. ``claude_code_hook.run`` has the real policy
    evaluate it before the deny is rendered, so a policy too slow for the hook
    timeout also times out the canary.
    """
    if hook != "PreToolUse" or event.kind != EventKind.PRE_TOOL or event.tool is None:
        return None
    if event.tool.name != "Bash" or not is_check_canary(event.tool.input.get("command")):
        return None
    rehearsal = CoreEvent(
        kind=event.kind,
        session_id=event.session_id,
        framework=event.framework,
        adapter_version=event.adapter_version,
        tool_use_id=event.tool_use_id,
        agent_id=event.agent_id,
        tool=ToolRef(name="Bash", category=ToolCategory.SHELL, input={"command": CHECK_REHEARSAL_COMMAND}),
        person=event.person,
    )
    return Verdict(Decision.DENY, reason=CHECK_DENY_REASON, policy=CHECK_DENY_POLICY), rehearsal


PATCH_TOOL = "apply_patch"
_PATCH_FILE = ("*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ")
_PATCH_FRAME = ("*** Begin Patch", "*** End Patch", "*** End of File")
_PATCH_KEYS = ("edits", "file_path", "file_paths")


def patch_input(tool_input: dict) -> dict:
    """``tool_input`` of an ``apply_patch`` call, plus what the file policies read.

    ``edits`` holds one ``{"file_path", "new_string"}`` per file header of the patch, with
    the lines it adds. The destination of a move is a file of its own, and the lines after
    it are its. ``file_paths`` lists the files; ``file_path`` is there when there is one.
    Paths are as the patch gives them. As in Codex, only ``\\n`` or ``\\r\\n`` ends a line, and a
    header may be indented except after an update header, where such a line is context. A
    patch with a line this does not know also gets an edit that holds the whole patch, and
    a call without a patch text one that holds its input as JSON: an error here would let
    the call pass, because the hook passes what it cannot translate.
    """
    patch = tool_input.get("command")
    if not isinstance(patch, str):
        whole = json.dumps(tool_input, ensure_ascii=False)
        return dict(tool_input, edits=[{"file_path": "", "new_string": whole}])
    edits: list = []
    unknown = updating = False
    for line in patch.split("\n"):
        line = line[:-1] if line.endswith("\r") else line
        text = line.strip()
        start = line if updating else text
        header = next((h for h in _PATCH_FILE if start.startswith(h)), None)
        if line.startswith("+"):
            if not edits:
                edits.append({"file_path": "", "new_string": []})
            edits[-1]["new_string"].append(line[1:])
        elif header is not None:
            edits.append({"file_path": text[len(header):], "new_string": []})
            updating = header in ("*** Update File: ", "*** Move to: ")
        elif text and text not in _PATCH_FRAME and not line.startswith((" ", "-", "@@")):
            unknown = True
    for edit in edits:
        edit["new_string"] = "\n".join(edit["new_string"])
    paths = list(dict.fromkeys(e["file_path"] for e in edits if e["file_path"]))
    if unknown:
        edits.append({"file_path": "", "new_string": patch})
    out = dict(tool_input, edits=edits, file_paths=paths)
    if len(paths) == 1:
        out["file_path"] = paths[0]
    return out


def to_core_event(payload: dict, hook: str) -> CoreEvent:
    """Translate a Codex hook payload into a ``CoreEvent``.

    The same fields and rules as ``claude_code.to_core_event``, with
    ``framework`` ``"codex"``, and an ``apply_patch`` call as a ``file_edit`` with
    ``patch_input``. Raises ``SchemaError`` for a hook outside
    ``HOOK_KINDS`` or a malformed payload.
    """
    if not isinstance(hook, str) or hook not in HOOK_KINDS:
        raise SchemaError("unknown hook event %r" % (hook,))
    event = claude_code.to_core_event(payload, hook)
    tool = event.tool
    if tool is not None and tool.name == PATCH_TOOL:
        tool = ToolRef(name=tool.name, category=ToolCategory.FILE_EDIT, input=patch_input(tool.input))
    return CoreEvent(
        kind=event.kind,
        session_id=event.session_id,
        framework=FRAMEWORK,
        adapter_version=ADAPTER_VERSION,
        tool_use_id=event.tool_use_id,
        agent_id=event.agent_id,
        tool=tool,
        result=event.result,
        claim=event.claim,
    )


def render(verdict: Verdict, hook: str, tool_name: Optional[str] = None) -> Tuple[str, int]:
    """Render ``verdict`` as Codex hook output: ``(stdout, exit_code)``.

    - allow, on every hook: ``("", 0)``.
    - PreToolUse deny: ``hookSpecificOutput`` with ``hookEventName``,
      ``permissionDecision: "deny"`` and ``permissionDecisionReason``, byte for
      byte what ``claude_code.render`` writes.
    - PreToolUse ask: the same deny, its reason prefixed with ``ASK_PREFIX``.
    - PreToolUse modify: ``hookSpecificOutput`` with ``hookEventName``,
      ``permissionDecision: "allow"`` and ``updatedInput``. When ``tool_name``, the tool
      that was called, is ``apply_patch``, the keys ``patch_input`` added are left out.
      Without a ``tool_name``, an input with ``edits`` and ``file_paths`` counts as one.
      ``notice`` is not rendered.
    - Stop deny: ``{"decision": "block", "reason": ...}``.

    The exit code is always 0. Raises ``ValueError`` for an unknown hook, a
    modify without ``updated_input``, and any other combination (for example
    deny on PostToolUse, or ``continue``), which this adapter does not render.
    """
    if not isinstance(hook, str) or hook not in HOOK_KINDS:
        raise ValueError("unknown hook event %r" % (hook,))
    decision = verdict.decision
    if decision == Decision.ALLOW:
        return "", 0
    if hook == "PreToolUse":
        if decision == Decision.DENY:
            return claude_code.render(verdict, hook)
        if decision == Decision.ASK:
            out = {
                "hookSpecificOutput": {
                    "hookEventName": hook,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": ASK_PREFIX + verdict.reason,
                }
            }
            return json.dumps(out) + "\n", 0
        if decision == Decision.MODIFY:
            if verdict.updated_input is None:
                raise ValueError("a modify verdict needs updated_input")
            updated = verdict.updated_input
            patch = tool_name == PATCH_TOOL if tool_name is not None else (
                "edits" in updated and "file_paths" in updated)
            if patch:  # patch_input's keys are not Codex's
                updated = {k: v for k, v in updated.items() if k not in _PATCH_KEYS}
            out = {
                "hookSpecificOutput": {
                    "hookEventName": hook,
                    "permissionDecision": "allow",
                    "updatedInput": updated,
                }
            }
            return json.dumps(out) + "\n", 0
    elif hook == "Stop" and decision == Decision.DENY:
        return json.dumps({"decision": "block", "reason": verdict.reason}) + "\n", 0
    raise ValueError("the Codex adapter does not render %r verdicts on %s" % (decision.value, hook))


if __name__ == "__main__":
    import sys

    from bulletproof_core.adapters.codex_check import main

    sys.exit(main(sys.argv[1:]))
