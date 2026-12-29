"""Codex CLI hook entry point: run one policy on one hook payload.

Usage, as the ``command`` of a ``$CODEX_HOME/hooks.json`` entry::

    python -I <core>/src/bulletproof_core/adapters/codex_hook.py <policy>
        [--hook-event PreToolUse] [--redactor PATH]

It is ``claude_code_hook`` with the Codex translation and renderer
(``bulletproof_core.adapters.codex``). It runs the same fail-open body
(``claude_code_hook.run``): bad input, an unknown policy, or a policy or
renderer that raises (``SystemExit`` included) give exit 0 and no stdout. In
the last two cases one stderr line names the exception type only, ending in
``(passing)``. A policy that declares ``fail_closed`` (the install gate)
blocks instead: exit 2, the note ending in ``(blocking)``
(``claude_code_hook``). A policy's own output is discarded down to file descriptor 1.
``--hook-event`` is one of ``codex.HOOK_KINDS`` and defaults to
``PreToolUse``.

One command gets a reserved answer: the canary of
``python -m bulletproof_core.adapters.codex check`` (``codex.is_check_canary``).
It is denied, so the check can prove that this hook fires. The answer is given
only when the named policy exists and handles tool calls, and only after that
policy has evaluated a harmless rehearsal of the call
(``codex.check_canary_verdict``). An unknown policy, a policy without
``pre_tool`` in its kinds, or one too slow for the hook's timeout leaves the
canary undenied, and the check fails.

Codex 0.172.0 runs hooks only when they are trusted. Under ``codex exec``, that
means ``--dangerously-bypass-hook-trust`` or a trust persisted through
``/hooks``. An untrusted hook is skipped silently and the tool runs
(``conformance/drivers/CODEX_PROBE.md``, Q8).

Run as a script, it puts its own ``src`` directory first on ``sys.path``, as
``claude_code_hook`` does. Its import path stays as cheap as that hook's: no
``dataclasses``, ``typing`` or ``subprocess``.
"""

from __future__ import annotations

import os
import sys

if __name__ == "__main__":
    sys.path.insert(
        0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    )

from bulletproof_core.adapters import claude_code_hook
from bulletproof_core.adapters.codex import HOOK_KINDS, check_canary_verdict, render, to_core_event

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import List


def main(argv: List[str]) -> int:
    """Run the hook for ``argv`` (without the program name); return the exit code."""
    called = [""]  # the tool of the event, which the renderer needs for a rewrite

    def translate(payload, hook):
        event = to_core_event(payload, hook)
        called[0] = event.tool.name if event.tool is not None else ""
        return event

    return claude_code_hook.run(
        argv, label="codex_hook", hook_kinds=HOOK_KINDS, translate=translate,
        render_verdict=lambda verdict, hook: render(verdict, hook, called[0]),
        reserved=check_canary_verdict,
    )


if __name__ == "__main__":
    # Through exit_hook, as every hook entry point: a block (2) keeps its status.
    claude_code_hook.exit_hook(main(sys.argv[1:]))
