"""``team_approval_gate``: ``approval_gate`` with a teammate's approval behind it (docs/team.md).

The same gate, the same list of outbound tools and the same refusals. Where ``approval_gate`` has
nobody to ask, this one asks the team server with the sign-in of this account
(``python -m bulletproof_core.team sign-in``). A send runs when a teammate approved exactly this
tool with exactly this input and files, and each approval lets one send through.

Without a sign-in, a server that answers, or an approval, the send is refused. Other tools do not
contact the server, so they and the other policies go on without it. In the daemon every such send
is refused: the only sign-in there is the one of the daemon's own account.
"""

from __future__ import annotations

import os

from .approval_gate import ApprovalGate
from .approval_gate_lib import referenced_files

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Optional, Tuple

TIMEOUT_S = 5.0


class TeamChannel:
    """The gate's approval channel (``approval_gate_lib.Approver``): one question to the server."""

    def interactive(self, tool_name: str, tool_input: dict, digest: str, started: float) -> dict:
        from .. import team

        if not all(os.path.isabs(path) for path in referenced_files(tool_input)):
            return _deny("this send names a file by a relative path. Use the absolute path.")
        action = {"tool": tool_name, "input": tool_input, "content_sha256": digest}
        try:
            with team.connect(timeout=TIMEOUT_S) as client:
                used = client.permit(action)
        except team.NotApproved as exc:
            return _deny("%s. %s" % (exc, "Try the same send again once it is approved."
                                     if exc.state == "waiting" else "Do not try it again."))
        except team.TeamError as exc:
            return _deny("%s" % exc)
        return {"decision": "allow", "reason": "%s was approved by %s" % (used["request"], used["given_by"])}

    # The gate asks these only when ``interactive`` gives no answer, which it always does.
    def check(self, digest: str, wait: int = 0) -> Tuple[bool, str, bool]:
        return False, "the team server was not asked", True

    def ensure_requested(self, digest: str, preview: str) -> Optional[bool]:
        return False


class _InDaemon(TeamChannel):
    def interactive(self, tool_name: str, tool_input: dict, digest: str, started: float) -> dict:
        return _deny("The daemon cannot ask for it: it has no sign-in of the person who sends. "
                     "Name team_approval_gate in the agent's own hook.")


def _deny(reason: str) -> dict:
    return {"decision": "deny", "reason": "This send needs a teammate's approval. %s" % reason}


class TeamApprovalGate(ApprovalGate):
    name = "team_approval_gate"
    fail_closed = True

    def evaluate(self, event: Any, ctx: Any) -> Any:
        # Only the daemon's context has a channel (``daemon._Context``).
        return ApprovalGate.evaluate(_IN_DAEMON if hasattr(ctx, "channel") else self, event, ctx)


_IN_DAEMON = TeamApprovalGate(approver=_InDaemon())
POLICY: Any = TeamApprovalGate(approver=TeamChannel())
