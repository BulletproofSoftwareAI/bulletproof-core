"""What the in-process adapters (LangGraph, OpenAI Agents SDK) hand the policies.

Two things, both given by the application and empty by default:

- ``HostSettings``: the redactor, the state directory and the policy settings that go
  into the ``PolicyContext``. Nothing is read from the process's environment: the
  application passes the settings it wants as ``env``.
- ``input_map``: which argument of a tool holds the field a policy reads. The policies
  read ``command``, ``file_path``, ``content`` and so on; a tool that calls its command
  ``cmd`` is allowed without a word unless the application says so.
"""

import os
import sys
from typing import Any, Dict, Optional

from ..events import _copy_json


def _path(value: Any, what: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError("%s must be a path" % what)
    path = os.fspath(value)
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError("%s must be an absolute path" % what)
    return path


class HostSettings:
    """The application's settings for the policies; raises ``ValueError`` for one it cannot use."""

    def __init__(self, redactor: Any = None, state_dir: Any = None, env: Any = None) -> None:
        self.redactor = _path(redactor, "redactor")
        if self.redactor and not os.path.isfile(self.redactor):
            raise ValueError("redactor is not a file: %s" % self.redactor)
        self.state_dir = _path(state_dir, "state_dir")
        if env is not None and (not isinstance(env, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in env.items())):
            raise ValueError("env must be a dict of strings")
        self.env = None if env is None else dict(env)

    def context(self) -> Any:
        """The ``PolicyContext`` for one event."""
        from ..policies import PolicyContext
        from .claude_code_hook import ancestry  # the same live process chain the hook gives policies

        return PolicyContext(ancestry=ancestry, redactor_path=self.redactor, python_path=sys.executable,
                             env=self.env, state_dir=self.state_dir)


def refuse_with_daemon(daemon: Any, **given: Any) -> None:
    """Raise ``ValueError`` when a setting the daemon would not see is given with ``daemon``."""
    if daemon is None:
        return
    names = sorted(name for name, value in given.items() if value is not None)
    if names:
        raise ValueError("%s cannot be used with daemon=: the policies run in the daemon, "
                         "with its own settings" % ", ".join(names))


def check_input_map(input_map: Any) -> Dict[str, Dict[str, str]]:
    """A copy of ``{tool: {field a policy reads: the tool's argument}}``; ``ValueError`` if it is not one."""
    if input_map is None:
        return {}
    if not isinstance(input_map, dict):
        raise ValueError("input_map must be a dict of tool name to {policy field: tool argument}")
    out = {}
    for tool, fields in input_map.items():
        if not isinstance(tool, str) or not isinstance(fields, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in fields.items()):
            raise ValueError("input_map[%r] must be a dict of policy field to tool argument" % (tool,))
        if len(set(fields.values())) != len(fields):
            raise ValueError("input_map[%r] names one argument twice" % (tool,))
        out[tool] = dict(fields)
    return out


def map_input(tool_input: dict, fields: Optional[Dict[str, str]]) -> dict:
    """``tool_input`` as the policies read it: each mapped argument under its policy field.

    An argument the call does not carry is left out. ``ValueError`` when the call also
    carries an unmapped argument under the policy's own field name: one of the two would go
    unread, so the call cannot be checked.
    """
    if not fields:
        return tool_input
    moved = set(fields.values())
    out = {k: v for k, v in tool_input.items() if k not in moved}
    for field, argument in fields.items():
        if argument in tool_input:
            if field in out:
                raise ValueError("the call has both %r and %r" % (field, argument))
            out[field] = tool_input[argument]
    return out


def unmap_input(policy_input: dict, fields: Optional[Dict[str, str]]) -> dict:
    """The reverse of ``map_input``, for a rewritten input: a copy under the tool's own names."""
    names = fields or {}
    out = {names.get(k, k): v for k, v in policy_input.items()}
    if len(out) != len(policy_input):
        raise ValueError("two fields of the rewritten input are the same tool argument")
    return _copy_json(out)
