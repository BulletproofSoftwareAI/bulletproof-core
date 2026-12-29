"""Capability manifest: what each control can enforce on one framework.

Each adapter ships a static manifest giving, for every ``Control``, the
``Enforcement`` level it can actually honour and a one-line note on why. A policy
that a framework gives less than its control's level has its own entry in the
optional ``policy_levels``, with a note in ``policy_notes``. Its
JSON shape is ``schemas/capability-manifest.v1.schema.json``.
"""

from __future__ import annotations

import json
from enum import Enum

from .events import SchemaError, _Frozen, _require_enum, _require_object, _require_str
from .verdict import Enforcement

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, Optional


class Control(str, Enum):
    TOOL_GUARD = "tool_guard"
    INPUT_MODIFY = "input_modify"
    DONE_CHECK = "done_check"
    CONTEXT_INJECT = "context_inject"
    SUBAGENT_CHECK = "subagent_check"
    MEMORY = "memory"
    TRUST_CHECK = "trust_check"


_MANIFEST_FIELDS = ("adapter", "framework", "framework_versions", "levels", "notes")
_MANIFEST_OPTIONAL = ("policy_levels", "policy_notes")
_CONTROLS = tuple(c.value for c in Control)


class CapabilityManifest(_Frozen):
    __slots__ = _MANIFEST_FIELDS + _MANIFEST_OPTIONAL
    __match_args__ = __slots__

    adapter: str
    framework: str
    framework_versions: str
    levels: Dict[Control, Enforcement]
    notes: Dict[Control, str]
    policy_levels: Dict[str, Enforcement]
    policy_notes: Dict[str, str]

    def __init__(
        self,
        adapter: str,
        framework: str,
        framework_versions: str,
        levels: Dict[Control, Enforcement],
        notes: Dict[Control, str],
        policy_levels: Optional[Dict[str, Enforcement]] = None,
        policy_notes: Optional[Dict[str, str]] = None,
    ) -> None:
        self._init(adapter, framework, framework_versions, levels, notes,
                   dict(policy_levels or {}), dict(policy_notes or {}))

    def level(self, control: Control, policy: str = "") -> Enforcement:
        """The level of ``control``, or the one declared for ``policy`` where it has its own."""
        return self.policy_levels.get(policy, self.levels[control])

    @classmethod
    def from_dict(cls, d: Any) -> "CapabilityManifest":
        _require_object(d, "manifest", _MANIFEST_FIELDS + _MANIFEST_OPTIONAL, _MANIFEST_FIELDS)
        levels = d["levels"]
        notes = d["notes"]
        _require_object(levels, "levels", _CONTROLS, _CONTROLS)
        _require_object(notes, "notes", _CONTROLS, _CONTROLS)
        policy_levels = d.get("policy_levels", {})
        policy_notes = d.get("policy_notes", {})
        if not isinstance(policy_levels, dict) or not isinstance(policy_notes, dict):
            raise SchemaError("policy_levels and policy_notes must be objects")
        if set(policy_levels) != set(policy_notes):
            raise SchemaError("policy_levels and policy_notes must name the same policies")
        return cls(
            adapter=_require_str(d["adapter"], "adapter"),
            framework=_require_str(d["framework"], "framework"),
            framework_versions=_require_str(d["framework_versions"], "framework_versions"),
            levels={
                Control(c): _require_enum(Enforcement, levels[c], "levels." + c)
                for c in _CONTROLS
            },
            notes={Control(c): _require_str(notes[c], "notes." + c) for c in _CONTROLS},
            policy_levels={p: _require_enum(Enforcement, v, "policy_levels." + p)
                           for p, v in policy_levels.items()},
            policy_notes={p: _require_str(v, "policy_notes." + p) for p, v in policy_notes.items()},
        )


def load_manifest(path: str) -> CapabilityManifest:
    """Read and validate the manifest at ``path``.

    Raises ``SchemaError`` if the file is not UTF-8 JSON or does not match
    the capability-manifest v1 shape, including when any ``Control`` is
    missing. An unreadable file raises ``OSError`` as usual.
    """
    with open(path, "rb") as f:
        raw = f.read()
    try:
        d = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise SchemaError("manifest is not valid JSON: %s" % type(e).__name__) from None
    return CapabilityManifest.from_dict(d)
