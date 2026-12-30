"""Audit records that name the person, and the hash chain that covers them.

These functions build and check plain dicts and write nothing. The host stores them, or the
optional ``daemon`` does. ``decision_record`` and ``approval_record`` say what happened and who was
behind it; ``seal`` puts a record on a chain; ``verify`` checks a chain.

The chain is bp-chain v1, the format the governance plugin's audit trail uses:

- ``hash = SHA-256(b"bp.chain.v1" || 0x00 || canonical(record without "hash"))``;
- ``prev_hash`` is the hash of the row before, 64 zeros for the first; ``seq`` counts
  1, 2, 3 without gaps;
- canonical JSON is RFC 8785 restricted to objects, arrays, strings, booleans, null and
  integers within +-(2**53 - 1), with keys sorted by UTF-16 code units.

The format lets a record carry further fields, all inside the hash. ``person`` is one, so
the format stays v1: rows from before it verify as they did, and changing, removing or
adding a person later changes the hash.

What a chain cannot show: nothing in it is signed, so somebody who can write the file can
cut rows off the end, or change a row and hash it and the rows after it again. For the last
row that is one hash. That needs a copy or a signed checkpoint kept elsewhere.

Not imported by the hook entry points, so it costs a hook call nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from .events import Person, SchemaError

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, List, Optional

    from .decide import Outcome
    from .events import CoreEvent

CHAIN_NAME = "core"
RECORD_VERSION = 1
GENESIS = "0" * 64
TEXT_CAP = 256

_DOMAIN = b"bp.chain.v1\x00"
_MAX_SAFE_INT = 2 ** 53 - 1
_REQUIRED = ("type", "build_id", "session_id", "tool_use_id", "person")
_CHAIN_FIELDS = ("v", "chain", "seq", "ts", "prev_hash", "hash")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\Z")


def decision_record(event: CoreEvent, outcome: Outcome) -> dict:
    """The record of one decision: ``outcome`` is the verdict's decision, or ``refused``.

    It holds no tool input and no reason text, which could carry content or secrets.
    """
    verdict = outcome.verdict
    if outcome.refused is not None:
        result = "refused"
    elif verdict is not None:
        result = verdict.decision.value
    else:
        raise SchemaError("outcome has neither a verdict nor a refusal")
    attrs = _tool_attrs(event)
    attrs["policy"] = _text(verdict.policy) if verdict is not None else None
    return _record(event, "decision", result, outcome.person or event.person, attrs)


def approval_record(event: CoreEvent, *, granted: bool, content_sha256: str,
                    approver: Optional[Person] = None) -> dict:
    """The record of one answer to an approval request.

    ``person`` is who answered (``approver``, unknown when the channel cannot say) and
    ``attrs.requested_by`` is the person behind the event that asked.
    ``content_sha256`` identifies exactly what was approved.
    """
    if type(granted) is not bool:
        raise SchemaError("granted must be true or false")
    if type(content_sha256) is not str or not _HEX64.match(content_sha256):
        raise SchemaError("content_sha256 must be 64 lowercase hex digits")
    attrs = _tool_attrs(event)
    attrs["content_sha256"] = content_sha256
    attrs["requested_by"] = _person(event.person)
    return _record(event, "approval", "granted" if granted else "refused", approver, attrs)


def seal(record: dict, previous: Optional[dict] = None, *, ts: Optional[str] = None) -> dict:
    """``record`` as the chain row after ``previous`` (None starts a chain named ``core``).

    ``ts`` is ``YYYY-MM-DDTHH:MM:SS.ffffffZ``, now when not given. Raises
    ``SchemaError`` for a record that names no person or claims a "verified" one, that
    sets a chain field itself or that cannot be encoded, and for a ``previous`` that
    ``verify`` would report on its own. The caller keeps appends in order (one writer at a time).
    """
    if not isinstance(record, dict):
        raise SchemaError("record must be an object")
    missing = [k for k in _REQUIRED if k not in record]
    if missing:
        raise SchemaError("record is missing keys: %s" % ", ".join(missing))
    if any(k in record for k in _CHAIN_FIELDS + ("elided",)):
        raise SchemaError("record sets a field that belongs to the chain")
    _check_people(record)
    if ts is None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    elif type(ts) is not str or not _TS.match(ts):
        raise SchemaError("ts must be YYYY-MM-DDTHH:MM:SS.ffffffZ")
    else:
        try:
            datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError:
            raise SchemaError("ts is not a date and time that exists") from None
    chain, seq, prev_hash = CHAIN_NAME, 1, GENESIS
    if previous is not None:
        problem = _row_problem(previous)
        if problem:
            raise SchemaError("previous row: %s" % problem)
        chain, seq, prev_hash = previous["chain"], previous["seq"] + 1, previous["hash"]
    row = dict(record, v=RECORD_VERSION, chain=chain, seq=seq, ts=ts, prev_hash=prev_hash)
    row["hash"] = row_hash(row)
    return row


def verify(rows: Any) -> List[str]:
    """The problems of a whole chain, first row to last; ``[]`` when there are none.

    Never raises. A row that names no person is fine (rows from before have none); one that
    names a person ``seal`` refuses, "verified" included, is a problem. It reads full rows only: an export with elided rows or checkpoints
    needs the governance plugin's verifier.
    """
    if not isinstance(rows, (list, tuple)):
        return ["the chain is not a list of rows"]
    problems = []
    prev_hash, chain = GENESIS, None
    for number, row in enumerate(rows, 1):
        problem = _row_problem(row)
        if not problem:
            if chain is None:
                chain = row["chain"]
            if row["seq"] != number:
                problem = "seq is not %d" % number
            elif row["prev_hash"] != prev_hash:
                problem = "prev_hash is not the hash of the row before"
            elif row["chain"] != chain:
                problem = "belongs to another chain"
        if problem:
            problems.append("row %d: %s" % (number, problem))
        prev_hash = row.get("hash") if isinstance(row, dict) else None
    return problems


def row_hash(row: dict) -> str:
    """The bp-chain v1 hash of ``row`` (a ``hash`` key is left out)."""
    return hashlib.sha256(_DOMAIN + canonical({k: v for k, v in row.items() if k != "hash"})).hexdigest()


def canonical(value: Any) -> bytes:
    """The format's canonical JSON; ``SchemaError`` for a value it cannot carry."""
    parts: List[str] = []
    try:
        _encode(value, parts)
        return "".join(parts).encode("utf-8")
    except RecursionError:
        raise SchemaError("value is nested too deeply") from None
    except UnicodeEncodeError:
        raise SchemaError("a string holds an unpaired surrogate") from None


def _encode(value: Any, out: List[str]) -> None:
    if value is None or value is True or value is False:
        out.append({None: "null", True: "true", False: "false"}[value])
    elif isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise SchemaError("an integer is outside the safe range")
        out.append(str(int(value)))
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise SchemaError("object keys must be strings")
        out.append("{")
        for i, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))):
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False) + ":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise SchemaError("type %s cannot be recorded" % type(value).__name__)


def _row_problem(row: Any) -> str:
    """What is wrong with one row on its own; ``""`` when nothing is."""
    if not isinstance(row, dict):
        return "not an object"
    if "elided" in row:
        return "elided, so its content cannot be checked here"
    if type(row.get("v")) is not int or row["v"] != RECORD_VERSION:
        return "not a version 1 row"
    if type(row.get("seq")) is not int or row["seq"] < 1:
        return "seq is not a positive integer"
    if not isinstance(row.get("chain"), str) or not isinstance(row.get("prev_hash"), str):
        return "chain or prev_hash is missing"
    try:
        if row.get("hash") != row_hash(row):
            return "hash does not match its content"
    except SchemaError as exc:
        return "cannot be hashed: %s" % exc
    if not _HEX64.match(row["prev_hash"]):
        return "prev_hash is not 64 lowercase hex digits"
    if row["seq"] == 1 and row["prev_hash"] != GENESIS:
        return "prev_hash of the first row is not 64 zeros"
    try:
        _check_people(row)
    except SchemaError as exc:
        return "names a person that cannot be recorded: %s" % exc
    return ""


def _check_people(record: dict) -> None:
    """``SchemaError`` when a person ``record`` names is not one the core can stand behind."""
    if "person" in record:
        Person.from_dict(record["person"])
    attrs = record.get("attrs")
    if isinstance(attrs, dict) and "requested_by" in attrs:
        Person.from_dict(attrs["requested_by"])


def _record(event: CoreEvent, type_: str, outcome: str, person: Optional[Person], attrs: dict) -> dict:
    return {
        "type": type_,
        "build_id": _text(event.build_id),
        "session_id": _text(event.session_id),
        "tool_use_id": _text(event.tool_use_id),
        "outcome": outcome,
        "person": _person(person),
        "attrs": attrs,
    }


def _tool_attrs(event: CoreEvent) -> dict:
    tool = event.tool
    return {
        "framework": _text(event.framework),
        "event_kind": event.kind.value,
        "tool_name": None if tool is None else _text(tool.name),
        "tool_category": None if tool is None else tool.category.value,
    }


def _person(person: Optional[Person]) -> dict:
    """The person as recorded: unknown when there is none, and checked again, so an object
    altered in memory cannot put a "verified" claim on the chain."""
    if person is None:
        person = Person()
    if type(person) is not Person:
        raise SchemaError("a person must be a Person")
    return Person(person.id, person.assurance).to_dict()


def _text(value: Any) -> Optional[str]:
    """An identifier for a record: None when empty, unpaired surrogates replaced, at most
    ``TEXT_CAP`` characters (a longer one keeps its head and gets a hash of the whole)."""
    if not isinstance(value, str) or not value:
        return None
    data = value.encode("utf-8", "replace")
    text = data.decode("utf-8")
    if len(text) <= TEXT_CAP:
        return text
    return "%s...sha256:%s" % (text[:TEXT_CAP - 74], hashlib.sha256(data).hexdigest())
