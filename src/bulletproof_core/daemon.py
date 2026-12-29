"""The optional daemon: one process that decides for several workers and writes one chain.

Usage (docs/daemon.md)::

    python -m bulletproof_core.daemon serve --store DIR --policy NAME [--policy NAME ...]
        [--socket PATH] [--approver-key-sha256 HEX]
    python -m bulletproof_core.daemon verify --store DIR
    python -m bulletproof_core.daemon new-key
    python -m bulletproof_core.daemon requests --socket PATH
    python -m bulletproof_core.daemon approve --socket PATH SHA256 [--tool NAME] [--session ID]
        [--uses N] [--person ID]

Workers reach it over a Unix socket through ``daemon_client``; an adapter does so when its
``daemon=`` setting names the socket. There is no HTTP.

What it does for each event: run the named policies through ``decide``, append one
``audit.decision_record`` to the chain, wait until the row is on disk, and only then
answer. A decision that cannot be recorded is answered with a refusal.

Who may connect: the socket and its directory are open to their owner only, so any process
of that account (and root) can. The daemon does not tell those processes apart. The person,
the session and the process chain in an event are what the caller says they are.

The store is a directory open to its owner only:

- ``chain.jsonl``: the bp-chain v1 rows, one line each. It is also the only record of
  approvals and of their use, so a restart cannot bring a used one back.
- ``lock``: held with ``flock`` for as long as the daemon runs. A second daemon on the same
  store does not start.
- ``state/``: the policies' state directory (``PolicyContext.state_dir``), shared by all workers.

At start the whole chain is verified. An unfinished last line, which a crash can leave and
which was never answered, is cut off; a complete one that lacks only its newline is kept.
Any other problem stops the start: continuing would hide it. A write that fails, or a chain
file that was replaced or whose size changed, stops all further decisions until a restart
has checked the file again.

Approvals: ``approval_gate`` asks the daemon for a grant for this session, this tool and this
exact content hash. A grant takes the approver's key, which the workers do not have. It is good for
``--uses`` calls (1 unless given) within ``APPROVAL_TTL_S`` seconds, and it is used up in
the same row that records the call it let through.

Linux and macOS (``fcntl`` and Unix sockets). Standard library only.
"""

from __future__ import annotations

import argparse
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
from datetime import datetime, timezone

from . import audit
from .daemon_client import (PROTOCOL, DaemonRefused, ProtocolError, call, check_length, recv_frame,
                            send_frame, trusted_folder)
from .decide import Outcome, decide
from .events import EVENTS_V1_CATEGORY, CoreEvent, Person, SchemaError, _replace
from .person import resolve_person
from .policies import MalformedPolicy, PolicyContext, PolicyLoadError, get_policy, validate_policy
from .policies.approval_gate import GATE_ENV, ApprovalGate
from .policies.approval_gate_lib import referenced_files
from .verdict import Decision

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, List, Mapping, Optional, Sequence, Tuple

IO_TIMEOUT_S = 10.0          # to receive one request, and to send one answer
POLL_S = 0.5                 # how often ``serve`` looks at ``stop``
MAX_CONNECTIONS = 64         # handled at once; more wait in the socket's queue
MAX_PENDING = 256            # approval requests kept for the operator, oldest dropped
MAX_LABEL = 1024             # characters in a session id, a tool name and the like
TURN_S = 10.0                # to wait for another call that uses the shared state
APPROVAL_TTL_S = 3600
MAX_USES = 100
CHAIN_FILE = "chain.jsonl"
SOCKET_FILE = "daemon.sock"

# The only variables ``serve`` hands to policies. They come from the daemon's own environment,
# which is the operator's, and never from a worker.
POLICY_SETTINGS = (GATE_ENV, "SESSION_COLLISION_ENFORCE", "SESSION_COLLISION_WINDOW_S")

_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\Z")

# Policies that read shared state and then write it. Calls that name one are decided one at a
# time: two at once would both read before either has written.
ONE_AT_A_TIME = frozenset({"session_collision_guard"})

NOT_APPROVED = ("no approval for this session, tool and content on the daemon; the operator can see the "
                "request and approve it there")
RELATIVE_FILE = ("this send names a file by a relative path, and the daemon does not share the "
                 "agent's working directory. Use the absolute path.")

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class DaemonError(Exception):
    """The daemon cannot start, or a command cannot be carried out; the message says why."""


class StoreFailed(Exception):
    """The chain could not be written, or can no longer be trusted to be ours alone."""


def _note(message: str) -> None:
    try:
        sys.stderr.write("bulletproof-core daemon: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


# ------------------------------------------------------------------------------ the store
def _private_dir(path: str) -> str:
    """The real path of ``path``, created when missing."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    found = os.stat(path)
    if found.st_uid != os.geteuid() or found.st_mode & 0o077:
        raise DaemonError("%s must belong to this account and be closed to others (mode 700)" % path)
    try:
        return trusted_folder(path)
    except PermissionError as exc:
        raise DaemonError(str(exc)) from None


def _open_private(path: str, flags: int) -> int:
    fd = os.open(path, flags | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    found = os.fstat(fd)
    if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid() or found.st_mode & 0o077:
        os.close(fd)
        raise DaemonError("%s must be a file of this account, closed to others (mode 600)" % path)
    return fd


def _lock(path: str, what: str) -> int:
    """An exclusive lock, held until the descriptor is closed or the process ends. The file
    stays: removing it would let two processes lock two different files of one name."""
    fd = _open_private(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise DaemonError("another daemon is using %s" % what) from None
    return fd


def read_chain(data: bytes) -> Tuple[List[dict], List[str], int]:
    """``(rows, problems, unfinished)`` of a chain file's bytes; ``unfinished`` counts the
    bytes of a last line that was not written in full. A last line that is whole JSON and
    lacks only its newline is a row like the others: it may be the use of an approval."""
    lines = data.split(b"\n")
    unfinished = len(lines[-1])
    rows = []
    for number, line in enumerate(lines, 1):
        try:
            rows.append(json.loads(line.decode("utf-8")))
        except (ValueError, RecursionError):
            if number < len(lines):
                return rows, ["row %d: not JSON" % number], unfinished
        else:
            if number == len(lines):
                unfinished = 0
    return rows, audit.verify(rows), unfinished


class Chain:
    """The chain file, open for appending by this process alone."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._fd = _open_private(path, os.O_RDWR | os.O_APPEND)
        try:
            with open(path, "rb") as handle:
                data = handle.read()
            self.rows, problems, unfinished = read_chain(data)
            if problems:
                raise DaemonError("%s does not verify: %s" % (path, problems[0]))
            if unfinished:
                os.ftruncate(self._fd, len(data) - unfinished)
                _note("cut an unfinished last line of %d bytes, left by a stop during a write" % unfinished)
            elif data and not data.endswith(b"\n"):
                if os.write(self._fd, b"\n") != 1:
                    raise DaemonError("%s: the last row's newline cannot be written" % path)
                _note("the last row had no newline: added it")
            os.fsync(self._fd)
            folder = os.open(os.path.dirname(path), os.O_RDONLY)
            try:
                os.fsync(folder)     # so a new file's name is on disk too
            finally:
                os.close(folder)
            self._ours = self._identity()
        except BaseException:
            os.close(self._fd)
            raise
        self._last = self.rows[-1] if self.rows else None
        self._failed = False

    def _identity(self) -> tuple:
        found = os.stat(self._path)
        return found.st_dev, found.st_ino, found.st_size

    def append(self, record: dict) -> dict:
        """Seal ``record``, write it and wait for the disk. The caller holds the daemon's lock."""
        if self._failed:
            raise StoreFailed("the chain is closed")
        row = audit.seal(record, self._last)
        line = audit.canonical(row) + b"\n"
        try:
            if self._identity() != self._ours:
                raise OSError("the file was changed by something else")
            if os.write(self._fd, line) != len(line):
                raise OSError("the row was not written in full")
            os.fsync(self._fd)
            ours = self._ours[:2] + (self._ours[2] + len(line),)
            if self._identity() != ours:
                raise OSError("the file was changed by something else during the write")
        except OSError as exc:
            # What is on disk is not known now. A restart reads it again.
            self._failed = True
            _note("the chain cannot be written (%s): refusing everything until a restart" % exc)
            raise StoreFailed("the chain cannot be written") from None
        self._ours = ours
        self._last = row
        return row

    def close(self) -> None:
        self._failed = True
        os.close(self._fd)


# ------------------------------------------------------------------------------ approvals
class _Channel:
    """The approval channel (``approval_gate_lib.Approver``) for one event."""

    def __init__(self, daemon: Daemon, event: CoreEvent) -> None:
        self._daemon = daemon
        self._event = event
        self.used = None     # the key an approval was found for

    def _key(self, digest: str) -> tuple:
        """What an approval covers, with the complete names: the chain shortens long ones."""
        return digest, self._event.tool.name, self._event.session_id or None

    def interactive(self, tool_name: str, tool_input: dict, digest: str, started: float) -> Optional[dict]:
        if not all(os.path.isabs(path) for path in referenced_files(tool_input)):
            return {"decision": "deny", "reason": RELATIVE_FILE}
        return None

    def check(self, digest: str, wait: int = 0) -> Tuple[bool, str, bool]:
        key = self._key(digest)
        if self._daemon.find_grant(key) is None:
            return False, NOT_APPROVED, True
        self.used = key
        return True, "approved through the daemon", True

    def ensure_requested(self, digest: str, preview: str) -> bool:
        """Keep the request for the operator. Not True: nothing was sent to anybody, and
        the gate's text for True says that it was."""
        self._daemon.ask(self._key(digest), self._event, preview)
        return False


class _Context(PolicyContext):
    """The policies' context, with this event's approval channel."""

    channel = None


class _SharedApprovalGate:
    """``approval_gate`` with the daemon's approvals behind it."""

    name = ApprovalGate.name
    kinds = ApprovalGate.kinds
    fail_closed = True      # an approval that cannot be looked up is not given

    def evaluate(self, event: Any, ctx: Any) -> Any:
        # The gate refuses every send when it is given no home directory. Only the gate gets it:
        # the other policies see what they see in a worker.
        own = _replace(ctx, env={"HOME": os.path.expanduser("~")})
        gated = {name: value for name, value in (ctx.env or {}).items() if name == GATE_ENV}
        return ApprovalGate(approver=ctx.channel, settings=gated).evaluate(event, own)


# ------------------------------------------------------------------------------ the daemon
class Daemon:
    """Opens the store and the socket; ``serve`` answers until ``stop``.

    ``policies`` are the names workers may use. ``env`` is what policies get as their
    settings (``PolicyContext.env``). A host with its own policies registers them
    (``policies.register``) and starts a ``Daemon`` from its own script.
    """

    def __init__(self, store: str, policies: Sequence[str], *, socket_path: Optional[str] = None,
                 approver_key_sha256: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
                 io_timeout: float = IO_TIMEOUT_S, clock: Any = time.time) -> None:
        if approver_key_sha256 is not None and not _HEX64.match(approver_key_sha256):
            raise DaemonError("the approver key's SHA-256 must be 64 lowercase hex digits")
        self._policies = self._load(policies, approver_key_sha256 is not None)
        self._key_sha256 = approver_key_sha256
        self._env = env
        self._io_timeout = io_timeout
        self._clock = clock
        self._mutex = threading.Lock()      # the chain, the grants and the requests
        self._turn = threading.Lock()       # ONE_AT_A_TIME; taken before _mutex, held while policies run
        self._stopping = threading.Event()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._grants = {}                   # seq of the approval's row -> [_hash_key, uses left, expires]
        self._pending = {}                  # key -> (event without content, preview)
        self._held = []
        self._chain = self._listener = None
        store = _private_dir(os.path.abspath(store))
        self.socket_path = os.path.abspath(socket_path or os.path.join(store, SOCKET_FILE))
        try:
            self._held.append(_lock(os.path.join(store, "lock"), store))
            self._chain = Chain(os.path.join(store, CHAIN_FILE))
            for row in self._chain.rows:
                self._replay(row)
            self._chain.rows = None         # only the last row is needed from here on
            self._state_dir = _private_dir(os.path.join(store, "state"))
            self._listener = self._listen()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _load(names: Sequence[str], approvals: bool) -> dict:
        if isinstance(names, str) or not names:
            raise DaemonError("at least one policy is needed")
        loaded = {}
        for name in names:
            try:
                loaded[name] = get_policy(name)
                validate_policy(loaded[name])
            except (KeyError, PolicyLoadError, MalformedPolicy) as exc:
                raise DaemonError("policy %r cannot be used (%s)" % (name, type(exc).__name__)) from None
        if approvals:
            if ApprovalGate.name not in loaded:
                raise DaemonError("an approver key needs --policy %s" % ApprovalGate.name)
            loaded[ApprovalGate.name] = _SharedApprovalGate()
        return loaded

    def _listen(self) -> socket.socket:
        path = self.socket_path
        path = os.path.join(_private_dir(os.path.dirname(path)), os.path.basename(path))
        try:
            self.socket_path = check_length(path)
        except OSError as exc:
            raise DaemonError(str(exc)) from None
        self._held.append(_lock(path + ".lock", path))
        try:
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                raise DaemonError("%s exists and is not a socket" % path)
            if not _is_stale(path):
                raise DaemonError("another program is using %s" % path)
            os.unlink(path)     # left by a daemon that was killed: its lock is free
        except FileNotFoundError:
            pass
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(path)
            os.chmod(path, 0o600)
            listener.listen(128)
            listener.settimeout(POLL_S)
        except OSError as exc:
            listener.close()
            raise DaemonError("cannot listen on %s: %s" % (path, exc)) from None
        return listener

    def serve(self) -> None:
        """Answer requests, each connection in its own thread, until ``stop``; then close."""
        try:
            while not self._stopping.is_set():
                if not self._slots.acquire(timeout=POLL_S):
                    continue
                try:
                    conn = self._listener.accept()[0]
                except OSError as exc:
                    self._slots.release()
                    if not isinstance(exc, socket.timeout):
                        _note("cannot accept a connection (%s)" % type(exc).__name__)
                        time.sleep(0.1)
                    continue
                try:
                    threading.Thread(target=self._serve_one, args=(conn,), daemon=True).start()
                except RuntimeError:
                    conn.close()
                    self._slots.release()
        finally:
            self.close()

    def stop(self) -> None:
        self._stopping.set()

    def close(self) -> None:
        """Stop listening, let a row being written finish, and give the store free."""
        if self._listener is not None:
            self._listener.close()
            self._listener = None
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        with self._mutex:
            if self._chain is not None:
                self._chain.close()
                self._chain = None
        while self._held:
            os.close(self._held.pop())

    def _serve_one(self, conn: socket.socket) -> None:
        try:
            try:
                answer = self.answer(recv_frame(conn, time.monotonic() + self._io_timeout))
            except (ProtocolError, SchemaError, DaemonError) as exc:
                answer = {"error": str(exc)[:300]}
            except OSError:
                return                      # too slow, or gone
            except BaseException as exc:    # a thread's end is not the daemon's
                _note("a request failed (%s)" % type(exc).__name__)
                answer = {"error": "the request failed (%s)" % type(exc).__name__}
            send_frame(conn, dict(answer, v=PROTOCOL), time.monotonic() + self._io_timeout)
        except Exception:
            pass                            # the caller is gone or cannot be answered: it refuses
        finally:
            conn.close()
            self._slots.release()

    # -------------------------------------------------------------------------- requests
    def answer(self, request: Any) -> dict:
        if not isinstance(request, dict) or request.get("v") != PROTOCOL:
            raise ProtocolError("the request is not a version %d message" % PROTOCOL)
        op = request.get("op")
        if op == "decide":
            return self._decide(request)
        if op in ("requests", "approve"):
            self._check_key(request.get("key"))
            return self._requests() if op == "requests" else self._approve(request)
        raise ProtocolError("unknown operation")

    def _decide(self, request: dict) -> dict:
        envelope, names, chain = request.get("event"), request.get("policies"), request.get("ancestry")
        event = _open_envelope(envelope)
        if not isinstance(names, list) or not names or not all(isinstance(name, str) for name in names):
            raise ProtocolError("policies must be a list of names")
        _check_labels(names)
        if chain is not None:
            if not isinstance(chain, list) or not all(
                    isinstance(p, list) and len(p) == 2 and type(p[0]) is int and isinstance(p[1], str)
                    for p in chain):
                raise ProtocolError("ancestry must be a list of [pid, command]")
            chain = [tuple(p) for p in chain]

        def ancestry() -> list:
            if chain is None:
                raise RuntimeError("the worker could not read its process chain")
            return list(chain)

        ctx = _Context(ancestry=ancestry, redactor_path="", python_path=sys.executable, env=self._env,
                       state_dir=self._state_dir)
        channel = _Channel(self, event)
        object.__setattr__(ctx, "channel", channel)
        unknown = [name for name in names if name not in self._policies]
        reason = "daemon does not run policy %r" % unknown[0][:80] if unknown else None
        turn = reason is None and not ONE_AT_A_TIME.isdisjoint(names)
        if turn and not self._turn.acquire(timeout=TURN_S):
            turn, reason = False, "another call that uses the shared state did not finish in time"
        try:
            if reason is not None:
                outcome = _refuse(Outcome(refused=reason, person=event.person), reason)
            else:
                outcome = decide(event, [self._policies[name] for name in names], ctx)
            outcome, row = self._commit(event, outcome, sorted(set(names) - set(unknown)), channel)
        finally:
            if turn:
                self._turn.release()
        return {
            "verdict": None if outcome.verdict is None else outcome.verdict.to_dict(),
            "refused": outcome.refused,
            "notes": list(outcome.notes),
            "audit": None if row is None else {k: row[k] for k in ("chain", "seq", "hash")},
        }

    def _commit(self, event: CoreEvent, outcome: Outcome, names: List[str],
                channel: _Channel) -> Tuple[Outcome, Optional[dict]]:
        """Record ``outcome`` and use up the approval it needed, as one step.

        Two calls can both have found the last use of an approval. The first to get here
        takes it, and the other is refused.
        """
        with self._mutex:
            seq = None
            runs = outcome.verdict is not None and outcome.verdict.decision in (Decision.ALLOW, Decision.MODIFY)
            if channel.used is not None and runs:
                seq = self._grant(channel.used)
                if seq is None:
                    outcome = _refuse(outcome, "the approval for this call has been used or has expired")
                elif outcome.verdict.decision is Decision.MODIFY:
                    seq = None
                    outcome = _refuse(outcome, "another policy would change the content that was approved")
            try:
                if self._chain is None:
                    raise StoreFailed("the daemon is stopping")
                record = audit.decision_record(event, outcome)
                record["attrs"]["policies"] = names
                if seq is not None:
                    record["attrs"]["approval_seq"] = seq
                row = self._chain.append(record)
            except (StoreFailed, SchemaError) as exc:
                return _refuse(outcome, "the decision could not be recorded (%s)" % type(exc).__name__), None
            if seq is not None:
                self._grants[seq][1] -= 1
            return outcome, row

    # ------------------------------------------------------------------------- approvals
    def _check_key(self, key: Any) -> None:
        if self._key_sha256 is None:
            raise DaemonError("this daemon has no approver key, so it takes no approvals")
        given = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest() if isinstance(key, str) else ""
        if not hmac.compare_digest(given, self._key_sha256):
            _note("an approval command came with a wrong key")
            raise DaemonError("the approver key is wrong")

    def _replay(self, row: dict) -> None:
        """Take over an approval, or the use of one, from a row of the verified chain."""
        attrs = row.get("attrs")
        if not isinstance(attrs, dict):
            return
        if row.get("type") == "approval" and row.get("outcome") == "granted" and type(attrs.get("uses")) is int:
            made = datetime.strptime(row["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
            self._grants[row["seq"]] = [attrs.get("covers_sha256"), attrs["uses"], made.timestamp() + APPROVAL_TTL_S]
        elif row.get("type") == "decision" and attrs.get("approval_seq") in self._grants:
            self._grants[attrs["approval_seq"]][1] -= 1

    def _grant(self, key: tuple) -> Optional[int]:
        """The oldest approval that still covers ``key``; the caller holds the lock."""
        now, covers = self._clock(), _hash_key(key)
        for seq in [s for s, (_, left, expires) in self._grants.items() if left < 1 or expires <= now]:
            del self._grants[seq]
        return next((seq for seq, grant in self._grants.items() if grant[0] == covers), None)

    def find_grant(self, key: tuple) -> Optional[int]:
        with self._mutex:
            return self._grant(key)

    def ask(self, key: tuple, event: CoreEvent, preview: str) -> None:
        bare = _replace(event, tool=_replace(event.tool, input={}), result=None, claim=None, evidence=())
        with self._mutex:
            self._pending.pop(key, None)
            self._pending[key] = (bare, preview)
            while len(self._pending) > MAX_PENDING:
                del self._pending[next(iter(self._pending))]

    def _requests(self) -> dict:
        with self._mutex:
            return {"requests": [
                {"content_sha256": digest, "tool": tool, "session": session, "preview": preview,
                 "requested_by": None if event.person is None else event.person.id}
                for (digest, tool, session), (event, preview) in self._pending.items()]}

    def _approve(self, request: dict) -> dict:
        key, uses = tuple(request.get(k) for k in ("content_sha256", "tool", "session")), request.get("uses")
        if not all(isinstance(part, str) for part in key[:2]) or not isinstance(key[2], (str, type(None))):
            raise ProtocolError("content_sha256 and tool must be strings, session a string or null")
        if type(uses) is not int or not 1 <= uses <= MAX_USES:
            raise ProtocolError("uses must be a number from 1 to %d" % MAX_USES)
        approver = Person(request.get("person"))
        with self._mutex:
            if key not in self._pending:
                raise DaemonError("no such request is waiting")
            record = audit.approval_record(self._pending[key][0], granted=True, content_sha256=key[0],
                                           approver=approver)
            record["attrs"].update(uses=uses, covers_sha256=_hash_key(key))
            try:
                if self._chain is None:
                    raise StoreFailed("the daemon is stopping")
                row = self._chain.append(record)
            except StoreFailed as exc:
                raise DaemonError("the approval was not recorded: %s" % exc) from None
            self._replay(row)
            del self._pending[key]
        return {"audit": {k: row[k] for k in ("chain", "seq", "hash")}}


def _hash_key(key: tuple) -> str:
    return hashlib.sha256(json.dumps(key).encode("ascii")).hexdigest()


def _is_stale(path: str) -> bool:
    """Nobody answers on this socket. Anything but a refused connection counts as somebody."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
    return False


def _open_envelope(envelope: Any) -> CoreEvent:
    """The event in an events/v1 envelope as ``to_events_v1`` makes it, with every field checked."""
    if (not isinstance(envelope, dict) or envelope.get("category") != EVENTS_V1_CATEGORY
            or set(envelope) != {"category", "type", "payload", "source", "timestamp", "correlation_id"}):
        raise ProtocolError("event must be an events/v1 envelope holding a core event")
    event = CoreEvent.from_dict(envelope["payload"])
    if envelope["type"] != event.kind.value or envelope["correlation_id"] != (event.session_id or None):
        raise ProtocolError("the envelope and its event do not agree")
    try:
        if not _TIMESTAMP.match(envelope["timestamp"]):     # strptime also takes shorter numbers
            raise ValueError
        datetime.strptime(envelope["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError):
        raise ProtocolError("timestamp must be a UTC time") from None
    labels = [envelope["source"], event.session_id, event.framework, event.adapter_version, event.build_id,
              event.tool_use_id, event.agent_id, event.parent_agent_id, event.tool and event.tool.name]
    labels += [record.name for record in event.evidence]
    if not isinstance(labels[0], str) or not labels[0]:
        raise ProtocolError("source must be a name")
    _check_labels(labels)
    return event


def _check_labels(labels: Sequence[Optional[str]]) -> None:
    if any(label is not None and len(label) > MAX_LABEL for label in labels):
        raise ProtocolError("a name or an id in the request is longer than %d characters" % MAX_LABEL)


def _refuse(outcome: Outcome, reason: str) -> Outcome:
    return Outcome(refused=reason, notes=outcome.notes + ("%s (refused)" % reason,), person=outcome.person)


# ------------------------------------------------------------------------------ commands
def _serve(args: argparse.Namespace) -> int:
    env = {name: os.environ[name] for name in POLICY_SETTINGS if name in os.environ}
    daemon = Daemon(args.store, args.policy, socket_path=args.socket,
                    approver_key_sha256=args.approver_key_sha256, env=env)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: daemon.stop())
    _note("listening on %s" % daemon.socket_path)
    daemon.serve()
    return 0


def _verify(args: argparse.Namespace) -> int:
    path = os.path.join(args.store, CHAIN_FILE)
    try:
        with open(path, "rb") as handle:
            rows, problems, unfinished = read_chain(handle.read())
    except OSError as exc:
        raise DaemonError("cannot read %s (%s)" % (path, type(exc).__name__)) from None
    for problem in problems:
        print(problem)
    if unfinished:
        _note("the last line is unfinished (%d bytes) and was left out" % unfinished)
    if problems:
        return 1
    print("ok: %d rows, last hash %s" % (len(rows), rows[-1]["hash"] if rows else audit.GENESIS))
    return 0


def _new_key(args: argparse.Namespace) -> int:
    key = secrets.token_urlsafe(32)
    print("key (for the approver, shown once): %s" % key)
    print("--approver-key-sha256 %s" % hashlib.sha256(key.encode("ascii")).hexdigest())
    return 0


def _read_key() -> str:
    """The key from the terminal, not shown, or a line of standard input. It is no command
    option: those are visible in the process list."""
    return getpass.getpass("Approver key: ") if sys.stdin.isatty() else sys.stdin.readline().strip()


def _list_requests(args: argparse.Namespace) -> int:
    for item in call(args.socket, {"op": "requests", "key": _read_key()})["requests"]:
        # As JSON: the preview is the agent's text, and may hold terminal control codes.
        print(json.dumps(item))
    return 0


def _approve_command(args: argparse.Namespace) -> int:
    key = _read_key()
    waiting = [item for item in call(args.socket, {"op": "requests", "key": key})["requests"]
               if item["content_sha256"] == args.sha256 and args.tool in (None, item["tool"])
               and (args.session is None or (args.session or None) == item["session"])]
    if len(waiting) != 1:
        raise DaemonError("more than one tool or session asks to send this content: name one with "
                          "--tool or --session"
                          if waiting else "no such request is waiting")
    person, note = resolve_person(args.person)
    if note:
        raise DaemonError(note)
    answer = call(args.socket, {"op": "approve", "key": key, "content_sha256": args.sha256,
                                "tool": waiting[0]["tool"], "session": waiting[0]["session"],
                                "uses": args.uses, "person": person.id})
    print("approved, row %d: %s" % (answer["audit"]["seq"], json.dumps(waiting[0])))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m bulletproof_core.daemon",
                                     description="One decision process and one audit chain for several workers.")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the daemon in the foreground")
    serve.add_argument("--store", required=True, help="directory for the chain and the shared state")
    serve.add_argument("--policy", action="append", required=True, help="a policy workers may use; repeatable")
    serve.add_argument("--socket", help="socket path (default: %s in the store)" % SOCKET_FILE)
    serve.add_argument("--approver-key-sha256", help="allow approvals with the key that has this hash")
    serve.set_defaults(run=_serve)
    verify = commands.add_parser("verify", help="check the store's chain; exit 1 when it has a problem")
    verify.add_argument("--store", required=True)
    verify.set_defaults(run=_verify)
    commands.add_parser("new-key", help="make an approver key").set_defaults(run=_new_key)
    listing = commands.add_parser("requests", help="list sends that wait for an approval")
    listing.add_argument("--socket", required=True)
    listing.set_defaults(run=_list_requests)
    approve = commands.add_parser("approve", help="approve one waiting send")
    approve.add_argument("--socket", required=True)
    approve.add_argument("sha256", help="the content hash, as listed")
    approve.add_argument("--tool", help="needed when several tools ask for the same content")
    approve.add_argument("--session", help="needed when several sessions do ('' for the one without an id)")
    approve.add_argument("--uses", type=int, default=1, help="how many calls it covers (default 1)")
    approve.add_argument("--person", help="who approves (default: BULLETPROOF_PERSON)")
    approve.set_defaults(run=_approve_command)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (DaemonError, DaemonRefused, ProtocolError, OSError) as exc:
        _note(str(exc) or type(exc).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main())
