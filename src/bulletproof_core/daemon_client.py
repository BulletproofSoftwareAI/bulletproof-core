"""The worker's side of the optional daemon (``bulletproof_core.daemon``, docs/daemon.md).

``DaemonClient.decide(event)`` stands in for ``decide(event, policies, ctx)``: it sends the
event to the daemon over its Unix socket and returns the ``Outcome``. An adapter imports
this module only when its ``daemon=`` setting is used, so without it nothing here is loaded.

Every failure refuses, as every failure outside a policy does in ``decide``: no socket, a
daemon that dies before it answers, a timeout, an event too large to send, an answer that
cannot be read. The refusal names the exception type, never its message. A call is not
retried: the daemon may have recorded it, and used up an approval for it, before the
connection broke.

A message is four bytes of length (big endian) and that many bytes of JSON. Each call has
its own connection, so a client can be shared by threads and survives a fork.
"""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import struct
import sys
import time
from datetime import datetime, timezone

from . import audit
from .decide import Outcome, genuine_verdict
from .events import SchemaError, _replace, to_events_v1
from .verdict import Decision, Verdict

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, List, Sequence, Tuple

    from .events import CoreEvent

PROTOCOL = 1
# Above the 2 MiB evidence cap even when JSON escapes every byte of it as \u00XX.
MAX_FRAME = 16 * 1024 * 1024
TIMEOUT_S = 30.0

# The size of ``sun_path``, which includes a closing zero byte.
MAX_SOCKET_PATH = 108 if sys.platform.startswith("linux") else 104

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class ProtocolError(Exception):
    """A message that breaks the framing, the size limit or the expected shape."""


class SocketPathTooLong(OSError):
    """The real path does not fit into a socket address; the message names it."""


class DaemonRefused(Exception):
    """The daemon answered that it did not carry out the request; the message is its reason."""


def send_frame(sock: Any, value: Any, deadline: float) -> None:
    data = json.dumps(value, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_FRAME:
        raise ProtocolError("message is larger than %d bytes" % MAX_FRAME)
    # sendall treats the timeout as the limit for the whole call.
    sock.settimeout(_left(deadline))
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: Any, deadline: float) -> Any:
    """The next message. ``deadline`` (``time.monotonic``) covers all of it, so a peer that
    sends a byte now and then does not get more time."""
    size = struct.unpack(">I", _recv_exact(sock, 4, deadline))[0]
    if size > MAX_FRAME:
        raise ProtocolError("message is larger than %d bytes" % MAX_FRAME)
    try:
        return json.loads(_recv_exact(sock, size, deadline).decode("utf-8"))
    except (ValueError, RecursionError):
        raise ProtocolError("message is not JSON") from None


def _recv_exact(sock: Any, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        sock.settimeout(_left(deadline))
        chunk = sock.recv(min(size - len(data), 1 << 20))
        if not chunk:
            raise ProtocolError("connection closed before the message was complete")
        data += chunk
    return bytes(data)


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout("timed out")
    return left


def trusted_folder(path: str) -> str:
    """The real path of the socket's directory; ``PermissionError`` when somebody else could
    put another socket there, who would then decide: by writing to the directory, or by
    replacing it or one above it. The sticky bit (as on /tmp) prevents the replacing.
    """
    real = folder = os.path.realpath(path)
    found = os.lstat(real)      # not stat: a link put here since would lead somewhere unchecked
    if not stat.S_ISDIR(found.st_mode):
        raise PermissionError("%s was changed during the check" % real)
    if found.st_uid != os.geteuid() or found.st_mode & 0o022:
        raise PermissionError("%s is not owned by this account alone" % real)
    while folder != os.path.dirname(folder):
        folder = os.path.dirname(folder)
        found = os.lstat(folder)
        if not stat.S_ISDIR(found.st_mode):
            raise PermissionError("%s was changed during the check" % folder)
        if found.st_uid not in (0, os.geteuid()) or found.st_mode & 0o022 and not found.st_mode & stat.S_ISVTX:
            raise PermissionError("others can replace what is in %s, so %s is not safe there" % (folder, real))
    return real


def check_length(path: str) -> str:
    size = len(os.fsencode(path))
    if size >= MAX_SOCKET_PATH:
        raise SocketPathTooLong("the socket's real path has %d bytes and at most %d fit: %s"
                                % (size, MAX_SOCKET_PATH - 1, path))
    return path


def call(path: str, request: dict, timeout: float = TIMEOUT_S) -> dict:
    """Send one request to the daemon at ``path`` and return its answer.

    Raises ``DaemonRefused`` with the daemon's reason when it answers with an error.
    """
    path = os.path.abspath(path)
    path = check_length(os.path.join(trusted_folder(os.path.dirname(path)), os.path.basename(path)))
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(_left(deadline))
        sock.connect(path)
        send_frame(sock, dict(request, v=PROTOCOL), deadline)
        answer = recv_frame(sock, deadline)
    if not isinstance(answer, dict) or answer.get("v") != PROTOCOL:
        raise ProtocolError("the answer is not a version %d message" % PROTOCOL)
    if "error" in answer:
        raise DaemonRefused(str(answer["error"]))
    return answer


def check_setting(path: Any) -> str:
    """The adapters' ``daemon=`` setting as a path; ``ValueError`` for one that names none.

    An empty value is an error and not "no daemon": a variable that was not set must not
    quietly turn a shared set-up into separate ones.
    """
    if not isinstance(path, (str, os.PathLike)) or not isinstance(os.fspath(path), str) or not os.fspath(path):
        raise ValueError("daemon must be the path of the daemon's socket")
    return os.fspath(path)


class DaemonClient:
    """Decides through the daemon at ``path``.

    ``policies`` are the names the daemon must run; it refuses the call when it does not
    have one of them. ``ancestry`` returns this process's chain, which only the worker
    can see. It is read once per process, not on every call.
    """

    def __init__(self, path: Any, policies: Sequence[str],
                 ancestry: Callable[[], List[Tuple[int, str]]], timeout: float = TIMEOUT_S) -> None:
        self.path = check_setting(path)
        self.policies = list(policies)
        self.timeout = timeout
        self._read_ancestry = ancestry
        self._ancestry = (None, None)

    def decide(self, event: CoreEvent) -> Outcome:
        """The daemon's outcome for ``event``, or a refusal; raises for no ``Exception``.

        A tool's output is left out when the event would not fit into a message with it.
        """
        try:
            source = "bulletproof-core/%s" % event.framework
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            sent = to_events_v1(event, source, now)
            if event.result is not None and len(json.dumps(sent)) > MAX_FRAME - (1 << 20):
                sent = to_events_v1(_replace(event, result=None), source, now)
            answer = call(self.path, {
                "op": "decide",
                "event": sent,
                "policies": self.policies,
                "ancestry": self._chain(),
            }, self.timeout)
            return _outcome(answer, event)
        except DaemonRefused as exc:
            reason = "daemon refused the request: %s" % exc
        except SocketPathTooLong as exc:
            reason = "daemon is not reachable: %s" % exc
        except (ConnectionRefusedError, FileNotFoundError) as exc:
            reason = "daemon is not reachable (%s)" % type(exc).__name__
        except Exception as exc:
            reason = "daemon gave no usable answer (%s)" % type(exc).__name__
        return Outcome(refused=reason, notes=("%s (refused)" % reason,), person=event.person)

    def _chain(self) -> Any:
        """The process chain, or None when it cannot be read (a policy that asks for it then
        fails as it would in the worker)."""
        key = (os.getpid(), os.getppid())
        known, chain = self._ancestry
        if known != key:
            try:
                chain = [[pid, command] for pid, command in self._read_ancestry()]
            except Exception:
                return None
            self._ancestry = (key, chain)
        return chain


def _check_receipt(receipt: Any) -> None:
    """A call runs only when the daemon says where it recorded the decision."""
    if (not isinstance(receipt, dict) or not isinstance(receipt.get("chain"), str) or not receipt["chain"]
            or any("\ud800" <= c <= "\udfff" for c in receipt["chain"])  # half a character: no row can hold it
            or type(receipt.get("seq")) is not int or not 1 <= receipt["seq"] <= audit._MAX_SAFE_INT
            or not isinstance(receipt.get("hash"), str) or not _HEX64.match(receipt["hash"])):
        raise SchemaError("the answer does not name the recorded row")


def _outcome(answer: dict, event: CoreEvent) -> Outcome:
    verdict, refused, notes = answer.get("verdict"), answer.get("refused"), answer.get("notes")
    if (verdict is None) == (refused is None) or not isinstance(refused, (str, type(None))) or refused == "":
        raise SchemaError("an outcome has either a verdict or a refusal")
    if not isinstance(notes, list) or not all(isinstance(note, str) for note in notes):
        raise SchemaError("notes must be a list of strings")
    if verdict is not None:
        verdict = genuine_verdict(Verdict.from_dict(verdict))
        if verdict.decision in (Decision.ALLOW, Decision.MODIFY):
            _check_receipt(answer.get("audit"))
    return Outcome(verdict=verdict, refused=refused, notes=tuple(notes), person=event.person)
