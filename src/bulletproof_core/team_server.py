"""The optional team server: sign-in per person, task claims, shared approvals, one audit trail.

Usage, by the person who runs the server (docs/team.md)::

    python -m bulletproof_core.team_server serve --store DIR [--listen ADDRESS]
        [--allow-network --tls-cert FILE --tls-key FILE]
    python -m bulletproof_core.team_server add|remove|new-tokens --store DIR PERSON [--as ADMIN]
    python -m bulletproof_core.team_server release --store DIR TASK [--as ADMIN]
    python -m bulletproof_core.team_server people --store DIR
    python -m bulletproof_core.team_server verify --store DIR

It is a process of its own next to ``daemon`` and uses the daemon's store: a directory closed
to others, one lock, and ``chain.jsonl``, a bp-chain v1 file written by this process alone. The
chain is the only record. People, claims and approvals are what its rows add up to, so there is
no second file that could disagree with it, and a restart cannot bring a used approval back.
The text of an action that waits for an approval is kept in memory only.

Two ways in:

- **Members** connect to ``--listen`` and sign in with a token. The server takes the person from
  the token and never from a request. Each request checks the token again under the same lock
  that carries it out, so once a removal is recorded nothing more is done for that person.
- **The administrator** uses ``admin.sock`` in the store, which the file system opens to the
  server's own account only.

Each person has two tokens. The *work* token is for the person's tools and may do everything
except answer approval requests. The *approval* token is for the person alone and does only that.
So an agent that reads the stored work token still cannot approve for its person.

Tokens are 256 random bits. The chain holds their SHA-256. No message, log line or row holds a token.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
from datetime import datetime, timezone

from . import daemon as _daemon
from .daemon import CHAIN_FILE, POLL_S, Chain, DaemonError, StoreFailed, _lock, _private_dir
from .daemon_client import PROTOCOL, DaemonRefused, ProtocolError, call, recv_frame, send_frame
from .events import Person, SchemaError
from .person import resolve_person
from .team import DEFAULT_ADDRESS, TEAM_PROTOCOL, AddressError, action_sha256, parse_address, receive, send

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, List, Optional

ADMIN_SOCKET = "admin.sock"
IO_TIMEOUT_S = 10.0             # to sign in, and to send one answer
IDLE_TIMEOUT_S = 300.0          # a signed-in connection without a request
MAX_CONNECTIONS = 64
MAX_PER_PERSON = 16
MAX_REQUEST = 1024 * 1024       # bytes in one message from a member
MAX_SIGN_IN = 4096              # and in the first one, before we know who it is
MAX_ACTION = 256 * 1024
MAX_WAITING = 50                # approval requests of one person
MAX_TASKS = 1000
MAX_TITLE = 200
WAITING_TTL_S = 24 * 3600
ANSWER_TTL_S = 3600             # how long an approval can be used, and a refusal stands
LIST_CHARS = 2000               # of an action in the list; ``show`` gives all of it
LOG_ROWS = 200
OUTPUT_LINES = 1000            # that wait for a slow reader of the server's output

_TASK = re.compile(r"T[1-9][0-9]{0,14}\Z")
_REQUEST = re.compile(r"R[1-9][0-9]{0,14}\Z")

_APPROVER_OPS = ("requests", "show", "approve", "refuse")
_WORK_OPS = ("sign_in", "tasks", "task_add", "claim", "release", "done", "ask", "use", "requests", "show", "log")


class _Refused(DaemonError):
    """A signed-in person asked for something that is not allowed now. It is recorded."""


class _SignedOut(DaemonError):
    """The connection's token no longer opens anything."""


def _note(message: str) -> None:
    try:
        sys.stderr.write("bulletproof-core team server: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


class _Output:
    """Standard error while serving. A thread of its own writes it, so a reader that stopped holds
    nobody up, also not somebody who holds the server's lock. Lines that find no room are lost."""

    def __init__(self, fd: int) -> None:
        self._waiting = queue.Queue(OUTPUT_LINES)
        threading.Thread(target=self._copy, args=(fd,), daemon=True).start()

    def _copy(self, fd: int) -> None:
        while True:
            text = self._waiting.get()
            try:
                os.write(fd, text.encode("utf-8", "replace"))
            except OSError:
                pass
            self._waiting.task_done()

    def write(self, text: str) -> int:
        try:
            self._waiting.put_nowait(text)
        except queue.Full:
            pass
        return len(text)

    def flush(self) -> None:
        pass

    def finish(self) -> None:
        """Give the last lines a second."""
        end = time.monotonic() + 1
        while self._waiting.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class _AdminSocket:
    """The daemon's own way to open a private socket (lock, stale check, mode 600)."""

    def __init__(self, path: str, held: list) -> None:
        self.socket_path = path
        self._held = held

    listen = _daemon.Daemon._listen


class _Who:
    """Who a connection belongs to, as its token said when it signed in."""

    def __init__(self, person: str, kind: str, token_sha256: str) -> None:
        self.person, self.kind, self.token_sha256 = person, kind, token_sha256

    @property
    def sign_in(self) -> str:
        return "%s token %s" % (self.kind, self.token_sha256[:12]) if self.token_sha256 else self.kind


class TeamServer:
    """Opens the store and both sockets; ``serve`` answers until ``stop``."""

    def __init__(self, store: str, listen: str = DEFAULT_ADDRESS, *, allow_network: bool = False,
                 tls_cert: Optional[str] = None, tls_key: Optional[str] = None, allow_tls12: bool = False,
                 clock: Any = time.time) -> None:
        self._clock = clock
        self._mutex = threading.Lock()      # everything below, and the chain
        self._people = {}                   # id -> {"work": sha256, "approval": sha256}
        self._tasks = {}                    # id -> {"title", "added_by", "holder"}
        self._requests = {}                 # id -> see _apply
        self._open = {}                     # connection -> _Who
        self._recent = collections.deque(maxlen=LOG_ROWS)
        self._stopping = threading.Event()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._admin_slots = threading.BoundedSemaphore(4)   # its own, so members cannot use them up
        self._held = []
        self._chain = self._listener = self._admin = self._admin_socket = None
        # Before anything is opened: an address that needs TLS and has none must not start.
        self._tls, where = _check_listen(listen, allow_network, tls_cert, tls_key, allow_tls12)
        store = _private_dir(os.path.realpath(store))
        try:
            self._held.append(_lock(os.path.join(store, "lock"), store))
            self._chain = Chain(os.path.join(store, CHAIN_FILE))
            for row in self._chain.rows:
                try:
                    self._apply(row)
                except (KeyError, TypeError, ValueError, AttributeError):
                    raise DaemonError("row %d is not a team server's: use a store of its own" % row["seq"]) from None
            self._chain.rows = None
            self._admin_socket = _AdminSocket(os.path.join(store, ADMIN_SOCKET), self._held)
            self._admin = self._admin_socket.listen()
            self._listen(where)
        except BaseException:
            self.close()
            raise

    def _listen(self, where: tuple) -> None:
        if where[0] == "unix":
            self._member_socket = _AdminSocket(os.path.join(os.path.realpath(os.path.dirname(where[1])),
                                                            os.path.basename(where[1])), self._held)
            self._listener = self._member_socket.listen()
            self.address = "unix:" + self._member_socket.socket_path
            return
        host, port = where[1:]
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((host, port))
            listener.listen(128)
            listener.settimeout(POLL_S)
        except OSError as exc:
            listener.close()
            raise DaemonError("cannot listen on %s port %d (%s)" % (host, port, exc.strerror or exc)) from None
        self._listener = listener
        self.address = "%s%s:%d" % ("tls:" if self._tls else "", "[%s]" % host if ":" in host else host,
                                    listener.getsockname()[1])

    # ----------------------------------------------------------------------- connections
    def serve(self) -> None:
        admin = threading.Thread(target=self._accept, args=(self._admin, self._admin_slots, self._serve_admin),
                                 daemon=True)
        admin.start()
        try:
            self._accept(self._listener, self._slots, self._serve_member)
        finally:
            self._stopping.set()
            admin.join()
            self.close()

    def _accept(self, listener: socket.socket, slots: Any, handler: Any) -> None:
        while not self._stopping.is_set():
            if not slots.acquire(timeout=POLL_S):
                continue
            try:
                conn = listener.accept()[0]
            except OSError as exc:
                slots.release()
                if not isinstance(exc, socket.timeout):
                    _note("cannot accept a connection (%s)" % type(exc).__name__)
                    time.sleep(0.1)
                continue
            try:
                threading.Thread(target=self._guard, args=(handler, conn, slots), daemon=True).start()
            except RuntimeError:
                conn.close()
                slots.release()

    def _guard(self, handler: Any, conn: socket.socket, slots: Any) -> None:
        try:
            handler(conn)
        except (OSError, ProtocolError, ValueError):
            pass                        # gone, too slow, or not speaking the protocol
        except BaseException as exc:    # a thread's end is not the server's
            _note("a connection failed (%s)" % type(exc).__name__)
        finally:
            conn.close()
            slots.release()

    def stop(self) -> None:
        self._stopping.set()

    def close(self) -> None:
        for listener in (self._listener, self._admin):
            if listener is not None:
                listener.close()
        for opened in (self._admin_socket, getattr(self, "_member_socket", None)):
            # Only what we listened on: after a failed start the path may be another program's.
            if opened is not None and (self._admin if opened is self._admin_socket else self._listener) is not None:
                try:
                    os.unlink(opened.socket_path)
                except OSError:
                    pass
        self._listener = self._admin = None
        with self._mutex:
            for conn in self._open:
                _cut(conn)
            if self._chain is not None:
                self._chain.close()
                self._chain = None
        while self._held:
            os.close(self._held.pop())

    def _serve_member(self, conn: socket.socket) -> None:
        deadline = time.monotonic() + IO_TIMEOUT_S
        if self._tls is not None:
            conn.settimeout(IO_TIMEOUT_S)
            conn = self._tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        try:
            if self._tls is not None:
                conn.do_handshake()
            first = receive(conn, deadline, MAX_SIGN_IN)
            try:
                who = self._sign_in(conn, first)
            except DaemonError as exc:
                self._send(conn, {"error": str(exc)})
                return
            self._send(conn, {"person": who.person, "token": who.kind})
            while not self._stopping.is_set():
                request = receive(conn, time.monotonic() + IDLE_TIMEOUT_S, MAX_REQUEST)
                try:
                    answer = self._member(who, request)
                except _SignedOut:
                    return
                except (DaemonError, ProtocolError, SchemaError) as exc:
                    answer = {"error": str(exc)[:300]}
                except StoreFailed:
                    answer = {"error": "the server cannot record anything now, so it does nothing"}
                self._send(conn, answer)
        finally:
            with self._mutex:       # before the close: a removal must not cut a reused descriptor
                self._open.pop(conn, None)
            conn.close()

    @staticmethod
    def _send(conn: Any, answer: dict) -> None:
        send(conn, answer, time.monotonic() + IO_TIMEOUT_S)

    def _sign_in(self, conn: Any, request: Any) -> _Who:
        if not isinstance(request, dict) or request.get("team") != TEAM_PROTOCOL:
            raise DaemonError("this is not a version %d team client" % TEAM_PROTOCOL)
        token = request.get("token")
        given = _sha256(token) if isinstance(token, str) else ""
        with self._mutex:
            who = None
            for person, tokens in self._people.items():     # looks at all, found or not
                for kind, known in tokens.items():
                    if hmac.compare_digest(given, known):
                        who = _Who(person, kind, known)
            if who is not None:
                if sum(other.person == who.person for other in self._open.values()) >= MAX_PER_PERSON:
                    raise DaemonError("this person has too many open connections")
                self._open[conn] = who
        if who is None:
            _note("a sign-in with a token that is not valid was refused")
            raise DaemonError("this token is not valid")
        return who

    def _serve_admin(self, conn: socket.socket) -> None:
        try:
            answer = self._administer(recv_frame(conn, time.monotonic() + IO_TIMEOUT_S))
        except (DaemonError, ProtocolError, SchemaError) as exc:
            answer = {"error": str(exc)[:300]}
        except StoreFailed:
            answer = {"error": "the change could not be recorded, so it was not made; until a restart "
                               "the server refuses everything"}
        send_frame(conn, dict(answer, v=PROTOCOL), time.monotonic() + IO_TIMEOUT_S)

    # ------------------------------------------------------------------- what the rows mean
    def _write(self, kind: str, who: _Who, attrs: dict, outcome: str = "done") -> dict:
        """Record one step and then take it over. The caller holds the lock."""
        self._usable()
        row = self._chain.append({
            "type": "team." + kind, "build_id": None, "session_id": None, "tool_use_id": None,
            "outcome": outcome, "person": Person(who.person).to_dict(), "attrs": dict(attrs, sign_in=who.sign_in)})
        self._apply(row)
        return row

    def _usable(self) -> None:
        if self._chain is None or self._chain._failed:
            raise StoreFailed("the chain is closed")

    def _apply(self, row: dict) -> None:
        """The one place that changes people, tasks and requests, at start and while running."""
        kind, attrs, person, made = row["type"], row["attrs"], row["person"]["id"], _seconds(row["ts"])
        if not kind.startswith("team."):
            raise ValueError("another program's row")
        self._recent.append(row)
        if row["outcome"] != "done":
            return
        kind = kind[5:]
        if kind in ("person_added", "tokens_replaced"):
            self._people[attrs["subject"]] = {"work": attrs["work_sha256"], "approval": attrs["approval_sha256"]}
        elif kind == "person_removed":
            del self._people[attrs["subject"]]
            for task in attrs["released"]:
                self._tasks[task]["holder"] = None
            for request in attrs["dropped"]:
                self._requests.pop(request, None)
        elif kind == "task_added":
            self._tasks["T%d" % row["seq"]] = {"title": attrs["title"], "added_by": person, "holder": None}
        elif kind == "task_claimed":
            self._tasks[attrs["task"]]["holder"] = person
        elif kind == "task_released":
            self._tasks[attrs["task"]]["holder"] = None
        elif kind == "task_done":
            del self._tasks[attrs["task"]]
        elif kind == "approval_asked":
            self._requests["R%d" % row["seq"]] = {
                "person": person, "sha256": attrs["action_sha256"], "state": "waiting", "answered_by": None,
                "expires": made + WAITING_TTL_S, "action": None}
        elif kind in ("approval_given", "approval_refused"):
            self._requests[attrs["request"]].update(
                state="approved" if kind == "approval_given" else "refused", answered_by=person,
                expires=made + ANSWER_TTL_S)
        elif kind == "approval_used":
            del self._requests[attrs["request"]]
        elif kind != "signed_in":
            raise ValueError("a row this version does not know")

    # --------------------------------------------------------------------------- members
    def _member(self, who: _Who, request: Any) -> dict:
        op = request.get("op") if isinstance(request, dict) else None
        if op not in _WORK_OPS and op not in _APPROVER_OPS:
            raise ProtocolError("unknown operation")
        with self._mutex:
            # In the same step as the action: after a removal is recorded, nothing passes here.
            if self._people.get(who.person, {}).get(who.kind) != who.token_sha256:
                raise _SignedOut("signed out")
            self._usable()
            if op not in (_APPROVER_OPS if who.kind == "approval" else _WORK_OPS):
                raise DaemonError("this is your approval token: it only answers requests"
                                  if who.kind == "approval" else "answering a request needs your approval token")
            now = self._clock()
            for key in [k for k, r in self._requests.items() if r["expires"] <= now]:
                del self._requests[key]
            return getattr(self, "_op_" + op)(who, request)

    def _refuse(self, kind: str, who: _Who, attrs: dict, reason: str) -> None:
        self._write(kind, who, dict(attrs, reason=reason), "refused")
        raise _Refused(reason)

    def _op_sign_in(self, who: _Who, request: dict) -> dict:
        self._write("signed_in", who, {})
        return {"person": who.person}

    def _op_tasks(self, who: _Who, request: dict) -> dict:
        return {"tasks": [dict(task, id=key) for key, task in self._tasks.items()]}

    def _op_task_add(self, who: _Who, request: dict) -> dict:
        title = request.get("title")
        if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE or not title.isprintable():
            raise ProtocolError("a title is one line of 1 to %d printable characters" % MAX_TITLE)
        if len(self._tasks) >= MAX_TASKS:
            raise DaemonError("there are %d open tasks already" % MAX_TASKS)
        return {"task": "T%d" % self._write("task_added", who, {"title": title})["seq"]}

    def _op_claim(self, who: _Who, request: dict) -> dict:
        key, task = self._task(request)
        if task["holder"] is not None:
            self._refuse("task_claimed", who, {"task": key},
                         "you hold %s already" % key if task["holder"] == who.person
                         else "%s is claimed by %s" % (key, task["holder"]))
        self._write("task_claimed", who, {"task": key})
        return {"task": key, "title": task["title"]}

    def _op_release(self, who: _Who, request: dict) -> dict:
        return self._end_claim("task_released", who, request)

    def _op_done(self, who: _Who, request: dict) -> dict:
        return self._end_claim("task_done", who, request)

    def _end_claim(self, kind: str, who: _Who, request: dict) -> dict:
        key, task = self._task(request)
        if task["holder"] != who.person:
            self._refuse(kind, who, {"task": key}, "%s is not claimed by you" % key)
        self._write(kind, who, {"task": key, "held_by": who.person})
        return {"task": key}

    def _task(self, request: dict) -> tuple:
        key = request.get("task")
        if not isinstance(key, str) or not _TASK.match(key):
            raise ProtocolError("a task id looks like T12")
        if key not in self._tasks:
            raise DaemonError("there is no open task %s" % key)
        return key, self._tasks[key]

    def _own(self, who: _Who, digest: str) -> tuple:
        """This person's newest request for exactly this action."""
        for key in reversed(list(self._requests)):
            found = self._requests[key]
            if found["person"] == who.person and found["sha256"] == digest:
                return key, found
        return None, None

    def _op_ask(self, who: _Who, request: dict) -> dict:
        # The server hashes the text it shows, so what is approved is what the approver could read.
        action, digest = _action(request)
        key, found = self._own(who, digest)
        if found is None:
            if sum(r["person"] == who.person and r["state"] == "waiting"
                   for r in self._requests.values()) >= MAX_WAITING:
                raise DaemonError("%d requests of yours wait already" % MAX_WAITING)
            row = self._write("approval_asked", who, {"tool": action["tool"], "action_sha256": digest})
            key = "R%d" % row["seq"]
            found = self._requests[key]
        found["action"] = action        # also gives a request from before a restart its text back
        return {"request": key, "state": found["state"], "answered_by": found["answered_by"]}

    def _op_use(self, who: _Who, request: dict) -> dict:
        action, digest = _action(request)
        key = request.get("request")     # the one the client saw, and no newer one
        found = self._requests.get(key) if isinstance(key, str) else None
        if found is None or found["person"] != who.person or found["sha256"] != digest \
                or found["state"] != "approved":
            self._refuse("approval_used", who, {"tool": action["tool"], "action_sha256": digest},
                         "you have no unused approval for exactly this action")
        self._write("approval_used", who, {"request": key, "tool": action["tool"], "action_sha256": digest,
                                           "given_by": found["answered_by"]})
        return {"request": key, "given_by": found["answered_by"]}

    def _op_requests(self, who: _Who, request: dict) -> dict:
        return {"requests": [self._view(key, LIST_CHARS) for key in self._requests]}

    def _op_show(self, who: _Who, request: dict) -> dict:
        return self._view(self._request(request)[0], None)

    def _view(self, key: str, limit: Optional[int]) -> dict:
        found = self._requests[key]
        text = None if found["action"] is None else json.dumps(found["action"])
        return {"request": key, "person": found["person"], "state": found["state"],
                "answered_by": found["answered_by"], "action_sha256": found["sha256"],
                "action": text if text is None or limit is None else text[:limit],
                "cut": text is not None and limit is not None and len(text) > limit}

    def _request(self, request: dict) -> tuple:
        key = request.get("request")
        if not isinstance(key, str) or not _REQUEST.match(key):
            raise ProtocolError("a request id looks like R12")
        if key not in self._requests:
            raise DaemonError("there is no open request %s: it was used, or is too old" % key)
        return key, self._requests[key]

    def _op_approve(self, who: _Who, request: dict) -> dict:
        return self._answer("approval_given", who, request)

    def _op_refuse(self, who: _Who, request: dict) -> dict:
        return self._answer("approval_refused", who, request)

    def _answer(self, kind: str, who: _Who, request: dict) -> dict:
        key, found = self._request(request)
        attrs = {"request": key, "action_sha256": found["sha256"], "requested_by": Person(found["person"]).to_dict()}
        if found["person"] == who.person:
            self._refuse(kind, who, attrs, "nobody answers their own request")
        if kind == "approval_given":
            if found["state"] == "approved":
                self._refuse(kind, who, attrs, "%s is approved already, by %s" % (key, found["answered_by"]))
            if found["action"] is None:
                self._refuse(kind, who, attrs, "the server restarted and no longer has the text of %s: %s has to "
                             "ask again" % (key, found["person"]))
        self._write(kind, who, attrs)
        return self._view(key, LIST_CHARS)

    def _op_log(self, who: _Who, request: dict) -> dict:
        return {"rows": [{"seq": row["seq"], "ts": row["ts"], "person": row["person"]["id"], "type": row["type"],
                          "outcome": row["outcome"],
                          "attrs": {k: v for k, v in row["attrs"].items() if k not in ("work_sha256", "approval_sha256")}}
                         for row in self._recent]}

    # --------------------------------------------------------------------- administrator
    def _administer(self, request: Any) -> dict:
        if not isinstance(request, dict) or request.get("v") != PROTOCOL:
            raise ProtocolError("the request is not a version %d message" % PROTOCOL)
        op = request.get("op")
        with self._mutex:
            self._usable()
            if op == "people":
                return {"people": [{"person": person, "connections": sum(w.person == person for w in self._open.values()),
                                    "tasks": [k for k, t in self._tasks.items() if t["holder"] == person]}
                                   for person in self._people]}
            admin, note = resolve_person(request.get("admin") or "", {})
            if note or admin.id is None:
                raise DaemonError("say who you are with --as NAME or BULLETPROOF_PERSON: the audit trail names you")
            who = _Who(admin.id, "server account", "")
            if op == "release":
                key, task = self._task(request)
                if task["holder"] is None:
                    raise DaemonError("nobody holds %s" % key)
                self._write("task_released", who, {"task": key, "held_by": task["holder"]})
                return {"task": key}
            subject, note = resolve_person(request.get("person") or "", {})
            if note or subject.id is None:
                raise DaemonError("a person id is 1 to 128 letters, digits and . _ : @ -")
            person = subject.id
            if op == "add":
                if person.lower() in [known.lower() for known in self._people]:
                    raise DaemonError("%s is in the team already" % person)
                return self._new_tokens("person_added", who, person)
            if person not in self._people:
                raise DaemonError("%s is not in the team" % person)
            if op == "new_tokens":
                return self._new_tokens("tokens_replaced", who, person)
            if op == "remove":
                self._write("person_removed", who, {
                    "subject": person,
                    "released": [k for k, t in self._tasks.items() if t["holder"] == person],
                    # What they asked for, and unused approvals they gave.
                    "dropped": [k for k, r in self._requests.items() if person == r["person"]
                                or r["state"] == "approved" and person == r["answered_by"]]})
                return {"person": person, "connections": self._cut_off(person)}
        raise ProtocolError("unknown operation")

    def _new_tokens(self, kind: str, who: _Who, person: str) -> dict:
        tokens = {"work": "work-" + secrets.token_urlsafe(32), "approval": "approval-" + secrets.token_urlsafe(32)}
        self._write(kind, who, {"subject": person, "work_sha256": _sha256(tokens["work"]),
                                "approval_sha256": _sha256(tokens["approval"])})
        self._cut_off(person)
        return dict(tokens, person=person)

    def _cut_off(self, person: str) -> int:
        cut = [conn for conn, who in self._open.items() if who.person == person]
        for conn in cut:
            _cut(conn)
        return len(cut)


def _cut(conn: Any) -> None:
    """End a connection another thread may be reading from. ``socket.socket``'s own method: the
    TLS class's would also change state that thread is using."""
    try:
        socket.socket.shutdown(conn, socket.SHUT_RDWR)
    except OSError:
        pass


def _seconds(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def _action(request: dict) -> tuple:
    action = request.get("action")
    if (not isinstance(action, dict) or set(action) != {"tool", "input", "content_sha256"}
            or not isinstance(action["tool"], str) or not 0 < len(action["tool"]) <= 256
            or not action["tool"].isprintable() or not isinstance(action["input"], dict)
            or not isinstance(action["content_sha256"], (str, type(None)))):
        raise ProtocolError("an action has a tool, an input and a content_sha256")
    try:
        size, digest = len(json.dumps(action)), action_sha256(action)
    except (ValueError, RecursionError):
        raise ProtocolError("the action cannot be encoded") from None
    if size > MAX_ACTION:
        raise ProtocolError("the action is larger than %d bytes" % MAX_ACTION)
    return action, digest


def _check_listen(listen: str, allow_network: bool, cert: Optional[str], key: Optional[str],
                  tls12: bool) -> tuple:
    """``(TLS context or None, where)``. Raises when the address would carry tokens in the open."""
    try:
        where = parse_address(listen)
    except AddressError as exc:
        raise DaemonError(str(exc)) from None
    if where.tls:
        raise DaemonError("--listen takes HOST:PORT; TLS comes with --tls-cert and --tls-key")
    if bool(cert) != bool(key):
        raise DaemonError("--tls-cert and --tls-key go together")
    if where.path is not None:
        if cert:
            raise DaemonError("a Unix socket takes no TLS files")
        return None, ("unix", where.path)
    if not where.loopback and not (allow_network and cert):
        raise DaemonError("%s can be reached from other machines: that needs --allow-network, --tls-cert and "
                          "--tls-key" % listen)
    context = None
    if cert:
        import ssl

        if not ssl.HAS_TLSv1_3:
            raise DaemonError("this Python has no TLS 1.3: run the server with one that does")
        try:
            found = os.stat(key)
            if not stat.S_ISREG(found.st_mode) or found.st_mode & 0o007:
                raise DaemonError("the TLS key file must be a file that others cannot read")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2 if tls12 else ssl.TLSVersion.TLSv1_3
            # A password callback, so that a protected key is an error and not a prompt.
            context.load_cert_chain(cert, key, password=lambda: "")
        except (OSError, ValueError) as exc:     # ssl.SSLError is an OSError
            raise DaemonError("the TLS files cannot be used (%s)" % type(exc).__name__) from None
    return context, ("tcp", where.host, where.port)


# ------------------------------------------------------------------------------ commands
def _serve(args: argparse.Namespace) -> int:
    server = TeamServer(args.store, args.listen, allow_network=args.allow_network, tls_cert=args.tls_cert,
                        tls_key=args.tls_key, allow_tls12=args.allow_tls12)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: server.stop())
    direct = sys.stderr
    output = sys.stderr = None if direct is None else _Output(direct.fileno())
    try:
        _note("listening on %s" % server.address)
        server.serve()
    finally:
        sys.stderr = direct
        if output is not None:
            output.finish()
    return 0


def _admin_call(args: argparse.Namespace, request: dict) -> dict:
    path = os.path.join(args.store, ADMIN_SOCKET)
    try:
        return call(path, dict(request, admin=getattr(args, "admin", None) or os.environ.get("BULLETPROOF_PERSON")))
    except (ConnectionRefusedError, FileNotFoundError):
        raise DaemonError("no team server is running on %s: start it first" % args.store) from None


def _tokens(args: argparse.Namespace) -> int:
    answer = _admin_call(args, {"op": args.op, "person": args.person})
    print("Tokens of %s. They are shown once and cannot be shown again." % answer["person"])
    print("work token, for sign-in:                  %s" % answer["work"])
    print("approval token, for %s and no agent: %s" % (answer["person"], answer["approval"]))
    return 0


def _remove(args: argparse.Namespace) -> int:
    answer = _admin_call(args, {"op": "remove", "person": args.person})
    print("removed %s; open connections ended: %d" % (answer["person"], answer["connections"]))
    return 0


def _release(args: argparse.Namespace) -> int:
    print("released %s" % _admin_call(args, {"op": "release", "task": args.task})["task"])
    return 0


def _list_people(args: argparse.Namespace) -> int:
    for item in _admin_call(args, {"op": "people"})["people"]:
        print("%s  connections: %d  tasks: %s" % (item["person"], item["connections"], " ".join(item["tasks"]) or "-"))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m bulletproof_core.team_server",
                                     description="Sign-in, task claims, approvals and one audit trail for a team.")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, run: Any, text: str, **defaults: Any) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--store", required=True, help="the server's directory")
        sub.set_defaults(run=run, **defaults)
        return sub

    serve = command("serve", _serve, "run the server in the foreground")
    serve.add_argument("--listen", default=DEFAULT_ADDRESS, help="HOST:PORT or unix:/PATH (default %(default)s)")
    serve.add_argument("--allow-network", action="store_true",
                       help="allow an address other machines can reach; needs the TLS files")
    serve.add_argument("--tls-cert", help="certificate chain, PEM")
    serve.add_argument("--tls-key", help="its private key, PEM")
    serve.add_argument("--allow-tls12", action="store_true",
                       help="also take TLS 1.2, for members whose Python has no TLS 1.3")
    for name, op, run, text in (("add", "add", _tokens, "add a person and show their two tokens once"),
                                ("new-tokens", "new_tokens", _tokens, "replace a person's tokens and end their connections"),
                                ("remove", "remove", _remove, "remove a person and end their connections")):
        sub = command(name, run, text, op=op)
        sub.add_argument("person")
        sub.add_argument("--as", dest="admin", help="who you are (default: BULLETPROOF_PERSON)")
    release = command("release", _release, "release a task somebody else holds")
    release.add_argument("task")
    release.add_argument("--as", dest="admin", help="who you are (default: BULLETPROOF_PERSON)")
    command("people", _list_people, "list the people")
    command("verify", _daemon._verify, "check the audit trail; exit 1 when it has a problem")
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
