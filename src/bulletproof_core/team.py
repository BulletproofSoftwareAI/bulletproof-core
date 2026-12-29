"""The member's side of the optional team server (``team_server``, docs/team.md).

As a command::

    python -m bulletproof_core.team sign-in ADDRESS [--ca FILE]
    python -m bulletproof_core.team tasks | add-task TITLE | claim T12 | release T12 | done T12
    python -m bulletproof_core.team ask [--wait SECONDS] -- COMMAND [ARG ...]
    python -m bulletproof_core.team run [--wait SECONDS] -- COMMAND [ARG ...]
    python -m bulletproof_core.team requests [R12] | approve R12 | refuse R12 | log | status

``ask`` asks for an approval of one command in the current directory. ``run`` uses the approval
up and then runs that command; without one it asks, and runs nothing. The policy
``team_approval_gate`` does the same for the sends that ``approval_gate`` stops.

As a library, ``TeamClient(address, token).permit(action)`` is what both use. Every failure is
an exception, so a caller that runs the action only when ``permit`` returns fails closed.

An approval of a command also covers the contents of the program and of each file its arguments
name. Which server may approve is safe from an agent of the same account only when ``SERVER_FILE``
says it; ``status`` tells.

``sign-in`` stores the work token in a file of this account alone. The approval token is asked
for each time and is not stored. Exit status: 0 done, 1 refused or not approved yet, 2 not carried
out (no server, not signed in, wrong use). Once ``run`` starts the command, it is the command's own.

Standard library only; ``ssl`` and ``argparse`` are imported when they are used.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import socket
import stat
import struct
import sys
import time

from .daemon_client import MAX_FRAME, ProtocolError, _left, _recv_exact, check_length, send_frame, trusted_folder

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, List, Optional

TEAM_PROTOCOL = 1
DEFAULT_ADDRESS = "127.0.0.1:7420"
TIMEOUT_S = 10.0
POLL_S = 1.0
# The administrator's word on which server approves: {"address": ..., "ca": ...}. No option and no
# variable moves it, because an agent could set those.
SERVER_FILE = "/etc/bulletproof-team.json"
SERVER_FILE_OWNER = 0


class TeamError(Exception):
    """It was not carried out; the message says why and holds no token."""


class TeamRefused(TeamError):
    """The server answered, and the answer is no."""


class NotApproved(TeamRefused):
    """The action has no approval that can be used now. ``request`` names the request, ``state`` is
    ``waiting`` or ``refused``."""

    def __init__(self, message: str, request: str, state: str) -> None:
        super().__init__(message)
        self.request, self.state = request, state


class AddressError(TeamError, ValueError):
    """An address that cannot be used."""


# ------------------------------------------------------------------------------ the wire
def send(sock: Any, value: Any, deadline: float) -> None:
    send_frame(sock, value, deadline)


def receive(sock: Any, deadline: float, limit: int = MAX_FRAME) -> Any:
    """The next message, as ``daemon_client.recv_frame`` reads it, with a limit of the caller's."""
    size = struct.unpack(">I", _recv_exact(sock, 4, deadline))[0]
    if size > limit:
        raise ProtocolError("message is larger than %d bytes" % limit)
    try:
        return json.loads(_recv_exact(sock, size, deadline).decode("utf-8"))
    except (ValueError, RecursionError):
        raise ProtocolError("message is not JSON") from None


class Address:
    """``unix:/PATH``, ``HOST:PORT`` or ``tls:HOST:PORT``."""

    def __init__(self, path: Optional[str], host: str, port: int, tls: bool, loopback: bool) -> None:
        self.path, self.host, self.port, self.tls, self.loopback = path, host, port, tls, loopback


def parse_address(text: Any) -> Address:
    if not isinstance(text, str):
        raise AddressError("an address is unix:/PATH, HOST:PORT or tls:HOST:PORT")
    if text.startswith("unix:"):
        if not os.path.isabs(text[5:]):
            raise AddressError("a Unix socket needs an absolute path: unix:/PATH")
        return Address(text[5:], "", 0, False, True)
    tls = text.startswith("tls:")
    host, colon, port = (text[4:] if tls else text).rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        host = ""
    if not colon or not host or not (port.isascii() and port.isdigit()) or int(port) > 65535:
        raise AddressError("an address is unix:/PATH, HOST:PORT or tls:HOST:PORT")
    if host == "localhost" and not tls:
        host = "127.0.0.1"      # whatever a hosts file says
    return Address(None, host, int(port), tls, _is_loopback(host))


def _is_loopback(host: str) -> bool:
    """A numeric loopback address. A name is not one: what it leads to can change."""
    if host == "::1":
        return True
    try:
        return socket.inet_pton(socket.AF_INET, host)[0] == 127
    except (OSError, ValueError):
        return False


def action_sha256(action: dict) -> str:
    """What an approval is bound to: the tool, its whole input, and the hash of further content."""
    text = json.dumps(action, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(b"bp.team.action.v1\x00" + text.encode("ascii")).hexdigest()


class TeamClient:
    """One signed-in connection. Use it in a ``with`` block; it is not for several threads."""

    def __init__(self, address: str, token: str, ca: Optional[str] = None, timeout: float = TIMEOUT_S) -> None:
        self._timeout = timeout
        self._sock = None
        where = parse_address(address)
        if not where.tls and not where.loopback:
            raise AddressError("%s is on another machine: use tls:HOST:PORT" % address)
        try:
            self._sock = self._connect(where, ca)
            answer = self._exchange({"team": TEAM_PROTOCOL, "token": token})
        except BaseException:
            self.close()
            raise
        self.person, self.kind = answer.get("person"), answer.get("token")

    def _connect(self, where: Address, ca: Optional[str]) -> Any:
        sock = None
        try:
            if where.path is not None:
                path = os.path.join(trusted_folder(os.path.dirname(where.path)), os.path.basename(where.path))
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(self._timeout)
                sock.connect(check_length(path))
                return sock
            sock = socket.create_connection((where.host, where.port), timeout=self._timeout)
            if where.tls:
                import ssl

                context = ssl.create_default_context(cafile=ca)     # checks the name and the chain
                context.minimum_version = (ssl.TLSVersion.TLSv1_3 if ssl.HAS_TLSv1_3
                                           else ssl.TLSVersion.TLSv1_2)     # the server must then allow 1.2
                sock = context.wrap_socket(sock, server_hostname=where.host)
            return sock
        except (OSError, ValueError) as exc:
            if sock is not None:
                sock.close()
            raise TeamError("the team server cannot be reached (%s)" % type(exc).__name__) from None

    def _exchange(self, request: dict) -> dict:
        deadline = time.monotonic() + self._timeout
        try:
            send(self._sock, request, deadline)
            answer = receive(self._sock, deadline)
        except (OSError, ProtocolError) as exc:
            self.close()
            raise TeamError("the team server ended the connection or gave no answer in time (%s); after a "
                            "removal or new tokens, sign in again" % type(exc).__name__) from None
        except (TypeError, ValueError, RecursionError):
            self.close()
            raise TeamError("the request cannot be encoded") from None
        if not isinstance(answer, dict):
            self.close()
            raise TeamError("the team server's answer cannot be read")
        if "error" in answer:
            raise TeamRefused(str(answer["error"]))
        return answer

    def call(self, op: str, **fields: Any) -> dict:
        """Carry out one operation. It is not repeated: the server may have done it before the
        connection broke."""
        if self._sock is None:
            raise TeamError("the connection to the team server is closed")
        return self._exchange(dict(fields, op=op))

    def ask(self, action: dict, wait: float = 0.0) -> dict:
        """Ask for an approval, or find the request already made; look again for ``wait`` seconds."""
        end = time.monotonic() + wait
        while True:
            answer = self.call("ask", action=action)
            left = end - time.monotonic()
            if answer.get("state") != "waiting" or left <= 0:
                return answer
            time.sleep(min(POLL_S, left))

    def permit(self, action: dict, wait: float = 0.0) -> dict:
        """Use up the approval for exactly ``action``. Returns only when the server recorded that
        use; raises ``NotApproved`` when there is no approval, and leaves a request waiting."""
        answer = self.ask(action, wait)
        request, state = str(answer.get("request")), answer.get("state")
        if state == "refused":
            raise NotApproved("%s was refused by %s" % (request, answer.get("answered_by")), request, "refused")
        if state != "approved":
            raise NotApproved("%s waits for the approval of a teammate" % request, request, "waiting")
        used = self.call("use", action=action, request=request)
        if used.get("request") != request or not isinstance(used.get("given_by"), str):
            raise TeamError("the team server's answer does not name the approval")
        return used

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def __enter__(self) -> TeamClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


# --------------------------------------------------------------------------- the sign-in
def sign_in_file() -> str:
    """Where this account's sign-in is kept. From the password database and not from ``HOME``: a
    project's settings can set variables, and must not choose the server that approves."""
    import pwd

    return os.path.join(pwd.getpwuid(os.geteuid()).pw_dir, ".config", "bulletproof", "team.json")


def load_sign_in(path: Optional[str] = None) -> dict:
    path = path or sign_in_file()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as handle:
            found = os.fstat(handle.fileno())
            if found.st_uid != os.geteuid() or found.st_mode & 0o077:
                raise TeamError("%s must belong to this account and be closed to others (mode 600)" % path)
            data = json.loads(handle.read(65536).decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data["address"], str) or not isinstance(data["token"], str) \
                or not isinstance(data["ca"], (str, type(None))):
            raise ValueError
        return data
    except FileNotFoundError:
        raise TeamError("not signed in to a team server") from None
    except (OSError, ValueError, KeyError, RecursionError):
        raise TeamError("the sign-in in %s cannot be used: sign in again" % path) from None


def save_sign_in(data: dict, path: Optional[str] = None) -> str:
    path = path or sign_in_file()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    new = "%s.%d.new" % (path, os.getpid())
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.replace(new, path)
    except BaseException:
        os.unlink(new)
        raise
    return path


def _only_owner_writes(path: str) -> None:
    """``TeamError`` unless only ``SERVER_FILE_OWNER`` (or root) can change the file ``path`` or lead
    it elsewhere. Follows the path as the system does, and checks each folder and link on the way."""
    is_file = stat.S_ISREG(os.stat(path).st_mode)       # also raises for links in a circle
    here, left = "/", ["/"] + path.split("/")
    while left:
        name = left.pop(0)
        step = os.path.dirname(here) if name == ".." else here if name in ("", ".") else os.path.join(here, name)
        found = os.lstat(step)
        link, folder = stat.S_ISLNK(found.st_mode), stat.S_ISDIR(found.st_mode)
        shared = found.st_mode & 0o022 and not link and not (folder and found.st_mode & stat.S_ISVTX)
        if found.st_uid not in (0, SERVER_FILE_OWNER) or shared or not is_file:
            raise TeamError("%s is not safe: an account other than the administrator's can change %s" % (path, step))
        if link:
            target = os.readlink(step)
            left = target.split("/") + left
            here = "/" if target.startswith("/") else here
        else:
            here = step


def pinned_server() -> Optional[dict]:
    """The address and CA in ``SERVER_FILE``, or None when there is no such file. A file that cannot
    be used is an error: falling back to the member's own file would let a fault undo the pin."""
    try:
        os.lstat(SERVER_FILE)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise TeamError("%s cannot be read (%s)" % (SERVER_FILE, type(exc).__name__)) from None
    try:
        _only_owner_writes(SERVER_FILE)
        with open(SERVER_FILE, "rb") as handle:
            data = json.loads(handle.read(65536).decode("utf-8"))
        address, ca = data["address"], data.get("ca")
        where = parse_address(address)
        if where.path is not None:      # whoever can write its folder can put another socket there
            raise TeamError("%s names a unix: address. Use a tls: address" % SERVER_FILE)
        if where.tls:
            # Without one, variables of the caller could choose whom to trust.
            if not isinstance(ca, str) or not os.path.isabs(ca):
                raise TeamError("%s needs the absolute path of a \"ca\" file for a tls: address" % SERVER_FILE)
            _only_owner_writes(ca)
        elif ca is not None:
            raise TeamError("%s names a \"ca\", which only a tls: address uses" % SERVER_FILE)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise TeamError("%s cannot be used" % SERVER_FILE) from None
    return {"address": address, "ca": ca}


def _server(address: Optional[str], ca: Optional[str]) -> tuple:
    """Where to connect: what is pinned, else what the member said."""
    pinned = pinned_server()
    if pinned is None:
        return address or DEFAULT_ADDRESS, ca
    if address not in (None, pinned["address"]):
        raise TeamError("this sign-in names another server than %s does. Sign in to %s"
                        % (SERVER_FILE, pinned["address"]))
    return pinned["address"], pinned["ca"]


def connect(path: Optional[str] = None, token: Optional[str] = None, timeout: float = TIMEOUT_S) -> TeamClient:
    """A connection with the stored sign-in; ``token`` replaces the stored one."""
    data = load_sign_in(path)
    address, ca = _server(data["address"], data["ca"])
    return TeamClient(address, token or data["token"], ca, timeout)


def _named_file(name: str) -> Optional[list]:
    """The regular file that ``name`` leads to and the hash of its contents; None when ``name`` leads
    to nothing, a folder or a device. A pipe, a socket, or a file that cannot be read is an error."""
    digest, path = hashlib.sha256(), None
    try:
        # The name as given comes first: behind /dev/fd/N there can be a pipe that has no path.
        mode = os.stat(name).st_mode
        if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
            raise TeamError("%s is a pipe or a socket, so an approval cannot cover what comes from it"
                            % json.dumps(name))
        path = os.path.realpath(name)
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
    except ValueError:
        return None
    except OSError as exc:
        if path is None and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            return None
        raise TeamError("%s cannot be read, so an approval cannot cover it (%s)"
                        % (json.dumps(name), type(exc).__name__)) from None
    return [path, digest.hexdigest()]


def command_action(argv: List[str]) -> dict:
    """The action of running ``argv`` here: the program found now, its arguments, the directory, and
    for the program (position 0) and each file an argument names (``FILE`` or ``--option=FILE``) the
    position in ``argv``, the file it leads to and the hash of its contents."""
    import shutil

    program = shutil.which(argv[0])
    if program is None:
        raise TeamError("there is no program %s" % json.dumps(argv[0]))
    # Not abspath: it takes ".." out of the text, which behind a link names another file.
    program, files = os.path.join(os.getcwd(), program), []
    names = [(0, program)] + [(i, name) for i, arg in enumerate(argv) if i
                              for name in (arg, arg.partition("=")[2]) if name]
    for position, name in names:
        found = _named_file(name)
        if found is not None:
            files.append([position] + found)
    listed = json.dumps(files, separators=(",", ":"))
    return {"tool": "command", "content_sha256": hashlib.sha256(listed.encode("ascii")).hexdigest(),
            "input": {"argv": list(argv), "cwd": os.getcwd(), "program": program, "files": files}}


# ------------------------------------------------------------------------------ commands
def _read_token(what: str) -> str:
    """From the terminal, not shown, or a line of standard input. It is no command option: those
    are visible in the process list."""
    import getpass

    token = getpass.getpass("%s token: " % what) if sys.stdin.isatty() else sys.stdin.readline()
    if not token.strip():
        raise TeamError("no token was given")
    return token.strip()


def _sign_in(args: Any) -> int:
    address, ca = _server(args.address, os.path.join(os.getcwd(), args.ca) if args.ca else None)
    token = _read_token("Work")
    with TeamClient(address, token, ca) as client:
        if client.kind != "work":
            raise TeamError("this is your approval token. It is not stored: sign in with the work token")
        client.call("sign_in")
        path = save_sign_in({"address": address, "ca": ca, "token": token}, args.sign_in_file)
        print("signed in as %s, stored in %s" % (client.person, path))
    return 0


def _tasks(args: Any) -> int:
    with connect(args.sign_in_file) as client:
        for task in client.call("tasks")["tasks"]:
            print("%s  %s  %s" % (task["id"], task["holder"] or "-", json.dumps(task["title"], ensure_ascii=False)))
    return 0


def _task(args: Any) -> int:
    fields = {"title": args.title} if args.op == "task_add" else {"task": args.task}
    with connect(args.sign_in_file) as client:
        print("%s %s" % (args.said, client.call(args.op, **fields)["task"]))
    return 0


def _ask(args: Any) -> int:
    with connect(args.sign_in_file) as client:
        answer = client.ask(command_action(args.argv), args.wait)
    print("%s: %s%s" % (answer["request"], answer["state"],
                        " (%s)" % answer["answered_by"] if answer["answered_by"] else ""))
    return 0 if answer["state"] == "approved" else 1


def _run(args: Any) -> int:
    action = command_action(args.argv)
    with connect(args.sign_in_file) as client:
        client.ask(action, args.wait)
        if command_action(args.argv) != action:     # the wait can be long
            raise TeamRefused("the program or a file it is given changed while this waited. Ask again")
        used = client.permit(action)
    _note("%s was approved by %s" % (used["request"], used["given_by"]))
    sys.stdout.flush()
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)    # what comes in there was not approved
    os.set_inheritable(0, True)     # when 0 was closed, open() took it and dup2() changed nothing
    os.execv(action["input"]["program"], action["input"]["argv"])
    return 2    # not reached: execv replaces this process or raises


def _show(item: dict) -> None:
    # The action is the asker's text. It is JSON in ASCII, so it holds no terminal control codes.
    print("%s  %s  %s%s\n    %s%s" % (
        item["request"], item["person"], item["state"],
        " (%s)" % item["answered_by"] if item["answered_by"] else "",
        "(no text: the server restarted, %s has to ask again)" % item["person"]
        if item["action"] is None else item["action"],
        " ... cut; see all of it with: requests %s" % item["request"] if item["cut"] else ""))


def _requests(args: Any) -> int:
    with connect(args.sign_in_file) as client:
        for item in ([client.call("show", request=args.request)] if args.request
                     else client.call("requests")["requests"]):
            _show(item)
    return 0


def _answer(args: Any) -> int:
    load_sign_in(args.sign_in_file)     # before the prompt
    with connect(args.sign_in_file, _read_token("Approval")) as client:
        _show(client.call(args.op, request=args.request))
    return 0


def _log(args: Any) -> int:
    with connect(args.sign_in_file) as client:
        for row in client.call("log")["rows"]:
            print("%d  %s  %s  %s  %s  %s" % (row["seq"], row["ts"], row["person"], row["type"], row["outcome"],
                                              json.dumps(row["attrs"])))
    return 0


def _status(args: Any) -> int:
    pinned = pinned_server()
    if pinned is None:
        print("server: from your own sign-in file. Approvals do NOT hold against an agent that runs as your\n"
              "        account and can write your files: it can name a server that approves everything.\n"
              "        An administrator prevents that with %s (docs/team.md)." % SERVER_FILE)
    else:
        print("server: %s, from %s, which your account cannot change" % (pinned["address"], SERVER_FILE))
        if pinned["ca"] is None:
            print("        Without tls: another program can take this address while the server is down.")
    with connect(args.sign_in_file) as client:
        client.call("requests")
        print("signed in as %s" % client.person)
    return 0


def _note(message: str) -> None:
    sys.stderr.write("bulletproof-core team: %s\n" % message)
    sys.stderr.flush()


def _parser() -> Any:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m bulletproof_core.team",
                                     description="Work with a team: tasks and approvals through the team server.")
    parser.add_argument("--sign-in-file", help="where the sign-in is kept (default: ~/.config/bulletproof/team.json)")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, run: Any, text: str, **defaults: Any) -> Any:
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(run=run, **defaults)
        return sub

    sub = command("sign-in", _sign_in, "sign in with your work token and store it")
    sub.add_argument("address", nargs="?", help="HOST:PORT on this machine, tls:HOST:PORT or unix:/PATH "
                     "(default: the server %s names, else %s)" % (SERVER_FILE, DEFAULT_ADDRESS))
    sub.add_argument("--ca", help="certificate file to trust for a tls: address (default: the system's)")
    command("tasks", _tasks, "list open tasks and who holds them")
    command("add-task", _task, "add a task", op="task_add", said="added").add_argument("title")
    for name, said, text in (("claim", "claimed", "claim a task"), ("release", "released", "give a task back"),
                             ("done", "done", "close a task you hold")):
        command(name, _task, text, op=name, said=said).add_argument("task")
    for name, run, text in (("ask", _ask, "ask for an approval of a command"),
                            ("run", _run, "run a command once it is approved, and only then")):
        sub = command(name, run, text)
        sub.add_argument("--wait", type=float, default=0.0, metavar="SECONDS", help="wait for the answer")
        sub.add_argument("argv", nargs="+", metavar="COMMAND", help="put -- before it")
    command("requests", _requests, "list approval requests, or show one in full").add_argument("request", nargs="?")
    for name, text in (("approve", "approve a teammate's request, for one use"),
                       ("refuse", "refuse a request, or take back an approval not used yet")):
        command(name, _answer, text, op=name).add_argument("request")
    command("log", _log, "show the newest rows of the audit trail")
    command("status", _status, "show who you are, and whether an agent of yours could change the server")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except TeamRefused as exc:
        _note(str(exc))
        return 1
    except (TeamError, OSError) as exc:
        _note(str(exc) or type(exc).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main())
