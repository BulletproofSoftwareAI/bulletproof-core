"""stdio MCP proxy: core policies between any MCP client and one MCP server.

Usage, as the command of an MCP server entry in the client's settings::

    python -m bulletproof_core.adapters.mcp_proxy --policy destructive_action_guard
        [--policy NAME ...] [--server NAME] [--shell-arg ARG ...] [--write-arg ARG ...]
        -- <server command> [args ...]

It is for clients without a hook of their own (``manifests/cursor.json``). It sees the
calls to this one server only: not the client's built-in tools, not other servers.

The proxy starts the server and copies newline-delimited JSON-RPC both ways, byte for
byte. Only ``tools/call`` is decided, before the server gets it, with the core's
``decide`` (its docstring defines the one fail-open boundary: a policy that raises).
A call runs only when every view of it (``views``) gets a verdict that ``is
Decision.ALLOW``. Anything else is answered with a JSON-RPC error that holds the reason,
and the server never sees the call:

- deny: ``REFUSED`` with the policy and its reason;
- ask: the same, starting ``approval required`` (there is no approval step here);
- modify: refused too, because the proxy does not rewrite calls.

A call that cannot be read is refused. So is a client message that is not one JSON value
in UTF-8, or that repeats a key (the server could read another value than the policies
did), and a batch that holds a ``tools/call``. A refused notification has no answer; a
line on stderr says so.

The policies and their children never touch the protocol streams: at start those move to
private descriptors, fd 0 becomes the null device and fd 1 becomes stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid

from .. import __version__
from ..decide import decide
from ..events import CoreEvent, EventKind, SchemaError, ToolCategory, ToolRef
from ..person import resolve_person
from ..project_file import report
from ..verdict import Decision

FRAMEWORK = "mcp_proxy"
ADAPTER_VERSION = __version__

REFUSED = -32000          # JSON-RPC "server error" range
PARSE_ERROR = -32700
INVALID_PARAMS = -32602
STOP_GRACE_S = 5.0        # for the server to end by itself once the client has closed
QUIET_S = 2.0             # without output, once the server has ended but its stdout is open
_SHUTDOWN_MAX_S = 60.0    # for the whole shutdown, whatever still moves

# Argument names read as a shell command, its argument list, a file's path and the text
# written to it, compared as ``_key`` spells them (``shell_command`` is ``shellCommand``).
# ``--shell-arg`` and ``--write-arg`` add to the first and the last.
SHELL_ARGS = ("command", "cmd", "commands", "shellcommand", "script")
ARGV_ARGS = ("args", "arguments", "argv")
PATH_ARGS = ("path", "paths", "filepath", "filepaths", "file", "files", "filename", "notebookpath")
WRITE_ARGS = ("content", "contents", "text", "filetext", "newstr", "newstring", "newtext",
              "newsource", "edits")


class Unreadable(ValueError):
    """An argument that names a command has a shape the proxy cannot read. The call is refused."""


def _log(message):
    try:
        sys.stderr.write("bulletproof-core mcp_proxy: %s\n" % message)
        sys.stderr.flush()
    except Exception:  # noqa: BLE001 - a closed stderr must not stop the proxy
        pass


def _strict_object(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("an object repeats a key")
    return out


def _no_constant(name):
    raise ValueError("%s is not JSON" % name)


def _key(name):
    return name.casefold().replace("_", "").replace("-", "")


def _objects(value):
    """Every object in ``value``, itself included, at any depth."""
    if isinstance(value, dict):
        yield value
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from _objects(item)


def _strings(value):
    """Every string and number in ``value`` as text, at any depth, the keys of objects included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in [k] + _strings(v)]
    if isinstance(value, list):
        return [t for v in value for t in _strings(v)]
    return [] if value is None or isinstance(value, bool) else [json.dumps(value)]


def _command_forms(key, value):
    """``(texts, joined)``: the command lines ``value`` can mean, and it as one line.

    A string is one command line. A flat list is an argv or a list of commands, so it is
    read both ways. Empty values mean no command; any other shape raises ``Unreadable``.
    """
    if value is None or value == [] or value == {} or value == "":
        return [], ""
    if isinstance(value, str):
        return [value], value
    if isinstance(value, list) and all(
            isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
        words = _strings(value)
        joined = shlex.join(words)
        return [joined, "\n".join(words)] + words, joined
    raise Unreadable("argument %r names a command but is not text or a flat list of text" % key)


def views(tool, arguments, shell_args=SHELL_ARGS, write_args=WRITE_ARGS):
    """The ``ToolRef``s the policies judge for one call; the call runs only if all are allowed.

    An MCP tool can have any name and any arguments, so its schema does not say what it
    does. The first view is the call as it is (category ``mcp``). The others come from
    argument names, in the arguments and in every object inside them:

    - each command, each argument list by itself, each command with each argument list and
      with all of them is a ``shell`` view;
    - each path next to a text argument is a ``file_write`` view with all of that text.

    An argument adds views and takes none away, so a decoy hides nothing.
    """
    out = [ToolRef(name=tool, category=ToolCategory.MCP, input=arguments)]
    for node in _objects(arguments):
        items = [(_key(k), k, v) for k, v in node.items()]
        commands = [_command_forms(k, v) for key, k, v in items if key in shell_args]
        argvs = [_command_forms(k, v) for key, k, v in items if key in ARGV_ARGS]
        texts = [t for forms, _ in commands + argvs for t in forms]
        tails = [joined for _, joined in argvs if joined]
        if len(tails) > 1:
            tails.append(" ".join(tails))
        texts += ["%s %s" % (joined, tail) for _, joined in commands if joined for tail in tails]
        for text in dict.fromkeys(texts):
            out.append(ToolRef(name=tool, category=ToolCategory.SHELL, input={"command": text}))
        written = [t for key, _, v in items if key in write_args for t in _strings(v)]
        places = [v for key, _, v in items if key in PATH_ARGS]
        if places and written:
            for path in dict.fromkeys(_strings(places) or [""]):
                out.append(ToolRef(name=tool, category=ToolCategory.FILE_WRITE,
                                   input={"file_path": path, "content": "\n".join(written)}))
    return out


class Gate:
    """Decides ``tools/call`` messages for one server. One proxy process is one session."""

    def __init__(self, policies, ctx, server="server", shell_args=(), write_args=(), person=None):
        self.policies = policies
        self.ctx = ctx
        self.prefix = "mcp__%s__" % server
        self.shell_args = SHELL_ARGS + tuple(_key(a) for a in shell_args)
        self.write_args = WRITE_ARGS + tuple(_key(a) for a in write_args)
        self.person = person
        self.session_id = "mcp-proxy-" + uuid.uuid4().hex

    def refusal(self, params):
        """None when the call may run, else ``(code, reason)``. Everything unexpected refuses."""
        try:
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return INVALID_PARAMS, "bulletproof: tools/call needs a tool name"
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return INVALID_PARAMS, "bulletproof: tool arguments must be an object"
            for tool in views(self.prefix + params["name"], arguments, self.shell_args, self.write_args):
                reason = self._judge(tool)
                if reason is not None:
                    return REFUSED, reason
        except Unreadable as exc:
            return REFUSED, "bulletproof: %s" % exc
        except Exception as exc:  # noqa: BLE001 - a call that cannot be checked does not run
            _log("tool call could not be checked: %s (refused)" % type(exc).__name__)
            return REFUSED, "bulletproof: tool call could not be checked (%s)" % type(exc).__name__
        return None

    def _judge(self, tool):
        outcome = decide(CoreEvent(kind=EventKind.PRE_TOOL, session_id=self.session_id,
                                   framework=FRAMEWORK, adapter_version=ADAPTER_VERSION,
                                   tool=tool, person=self.person), self.policies, self.ctx)
        for note in outcome.notes:
            _log(note)
        if outcome.refused is not None:
            return "bulletproof: %s" % outcome.refused
        verdict = outcome.verdict
        if verdict.decision is Decision.ALLOW:
            return None
        who = verdict.policy or "a policy"
        if verdict.decision is Decision.ASK:
            return "approval required (%s): %s" % (who, verdict.reason or "the call needs a person's approval")
        if verdict.decision is Decision.MODIFY:
            return "blocked by %s: it would rewrite this call, which the proxy does not do" % who
        return "blocked by %s: %s" % (who, verdict.reason or verdict.decision.value)


def _error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def check_line(line, gate):
    """``(forward, answer)`` for one line from the client.

    ``forward`` says whether the line goes to the server, unchanged. ``answer`` is the
    JSON value to send back to the client instead, or None.
    """
    if not line.strip(b" \t\r\n"):
        return True, None
    try:
        message = json.loads(line.decode("utf-8"), object_pairs_hook=_strict_object,
                             parse_constant=_no_constant)
    except (ValueError, RecursionError) as exc:
        _log("client message could not be read: %s (refused)" % type(exc).__name__)
        return False, _error(None, PARSE_ERROR, "bulletproof: message could not be read")
    if isinstance(message, list):
        if not any(isinstance(m, dict) and m.get("method") == "tools/call" for m in message):
            return True, None
        _log("batch with a tools/call (refused)")
        answers = [_error(m["id"], REFUSED, "bulletproof: send tools/call on its own, not in a batch")
                   for m in message if isinstance(m, dict) and "id" in m and "method" in m]
        return False, answers or None
    if not isinstance(message, dict) or message.get("method") != "tools/call":
        return True, None
    refusal = gate.refusal(message.get("params"))
    if refusal is None:
        return True, None
    code, reason = refusal
    if "id" not in message:
        _log("tools/call without an id was refused and dropped")
        return False, None
    return False, _error(message["id"], code, reason)


class _Client:
    """The client's end of the protocol: whole lines only, from several threads.

    ``writers`` is how many writes are under way, ``moved`` when bytes last moved.
    """

    def __init__(self, stream):
        self._stream = stream
        self._lock = threading.Lock()
        self._count = threading.Lock()
        self.writers = 0
        self.moved = time.monotonic()
        self.deadline = None       # set when the shutdown begins
        self.cut = False           # the deadline came before the end of the output

    def write(self, data):
        with self._count:
            self.writers += 1
        try:
            with self._lock:
                for at in range(0, len(data), 4096):
                    self._stream.write(data[at:at + 4096])
                    self._stream.flush()
                    self.moved = time.monotonic()
        finally:
            with self._count:
                self.writers -= 1

    def settle(self, quiet, ended):
        """Return when ``ended()``, when nothing has moved for ``quiet`` seconds and no write
        waits for the client, or at the deadline. The first call starts the shutdown."""
        begin = time.monotonic()
        with self._count:
            if self.deadline is None:
                self.deadline = begin + _SHUTDOWN_MAX_S
        while not ended():
            now = time.monotonic()
            if now > self.deadline:
                self.cut = True
                return
            if not self.writers and now - max(begin, self.moved) > quiet:
                return
            time.sleep(0.02)


class _Output:
    """Copies the server's output to the client, line by line, until its end."""

    def __init__(self, stream, client):
        self._stream = stream
        self._client = client
        self._lock = threading.Lock()
        self._part = []            # the start of a line whose end has not come yet
        self._stopped = False
        self.ended = threading.Event()

    def copy(self):
        try:
            while True:
                data = os.read(self._stream.fileno(), 65536)
                with self._lock:
                    if self._stopped:
                        return
                    self._client.moved = time.monotonic()
                    lines, end, rest = data.rpartition(b"\n")
                    if data and not end:
                        self._part.append(data)
                        continue
                    whole = b"".join(self._part) + lines + end
                    self._part = [rest] if rest else []
                if whole:
                    self._client.write(whole)
                if not data:
                    break
        except (OSError, ValueError):
            self._stream.close()   # the client is gone: the server gets a broken pipe, not a full one
        self.ended.set()

    def stop(self):
        """Copy no more. The part of a line that is here goes to the client as it is."""
        with self._lock:
            self._stopped = True
            part, self._part = b"".join(self._part), []
        try:
            if part:
                self._client.write(part)
        except (OSError, ValueError):
            pass
        self.ended.set()


def _take_protocol_streams():
    """Move stdin and stdout to private descriptors, so that no policy can read or write them."""
    source = os.fdopen(os.dup(0), "rb")
    sink = os.fdopen(os.dup(1), "wb")
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.dup2(2, 1)
    return source, sink


def _exit(code):
    # os._exit: the main thread may be blocked reading the client, which no exception ends.
    try:
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass
    os._exit(code if 0 <= code <= 255 else 1)


def serve(command, gate, source, sink):
    """Run the server ``command`` and proxy until either side closes. Does not return."""
    client = _Client(sink)
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def terminated(_signum, _frame):
        try:
            child.terminate()
        finally:
            _exit(143)

    signal.signal(signal.SIGTERM, terminated)

    output = _Output(child.stdout, client)

    def stop_server():
        """Let the server end by itself while output still moves, then ask it to, then end it."""
        client.settle(STOP_GRACE_S, lambda: child.poll() is not None)
        for action in (child.terminate, child.kill):
            if child.poll() is None:
                action()
                try:
                    child.wait(min(STOP_GRACE_S, max(0, client.deadline - time.monotonic())))
                except subprocess.TimeoutExpired:
                    pass

    def copy_output():
        output.copy()
        stop_server()

    def exit_with_server():
        code = child.wait()
        client.settle(QUIET_S, output.ended.is_set)
        if not output.ended.is_set():      # a process the server started still holds its stdout
            threading.Thread(target=output.stop, daemon=True).start()
            client.settle(QUIET_S, output.ended.is_set)
        client.settle(0, lambda: not client.writers)
        if client.cut:
            _log("output was cut: the shutdown took longer than %g seconds" % _SHUTDOWN_MAX_S)
            code = code or 1
        _exit(code)

    threading.Thread(target=copy_output, daemon=True).start()
    waiter = threading.Thread(target=exit_with_server, daemon=True)
    waiter.start()
    try:
        for line in source:
            forward, answer = check_line(line, gate)
            if forward:
                child.stdin.write(line)
                child.stdin.flush()
            elif answer is not None:
                client.write(json.dumps(answer).encode("ascii") + b"\n")
    except OSError as exc:
        _log("connection closed (%s)" % type(exc).__name__)
    try:
        child.stdin.close()
    except OSError:
        pass
    stop_server()
    waiter.join()


def _parse(argv):
    parser = argparse.ArgumentParser(
        prog="python -m bulletproof_core.adapters.mcp_proxy",
        usage="%(prog)s --policy NAME [options] -- SERVER_COMMAND [ARG ...]",
        description="Run Bulletproof policies on the tool calls to one stdio MCP server.")
    parser.add_argument("--policy", action="append", required=True, metavar="NAME",
                        help="a policy to run on each tools/call (repeatable)")
    parser.add_argument("--server", default="server", metavar="NAME",
                        help="the server's name; policies see a tool as mcp__NAME__tool")
    parser.add_argument("--shell-arg", action="append", default=[], metavar="ARG",
                        help="another argument name that holds a shell command (repeatable)")
    parser.add_argument("--write-arg", action="append", default=[], metavar="ARG",
                        help="another argument name that holds text written to a file (repeatable)")
    # Everything after the first "--" belongs to the server, including its own options.
    at = argv.index("--") if "--" in argv else len(argv)
    options = parser.parse_args(argv[:at])
    options.command = argv[at + 1:]
    if not options.command:
        parser.error("put -- and the server command last")
    return parser, options


def main(argv):
    parser, options = _parse(argv)
    from ..policies import PolicyContext, PolicyLoadError, get_policy
    from .claude_code_hook import ancestry  # the live process chain the hook gives policies

    try:
        policies = [get_policy(name) for name in options.policy]
    except (KeyError, PolicyLoadError):
        parser.error("a --policy name is unknown or could not be loaded: %s" % ", ".join(options.policy))
    idle = [name for name, policy in zip(options.policy, policies) if EventKind.PRE_TOOL not in policy.kinds]
    if idle:
        parser.error("a --policy does not decide tool calls: %s" % ", ".join(idle))
    person, note = resolve_person()
    if note:
        _log(note)
    for line in report(FRAMEWORK, options.policy, {}):   # the proxy gives its policies no settings
        _log(line)
    gate = Gate(policies, PolicyContext(ancestry=ancestry, redactor_path="", python_path=sys.executable),
                options.server, options.shell_arg, options.write_arg, person)
    source, sink = _take_protocol_streams()
    try:
        serve(options.command, gate, source, sink)
    except OSError as exc:
        _log("the server could not be started (%s)" % type(exc).__name__)
        return 127
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
