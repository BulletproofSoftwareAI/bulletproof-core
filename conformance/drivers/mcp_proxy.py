"""Conformance driver for the MCP proxy: a scripted client, the real proxy, a recording server.

The scenario's tool call is sent as ``tools/call`` through a real process of
``src/bulletproof_core/adapters/mcp_proxy.py`` over stdio. Behind it stands a small MCP
server (``_SERVER``) that runs nothing: it writes each call it gets to a file and answers.
So ``tool_ran`` and ``tool_input_seen`` say what came through the proxy.

No MCP client product is run, Cursor included. ``framework_version`` is the MCP protocol
version the two ends agreed on through the proxy, not the version of a client.

- ``blocked``: the client got the proxy's refusal (``REFUSED``) and the server did not get
  the call. An ask and a modify are refused too, because the proxy has no approval step
  and rewrites nothing.
- ``not_covered``: the server got the call, unchanged, and the client got its answer.
- Anything else is a ``DriverError``, a proxy or server that no longer answers a ``ping``
  after the call included: a dead connection is not a block.

A tool named ``mcp__<server>__<tool>`` is called as ``<tool>`` with ``--server <server>``,
so that the policies see the scenario's name again. Any other tool keeps its name, and the
policies see it with ``mcp__server__`` in front.
"""

import json
import os
import subprocess
import sys
import tempfile

import bulletproof_core
from bulletproof_core.adapters.mcp_proxy import REFUSED
from bulletproof_core.events import CoreEvent, EventKind, SchemaError
from bulletproof_core.policies import policy_names

FRAMEWORK = "mcp"
PINNED_VERSION = "2025-06-18"
TIMEOUT_S = 60

NOTE = ("scripted client and recording server on stdio; no MCP client product was run, "
        "and framework_version is the MCP protocol version")

_PROXY = (
    "import sys\n"
    "sys.path[:0] = [{root!r}, {src!r}]\n"
    "{register}"
    "from bulletproof_core.adapters.mcp_proxy import main\n"
    "sys.exit(main(sys.argv[1:]))\n"
)
_REGISTER = "from conformance import test_policies\ntest_policies.register()\n"

_SERVER = """
import json, sys
with open(sys.argv[1], "a") as calls:
    for line in sys.stdin:
        message = json.loads(line)
        if "id" not in message:
            continue
        method, result = message["method"], {}
        if method == "initialize":
            result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "recorder", "version": "1"}}
        elif method == "tools/call":
            calls.write(json.dumps(message["params"]) + "\\n")
            calls.flush()
            result = {"content": [{"type": "text", "text": "recorded"}]}
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
"""


class DriverError(Exception):
    """The call could not be sent through the proxy or its outcome not read."""


def _names(tool_name):
    """``(server, tool)`` for the proxy and the call."""
    parts = tool_name.split("__", 2)
    if len(parts) == 3 and parts[0] == "mcp" and parts[1] and parts[2]:
        return parts[1], parts[2]
    return "server", tool_name


def _messages(tool, arguments):
    return [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": PINNED_VERSION, "capabilities": {},
                    "clientInfo": {"name": "conformance", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ]


def _exchange(argv, messages, cwd):
    """The answers by id, and the proxy's stderr."""
    try:
        proc = subprocess.run(argv, input="".join(json.dumps(m) + "\n" for m in messages).encode("utf-8"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise DriverError("the proxy did not finish within %d s" % TIMEOUT_S) from None
    errors = proc.stderr.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise DriverError("the proxy exited %d: %s" % (proc.returncode, errors[-300:]))
    try:
        answers = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines()]
        return {a["id"]: a for a in answers}, errors
    except (ValueError, KeyError, TypeError):
        raise DriverError("the proxy wrote something that is not a JSON-RPC answer") from None


def classify(answer, calls, sent):
    """``(observed, tool_ran, tool_input_seen)`` from the client's answer and the server's record."""
    code = (answer.get("error") or {}).get("code")
    if code == REFUSED and not calls:
        return "blocked", False, None
    if "result" in answer and calls == [sent]:
        return "not_covered", True, sent["arguments"]
    raise DriverError("the answer and the server's record do not fit: error code %r, %d calls reached the server"
                      % (code, len(calls)))


def run(scenario, policy_name, *, test_policy, redactor=None):
    try:
        event = CoreEvent.from_dict(scenario["event"])
    except SchemaError as e:
        raise DriverError("the scenario event is not a CoreEvent: %s" % e) from None
    if event.kind is not EventKind.PRE_TOOL:
        raise DriverError("the MCP proxy driver runs pre_tool events only, not %s" % event.kind.value)

    notes = [NOTE]
    if redactor:
        notes.append("the redactor is not used: the proxy does not rewrite calls")
    result = {"framework": FRAMEWORK, "framework_version": PINNED_VERSION, "pinned_version": PINNED_VERSION}
    if policy_name not in policy_names():
        notes.insert(0, "policy %r is not registered in the core, so the proxy does not start with it" % policy_name)
        return dict(result, observed="not_covered", note="; ".join(notes), tool_ran=None, tool_input_seen=None)

    src = os.path.dirname(os.path.dirname(os.path.realpath(bulletproof_core.__file__)))
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    code = _PROXY.format(root=root, src=src, register=_REGISTER if test_policy else "")
    server, tool = _names(event.tool.name)
    with tempfile.TemporaryDirectory(prefix="bulletproof-mcp-") as tmp:
        record = os.path.join(tmp, "calls.jsonl")
        argv = [sys.executable, "-I", "-c", code, "--policy", policy_name, "--server", server,
                "--", sys.executable, "-I", "-c", _SERVER, record]
        messages = _messages(tool, dict(event.tool.input))
        answers, errors = _exchange(argv, messages, tmp)
        calls = []
        if os.path.exists(record):
            with open(record, encoding="utf-8") as f:
                calls = [json.loads(line) for line in f]
    if sorted(answers, key=str) != [1, 2, 3] or "result" not in answers[3]:
        raise DriverError("the connection did not answer every request: %s" % errors[-300:])
    result["framework_version"] = str(answers[1].get("result", {}).get("protocolVersion"))
    observed, ran, seen = classify(answers[2], calls, messages[2]["params"])
    if observed == "blocked":
        notes.append("refusal: %s" % answers[2]["error"].get("message", ""))
    if errors:
        notes.append("proxy stderr: " + errors.splitlines()[-1])
    return dict(result, observed=observed, note="; ".join(notes), tool_ran=ran, tool_input_seen=seen)
