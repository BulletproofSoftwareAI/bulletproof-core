"""A scripted OpenAI Responses-API server: Codex's model, played from a script.

Used by ``bulletproof_core.adapters.codex_check`` (in process) and by the live
tests, through ``conformance/scripted_model/responses_server.py`` (as a
process)::

    python -I -m bulletproof_core.scripted_responses --script <steps.json>
        --marker <text> [--log <requests.jsonl>] [--lifetime <seconds>]

It speaks only the subset Codex 0.172.0 was seen to use
(``conformance/drivers/CODEX_PROBE.md``). Each ``POST .../responses`` takes the
next step of the script and answers with ``text/event-stream``:
``response.created``, one ``response.output_item.done`` per item, then
``response.completed``. Once the script runs out, every request is answered
with one assistant message, ``EXHAUSTED_TEXT``. Any other path is 404.

The script is a JSON list of steps. Each step is a list of items:

- ``{"type": "function_call", "name": str, "arguments": object | str, "call_id"?: str}``
- ``{"type": "custom_tool_call", "name": str, "input": str, "call_id"?: str}`` (a freeform
  tool, such as ``apply_patch``)
- ``{"type": "message", "text": str}``

Safety (Review Focus 4):

- It binds to ``127.0.0.1`` on a port the OS picks, and nothing else.
- Each connection has a ``REQUEST_TIMEOUT_S`` socket timeout, and a body
  over ``MAX_BODY_BYTES`` is refused.
- It shuts itself down after ``--lifetime`` seconds (default
  ``DEFAULT_LIFETIME_S``), even if its parent never stops it.
- ``--marker`` is only carried in argv, so ``pgrep -f <marker>`` can prove
  that no copy is left running.

The first line on stdout is ``{"port": int, "host": "127.0.0.1", "marker": str}``.
``--log`` appends one JSON object per request (method, path, headers other than
``Authorization``, and the JSON body). It exits 0 after its lifetime or on
SIGTERM, and 2 on a bad script.
"""

import argparse
import json
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
REQUEST_TIMEOUT_S = 10.0
DEFAULT_LIFETIME_S = 300.0
MAX_BODY_BYTES = 32 * 1024 * 1024
EXHAUSTED_TEXT = "script exhausted"

_USAGE = {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
          "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 2}


def validate_script(steps):
    """Return ``steps`` as a list of lists of item dicts, or raise ``ValueError``."""
    if not isinstance(steps, list):
        raise ValueError("the script must be a list of steps")
    for i, step in enumerate(steps):
        if not isinstance(step, list):
            raise ValueError("step %d must be a list of items" % i)
        for item in step:
            if not isinstance(item, dict):
                raise ValueError("step %d has an item that is not an object" % i)
            kind = item.get("type")
            if kind == "message":
                if not isinstance(item.get("text"), str):
                    raise ValueError("step %d: a message needs a text string" % i)
            elif kind == "function_call":
                if not isinstance(item.get("name"), str):
                    raise ValueError("step %d: a function_call needs a name" % i)
                if not isinstance(item.get("arguments", {}), (dict, str)):
                    raise ValueError("step %d: arguments must be an object or a string" % i)
            elif kind == "custom_tool_call":
                if not isinstance(item.get("name"), str) or not isinstance(item.get("input"), str):
                    raise ValueError("step %d: a custom_tool_call needs a name and an input string" % i)
            else:
                raise ValueError("step %d: unknown item type %r" % (i, kind))
    return [list(step) for step in steps]


def _item(spec, n, i):
    if spec["type"] == "message":
        return {"type": "message", "role": "assistant", "id": "msg_%d_%d" % (n, i),
                "content": [{"type": "output_text", "text": spec["text"], "annotations": []}]}
    if spec["type"] == "custom_tool_call":
        return {"type": "custom_tool_call", "id": "ctc_%d_%d" % (n, i), "name": spec["name"],
                "input": spec["input"], "call_id": spec.get("call_id", "call_%d_%d" % (n, i))}
    args = spec.get("arguments", {})
    if not isinstance(args, str):
        args = json.dumps(args)
    return {"type": "function_call", "id": "fc_%d_%d" % (n, i), "name": spec["name"],
            "arguments": args, "call_id": spec.get("call_id", "call_%d_%d" % (n, i))}


def _sse(event):
    return ("event: %s\ndata: %s\n\n" % (event["type"], json.dumps(event))).encode("utf-8")


class _Script:
    def __init__(self, steps, log_path):
        self._steps = list(steps)
        self._n = 0
        self._lock = threading.Lock()
        self._log_path = log_path

    def next_step(self):
        with self._lock:
            self._n += 1
            step = self._steps.pop(0) if self._steps else [{"type": "message", "text": EXHAUSTED_TEXT}]
            return self._n, step

    def log(self, record):
        if not self._log_path:
            return
        with self._lock:
            with open(self._log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_TIMEOUT_S

    def log_message(self, fmt, *args):
        pass

    def _empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        self.server.script.log({"method": "GET", "path": self.path})
        self._empty(404)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            self._empty(413)
            return
        raw = self.rfile.read(length) if length else b""
        if len(raw) != length:
            self.close_connection = True
            return
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            body = {"_unparsed_bytes": len(raw)}
        headers = {k: v for k, v in self.headers.items() if k.lower() != "authorization"}
        if not self.path.split("?", 1)[0].rstrip("/").endswith("/responses"):
            self.server.script.log({"method": "POST", "path": self.path, "headers": headers, "body": body})
            self._empty(404)
            return
        n, step = self.server.script.next_step()
        self.server.script.log({"method": "POST", "path": self.path, "n": n, "headers": headers, "body": body})
        rid = "resp_%d" % n
        chunks = [_sse({"type": "response.created", "response": {"id": rid}})]
        for i, spec in enumerate(step):
            chunks.append(_sse({"type": "response.output_item.done", "output_index": i, "item": _item(spec, n, i)}))
        chunks.append(_sse({"type": "response.completed", "response": {"id": rid, "usage": _USAGE}}))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"".join(chunks))
        self.wfile.flush()
        self.close_connection = True


def make_server(steps, log_path=None, request_timeout=REQUEST_TIMEOUT_S):
    """A server bound to ``127.0.0.1`` on an OS-picked port, not yet serving."""
    handler = type("Handler", (_Handler,), {"timeout": request_timeout})
    srv = ThreadingHTTPServer((HOST, 0), handler)
    srv.daemon_threads = True
    srv.script = _Script(steps, log_path)
    return srv


def main(argv=None):
    p = argparse.ArgumentParser(prog="responses_server", description="Scripted Responses-API server, 127.0.0.1 only.")
    p.add_argument("--script", required=True, help="JSON list of steps")
    p.add_argument("--marker", required=True, help="text carried in argv for pgrep")
    p.add_argument("--log", help="append one JSON line per request here")
    p.add_argument("--lifetime", type=float, default=DEFAULT_LIFETIME_S, help="seconds before it exits")
    args = p.parse_args(argv)
    try:
        with open(args.script, "rb") as f:
            steps = validate_script(json.loads(f.read().decode("utf-8")))
    except (OSError, ValueError) as e:
        sys.stderr.write("responses_server: bad script: %s\n" % e)
        return 2
    srv = make_server(steps, args.log)
    stopper = threading.Timer(max(args.lifetime, 0.0), srv.shutdown)
    stopper.daemon = True
    signal.signal(signal.SIGTERM, lambda signum, frame: threading.Thread(target=srv.shutdown, daemon=True).start())
    try:
        sys.stdout.write(json.dumps({"port": srv.server_address[1], "host": HOST, "marker": args.marker}) + "\n")
        sys.stdout.flush()
        stopper.start()
        srv.serve_forever()
    finally:
        stopper.cancel()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
