"""A small stdio MCP server for tests. It runs nothing: it logs each line it gets and answers.

Usage: ``python fake_mcp_server.py LOG``. ``tools/call`` answers with the tool's name,
``exit`` ends the server with status 7, ``big`` answers with 1 MiB of text, ``helper`` answers,
writes a last text without a line end, and ends while a process it started keeps stdout open.
``chatty`` answers and then goes on writing for 30 seconds, ``chatty_helper`` leaves that to a
process it started and ends. Any other request gets an empty result.
"""

import json
import subprocess
import sys
import time

TOOLS = [{"name": name, "inputSchema": {"type": "object"}} for name in ("run_command", "write_file", "add")]



def chatter():
    for _ in range(300):
        print("{}", flush=True)
        time.sleep(0.1)


def main(log_path):
    with open(log_path, "ab", buffering=0) as log:
        for line in sys.stdin.buffer:
            log.write(line)
            if not line.strip():
                continue
            message = json.loads(line)
            if isinstance(message, list) or "id" not in message:
                continue
            method = message.get("method")
            if method == "exit":
                return 7
            result = {}
            if method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = {"content": [{"type": "text", "text": "ran " + message["params"]["name"]}]}
            elif method == "big":
                result = {"text": "x" * (1 << 20)}
            answer = {"jsonrpc": "2.0", "id": message["id"], "result": result}
            # Spaces after the separators on purpose: the proxy must not re-encode answers.
            sys.stdout.write(json.dumps(answer, separators=(",  ", ":  ")) + "\n")
            sys.stdout.flush()
            if method == "chatty":
                chatter()
            if method == "chatty_helper":
                subprocess.Popen([sys.executable, __file__, "--chatter"], stderr=subprocess.DEVNULL)
                return 7
            if method == "helper":
                subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
                sys.stdout.write("last words")
                sys.stdout.flush()
                return 7
    return 0


if __name__ == "__main__":
    sys.exit(chatter() if sys.argv[1] == "--chatter" else main(sys.argv[1]))
