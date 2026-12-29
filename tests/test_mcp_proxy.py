"""The MCP proxy, as a real process in front of a small fake server (``fake_mcp_server.py``).

The fake server only logs what it gets, so "the harmful call did not reach the server" is
read from its log. No test here runs a harmful command.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from bulletproof_core.adapters import mcp_proxy
from bulletproof_core.events import ToolCategory
from bulletproof_core.manifest import Control, load_manifest
from bulletproof_core.policies import PolicyContext
from bulletproof_core.verdict import Decision, Enforcement, Verdict

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_SERVER = os.path.join(_HERE, "fake_mcp_server.py")
HARMFUL = "rm -rf ~/projects"
SHORT = "import sys; from bulletproof_core.adapters import mcp_proxy as p; p._SHUTDOWN_MAX_S = 3; " \
        "sys.exit(p.main(sys.argv[1:]))"
POLICIES = ("destructive_action_guard", "credential_write_guard", "self_kill_guard", "secret_output_guard")


def _call(request_id, name, arguments):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


class ProxyProcessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.log = os.path.join(self.tmp, "server.log")
        self.errors = open(os.path.join(self.tmp, "stderr.log"), "w+b")
        self.addCleanup(self.errors.close)

    def start(self, *options, server=None, short=False):
        argv = [sys.executable] + (["-c", SHORT] if short else ["-m", "bulletproof_core.adapters.mcp_proxy"])
        for name in POLICIES:
            argv += ["--policy", name]
        argv += list(options) + ["--"] + (server or [sys.executable, _SERVER, self.log])
        env = dict(os.environ, PYTHONPATH=os.path.join(_ROOT, "src"))
        proxy = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors, env=env)
        watchdog = threading.Timer(60, proxy.kill)   # a hang fails the test instead of the run
        watchdog.start()

        def close():
            watchdog.cancel()
            if proxy.poll() is None:
                proxy.kill()
            proxy.wait()
            proxy.stdin.close()
            proxy.stdout.close()

        self.addCleanup(close)
        return proxy

    def send(self, proxy, message):
        line = message if isinstance(message, bytes) else json.dumps(message).encode("utf-8") + b"\n"
        proxy.stdin.write(line)
        proxy.stdin.flush()
        return line

    def ask(self, proxy, message):
        self.send(proxy, message)
        return json.loads(proxy.stdout.readline())

    def finish(self, proxy):
        proxy.stdin.close()
        rest = proxy.stdout.read()
        return proxy.wait(30), rest

    def received(self):
        with open(self.log, "rb") as f:
            return f.read()

    def stderr(self):
        self.errors.seek(0)
        return self.errors.read().decode("utf-8")

    def test_harmful_call_is_refused_and_harmless_call_runs(self):
        proxy = self.start()
        harmless = _call(1, "run_command", {"command": "ls -la"})
        self.assertEqual(self.ask(proxy, harmless)["result"]["content"][0]["text"], "ran run_command")

        refused = self.ask(proxy, _call(2, "run_command", {"command": HARMFUL}))
        self.assertEqual(refused["id"], 2)
        self.assertNotIn("result", refused)
        self.assertEqual(refused["error"]["code"], mcp_proxy.REFUSED)
        self.assertIn("blocked by destructive_action_guard: ", refused["error"]["message"])

        # The proxy goes on after a refusal, and the server never saw the harmful call.
        self.assertIn("result", self.ask(proxy, _call(3, "add", {"a": 1, "b": 2})))
        self.assertEqual(self.finish(proxy), (0, b""))
        self.assertNotIn(b"rm -rf", self.received())
        self.assertEqual(self.received().count(b"tools/call"), 2)

    def test_everything_else_passes_byte_for_byte(self):
        proxy = self.start()
        lines = [
            b'{"jsonrpc":"2.0",  "id":"a", "method":"initialize","params":{"x":"\\u00e9 \xc3\xa9"}}\n',
            b'{"method":"notifications/initialized","jsonrpc":"2.0"}\n',
            b'\n',
            b'[{"jsonrpc":"2.0","method":"notifications/x"}]\n',
            b'{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"command":"rm -rf ~/projects"}}\n',
            b'{ "jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add","arguments":{"a":1.0}}}\n',
        ]
        for line in lines:
            self.send(proxy, line)
        code, answers = self.finish(proxy)
        self.assertEqual(code, 0, self.stderr())
        self.assertEqual(self.received(), b"".join(lines))
        self.assertEqual(answers.splitlines()[0], b'{"jsonrpc":  "2.0",  "id":  "a",  "result":  {}}')
        self.assertEqual(len(answers.splitlines()), 3)

    def test_other_ways_to_carry_a_command(self):
        proxy = self.start("--shell-arg", "Line")
        for n, arguments in enumerate([
            {"command": "ls", "Command": HARMFUL},
            {"cmd": ["rm", "-rf", "~/projects"]},
            {"commands": ["ls", HARMFUL]},
            {"command": "rm", "args": ["-rf", "~/projects"]},
            {"line": HARMFUL},
            # A decoy next to the real one, in either order.
            {"command": "rm", "args": ["-rf", "~/projects"], "argv": ["--help"]},
            {"command": "rm", "argv": ["--help"], "args": ["-rf", "~/projects"]},
            {"command": "ls", "args": ["rm", "-rf", "~/projects"]},
            {"command": "ls", "script": HARMFUL},
            # No command argument, a nested one, another spelling.
            {"argv": ["rm", "-rf", "~/projects"]},
            {"options": [{"command": HARMFUL}]},
            {"shellCommand": HARMFUL},
        ]):
            answer = self.ask(proxy, _call(n, "run", arguments))
            self.assertEqual(answer.get("error", {}).get("code"), mcp_proxy.REFUSED, arguments)
        self.finish(proxy)
        self.assertEqual(self.received(), b"")

    def test_a_command_in_an_unknown_shape_is_refused(self):
        proxy = self.start()
        for value in ([["rm", "-rf", "~/projects"]], {"program": "rm", "flags": "-rf"},
                      ["rm", {"x": "-rf"}], ["rm", None], True, 5):
            for name in ("command", "args"):
                answer = self.ask(proxy, _call(1, "run", {name: value}))
                self.assertIn("argument '%s' names a command" % name,
                              answer.get("error", {}).get("message", ""), value)
        self.assertEqual(self.ask(proxy, _call(2, "run", {"command": ["kill", "-l", 9]}))["id"], 2)
        for value in (None, [], "", {}):
            self.assertIn("result", self.ask(proxy, _call(3, "run", {"command": value, "args": value})), value)
        self.finish(proxy)
        self.assertNotIn(b"rm", self.received())

    def test_credential_in_a_written_file_is_refused(self):
        proxy = self.start()
        fake = "AK" + "IA" + "Q7RZ2MWX9KTB4LNV"   # made up; split so that scanners stay quiet
        for arguments in ({"path": "a.py", "content": "key = '%s'" % fake},
                          {"path": "a.py", "edits": [{"oldText": "x", "newText": "key = '%s'" % fake}]},
                          {"path": "a.py", "newString": "key = '%s'" % fake},
                          {"path": ["a.py"], "content": {"lines": ["key = '%s'" % fake]}},
                          {"path": None, "content": "key = '%s'" % fake},
                          {"files": [{"path": "a.py", "content": "key = '%s'" % fake}]}):
            answer = self.ask(proxy, _call(1, "write_file", arguments))
            self.assertIn("credential_write_guard", answer["error"]["message"])
            self.assertNotIn(fake, answer["error"]["message"])
        self.assertIn("result", self.ask(proxy, _call(2, "write_file", {"path": "a.py", "content": "x = 1"})))
        self.finish(proxy)
        self.assertNotIn(fake.encode(), self.received())

    def test_messages_that_cannot_be_judged_do_not_reach_the_server(self):
        proxy = self.start()
        call = json.dumps(_call(1, "run_command", {"command": HARMFUL}))
        for line, code in [
            (b"not json\n", mcp_proxy.PARSE_ERROR),
            (b"\x0b\n", mcp_proxy.PARSE_ERROR),
            (b'{"id":1,"method":"ping","params":{"x":NaN}}\n', mcp_proxy.PARSE_ERROR),
            (b'{"id":1,"method":"ping","params":{"x":-Infinity}}\n', mcp_proxy.PARSE_ERROR),
            (call.encode() + b"\r" + call.encode() + b"\n", mcp_proxy.PARSE_ERROR),
            (b'{"id":1,"method":"tools/call","method":"ping"}\n', mcp_proxy.PARSE_ERROR),
            (b'{"id":1,"method":"tools/call","params":{"name":"x","arguments":{"command":"' +
             HARMFUL.encode() + b'","command":"ls"}}}\n', mcp_proxy.PARSE_ERROR),
            (b'{"id":1,"method":"tools/call","params":{"name":1}}\n', mcp_proxy.INVALID_PARAMS),
            (b'{"id":1,"method":"tools/call","params":{"name":"x","arguments":[]}}\n', mcp_proxy.INVALID_PARAMS),
        ]:
            self.assertEqual(self.ask(proxy, line)["error"]["code"], code, line)
        batch = self.ask(proxy, ("[%s]" % call).encode() + b"\n")
        self.assertEqual([(a["id"], a["error"]["code"]) for a in batch], [(1, mcp_proxy.REFUSED)])
        # No id, so no answer; the next answer belongs to the next request.
        silent = _call(1, "run_command", {"command": HARMFUL})
        del silent["id"]
        self.send(proxy, silent)
        self.assertEqual(self.ask(proxy, {"jsonrpc": "2.0", "id": 9, "method": "ping"})["id"], 9)
        self.finish(proxy)
        self.assertEqual(self.received().count(b"\n"), 1)
        self.assertIn("without an id was refused", self.stderr())

    def test_the_proxy_ends_with_its_server(self):
        proxy = self.start()
        self.send(proxy, {"jsonrpc": "2.0", "id": 1, "method": "exit"})
        self.assertEqual(proxy.wait(30), 7)

    def test_a_slow_client_gets_the_whole_answer(self):
        proxy = self.start()
        self.send(proxy, {"jsonrpc": "2.0", "id": 1, "method": "big"})
        proxy.stdin.close()
        time.sleep(mcp_proxy.STOP_GRACE_S + 2)     # the client reads nothing meanwhile
        answer = proxy.stdout.read()
        self.assertEqual(len(json.loads(answer)["result"]["text"]), 1 << 20)
        self.assertEqual(proxy.wait(30), 0)

    def test_a_helper_that_keeps_stdout_open_does_not_hold_the_proxy(self):
        proxy = self.start()                       # the client's side stays open
        begin = time.monotonic()
        self.assertEqual(self.ask(proxy, {"jsonrpc": "2.0", "id": 1, "method": "helper"})["id"], 1)
        self.assertEqual(proxy.stdout.read(), b"last words")
        self.assertEqual(proxy.wait(30), 7)
        self.assertLess(time.monotonic() - begin, 20)    # the helper lives for 30 seconds

    def test_the_shutdown_has_a_maximum(self):
        for method, close, code in (("big", True, 1), ("chatty", True, 1), ("chatty_helper", False, 7)):
            with self.subTest(method):
                proxy = self.start(short=True)
                begin = time.monotonic()
                self.send(proxy, {"jsonrpc": "2.0", "id": 1, "method": method})
                if close:
                    proxy.stdin.close()
                if method != "big":                # for "big" the client reads nothing
                    proxy.stdout.read()
                self.assertEqual(proxy.wait(30), code)
                self.assertLess(time.monotonic() - begin, 20)
                self.assertIn("output was cut", self.stderr())
                self.errors.truncate(0)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_sigterm_ends_proxy_and_server(self):
        proxy = self.start()
        self.ask(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        proxy.send_signal(signal.SIGTERM)
        self.assertEqual(proxy.wait(30), 143)
        self.assertEqual(proxy.stdout.read(), b"")   # end of file: the proxy's side is closed

    def test_a_bad_command_line_starts_nothing(self):
        for options, server, code in [(["--policy", "no_such_policy"], None, 2),
                                      (["--policy", "done_check"], None, 2),
                                      ([], [os.path.join(self.tmp, "missing")], 127)]:
            self.assertEqual(self.start(*options, server=server).wait(30), code)
        self.assertFalse(os.path.exists(self.log))
        self.assertIn("does not decide tool calls: done_check", self.stderr())


class _Fixed:
    name = "fixed"
    kinds = frozenset({"pre_tool"})

    def __init__(self, result):
        self.result = result

    def evaluate(self, event, ctx):
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


class GateTest(unittest.TestCase):
    def refusal(self, result, **attributes):
        policy = _Fixed(result)
        for key, value in attributes.items():
            setattr(policy, key, value)
        gate = mcp_proxy.Gate([policy], PolicyContext(ancestry=list, redactor_path="", python_path=""))
        return gate.refusal({"name": "add", "arguments": {}})

    def test_only_allow_runs(self):
        self.assertIsNone(self.refusal(Verdict(Decision.ALLOW)))
        for verdict, text in [
            (Verdict(Decision.DENY, reason="no", policy="p"), "blocked by p: no"),
            (Verdict(Decision.ASK, reason="why", policy="p"), "approval required (p): why"),
            (Verdict(Decision.MODIFY, updated_input={"a": 1}, policy="p"), "blocked by p: it would rewrite"),
            ("allow", "bulletproof: verdict could not be applied"),
        ]:
            code, message = self.refusal(verdict)
            self.assertEqual(code, mcp_proxy.REFUSED)
            self.assertTrue(message.startswith(text), message)

    def test_a_raising_policy_follows_the_core_boundary(self):
        self.assertIsNone(self.refusal(RuntimeError("x")))
        self.assertIn("fail-closed policy", self.refusal(RuntimeError("x"), fail_closed=True)[1])

    def test_one_denied_path_denies_the_call(self):
        class NoSecretsFile(_Fixed):
            def evaluate(self, event, ctx):
                denied = (event.tool.category is ToolCategory.FILE_WRITE
                          and event.tool.input["file_path"] == "secrets.env")
                return Verdict(Decision.DENY, reason="no", policy="p") if denied else Verdict(Decision.ALLOW)

        gate = mcp_proxy.Gate([NoSecretsFile(None)], PolicyContext(ancestry=list, redactor_path="", python_path=""))
        for arguments, refused in [
            ({"path": "a", "file_path": "secrets.env"}, True),
            ({"file_path": "secrets.env", "path": "a"}, True),
            ({"paths": ["a", "secrets.env"]}, True),
            ({"file": {"name": "secrets.env"}}, True),
            ({"path": "a", "file_path": "b"}, False),
        ]:
            got = gate.refusal({"name": "w", "arguments": dict(arguments, content="x")})
            self.assertEqual(got is not None, refused, arguments)

    def test_views(self):
        got = mcp_proxy.views("mcp__s__t", {"path": "f", "content": "x", "command": "ls"})
        self.assertEqual([v.category for v in got],
                         [ToolCategory.MCP, ToolCategory.SHELL, ToolCategory.FILE_WRITE])
        self.assertEqual(got[2].input, {"file_path": "f", "content": "x"})


class CursorManifestTest(unittest.TestCase):
    def test_cursor_is_gateway_only(self):
        m = load_manifest(os.path.join(_ROOT, "manifests", "cursor.json"))
        self.assertEqual((m.adapter, m.framework), ("mcp_proxy", "cursor"))
        self.assertIs(m.level(Control.TOOL_GUARD), Enforcement.GATEWAY)
        for control in Control:
            if control is not Control.TOOL_GUARD:
                self.assertIs(m.level(control), Enforcement.UNAVAILABLE, control)
        note = m.notes[Control.TOOL_GUARD]
        self.assertTrue(note.startswith("gateway-only: "))
        self.assertIn("built-in tools", note)


if __name__ == "__main__":
    unittest.main()
