"""The optional daemon: one chain and shared approvals for several worker processes.

Real processes where the point is about processes (two workers, a killed daemon, a second
daemon); a ``Daemon`` served by a thread of this process elsewhere. No framework is
imported: the adapters run against small fakes.
"""

import asyncio
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from bulletproof_core import audit, daemon, daemon_client, policies
from bulletproof_core.adapters import langgraph as lg
from bulletproof_core.adapters import openai_agents as oa
from bulletproof_core.events import (CoreEvent, EventKind, Person, SchemaError, ToolCategory, ToolRecord,
                                     ToolRef, to_events_v1)
from bulletproof_core.verdict import ALLOW, Decision, Verdict
from tests.test_openai_agents_adapter import Agent, FunctionTool, _Data, _fake_sdk

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
_ENV = dict(os.environ, PYTHONPATH=_SRC)

GUARD = "destructive_action_guard"
GATE = "approval_gate"
COLLISION = "session_collision_guard"
SEND = "mcp__claude_ai_Gmail__send_message"
KEY = "test-approver-key"
TS = "2026-01-01T00:00:00.000000Z"
KEY_HASH = hashlib.sha256(KEY.encode()).hexdigest()

# One worker: several threads, each deciding through the OpenAI Agents SDK adapter.
_WORKER = '''
import json, sys, threading, types
from bulletproof_core.adapters import openai_agents as oa
from bulletproof_core.adapters.claude_code_hook import ancestry
from bulletproof_core.daemon_client import DaemonClient
path, name, threads, events = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
client = DaemonClient(path, ["destructive_action_guard"], ancestry)
seen = []
def run(t):
    for i in range(events):
        command = "rm -rf /" if i % 10 == 0 else "echo %d" % i
        context = types.SimpleNamespace(tool_name="shell", tool_arguments=json.dumps({"command": command}),
                                        tool_call_id="%s-%d-%d" % (name, t, i), run_config=None)
        seen.append((command[:2], oa.decide_tool_call(context, None, {"shell": "shell"}, None, client)[0]))
print("ready", flush=True)
sys.stdin.readline()
pool = [threading.Thread(target=run, args=(t,)) for t in range(threads)]
[t.start() for t in pool]
[t.join() for t in pool]
print(json.dumps(sorted([kind, behavior, seen.count((kind, behavior))] for kind, behavior in set(seen))))
'''

# The same without a single writer: read the last row, then seal and append after it.
_NAIVE = '''
import json, sys
from bulletproof_core import audit
from bulletproof_core.decide import decide
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import get_policy
path = sys.argv[1]
event = CoreEvent(EventKind.PRE_TOOL, "s", "test", "1", tool=ToolRef("shell", ToolCategory.SHELL, {"command": "ls"}))
outcome = decide(event, [get_policy("destructive_action_guard")])
for _ in range(5):
    with open(path, "rb") as handle:
        rows = handle.read().splitlines()
    last = json.loads(rows[-1]) if rows else None
    print("read", flush=True)
    sys.stdin.readline()
    with open(path, "ab") as handle:
        handle.write(audit.canonical(audit.seal(audit.decision_record(event, outcome), last)) + b"\\n")
    print("wrote", flush=True)
    sys.stdin.readline()
'''


def _event(name="shell", tool_input=None, category=ToolCategory.SHELL, session="s1", **fields):
    return CoreEvent(EventKind.PRE_TOOL, session, "test", "1",
                     tool=ToolRef(name, category, {"command": "ls"} if tool_input is None else tool_input), **fields)


def _send(text="hello", name=SEND, session="s1", **more):
    return _event(name, dict({"to": "a@example.com", "body": text}, **more), ToolCategory.MCP, session)


class _Probe:
    """A policy that calls ``act(event, ctx)``."""

    kinds = frozenset({EventKind.PRE_TOOL, EventKind.STOP})

    def __init__(self, name, act):
        self.name = name
        self.act = act

    def evaluate(self, event, ctx):
        return self.act(event, ctx)


class _Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="bp")
        self.addCleanup(folder.cleanup)
        self.dir = os.path.realpath(folder.name)
        self.store = os.path.join(self.dir, "store")
        self.path = os.path.join(self.store, "daemon.sock")
        self.chain = os.path.join(self.store, "chain.jsonl")
        # The daemon's own lines go to stderr; keep the test output readable.
        patcher = mock.patch.object(daemon, "_note")
        self.note = patcher.start()
        self.addCleanup(patcher.stop)
        quick = mock.patch.object(daemon, "POLL_S", 0.05)
        quick.start()
        self.addCleanup(quick.stop)

    def register(self, name, act):
        policies.register(name, _Probe(name, act))
        self.addCleanup(policies.unregister, name)

    def start(self, *names, **options):
        """A daemon served by a thread; returns it and a function that stops it."""
        served = daemon.Daemon(self.store, names or (GUARD,), **options)
        thread = threading.Thread(target=served.serve)
        thread.start()

        def stop():
            served.stop()
            thread.join(10)
            self.assertFalse(thread.is_alive())

        self.addCleanup(stop)
        return served, stop

    def spawn(self, *names):
        """A daemon process, once it listens."""
        command = [sys.executable, "-m", "bulletproof_core.daemon", "serve", "--store", self.store]
        for name in names or (GUARD,):
            command += ["--policy", name]
        proc = subprocess.Popen(command, env=_ENV, stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        said = []
        for line in proc.stderr:
            said.append(line)
            if "listening on" in line:
                return proc, "".join(said)
        self.fail("the daemon did not start: %s" % "".join(said))

    def client(self, *names, **options):
        return daemon_client.DaemonClient(self.path, names or (GUARD,), lambda: [(1, "init")], **options)

    def rows(self):
        with open(self.chain, "rb") as handle:
            return [json.loads(line) for line in handle.read().splitlines()]

    def verify(self):
        return subprocess.run([sys.executable, "-m", "bulletproof_core.daemon", "verify", "--store", self.store],
                              env=_ENV, capture_output=True, text=True)

    def assertRefused(self, outcome, text):
        self.assertIsNone(outcome.verdict)
        self.assertIn(text, outcome.refused)
        self.assertTrue(outcome.notes)


class OneChainTest(_Case):
    def _workers(self, source, *arguments):
        procs = []
        for name in ("a", "b"):
            proc = subprocess.Popen([sys.executable, "-c", source] + [a.format(name=name) for a in arguments],
                                    env=_ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.addCleanup(proc.stdout.close)
            self.addCleanup(proc.stdin.close)
            self.addCleanup(proc.wait)
            self.addCleanup(proc.kill)
            procs.append(proc)
        return procs

    @staticmethod
    def _go(procs):
        for proc in procs:
            proc.stdin.write("\n")
            proc.stdin.flush()

    def test_two_worker_processes_make_one_gap_free_chain(self):
        self.spawn()
        procs = self._workers(_WORKER, self.path, "{name}", "4", "50")
        for proc in procs:
            self.assertEqual(proc.stdout.readline(), "ready\n")
        self._go(procs)
        for proc in procs:
            self.assertEqual(json.loads(proc.stdout.readline()),
                             [["ec", "allow", 180], ["rm", "reject_content", 20]])
        rows = self.rows()
        self.assertEqual([row["seq"] for row in rows], list(range(1, 401)))
        self.assertEqual(audit.verify(rows), [])
        self.assertEqual(len({row["tool_use_id"] for row in rows}), 400)
        order = [row["tool_use_id"][0] for row in rows]
        self.assertGreater(sum(x != y for x, y in zip(order, order[1:])), 1, "the workers did not overlap")
        done = self.verify()
        self.assertEqual((done.returncode, done.stdout[:12]), (0, "ok: 400 rows"))

    def test_without_a_single_writer_the_same_append_forks_the_chain(self):
        """Why a daemon: both processes read the same last row before either appends."""
        path = os.path.join(self.dir, "naive.jsonl")
        open(path, "w").close()
        procs = self._workers(_NAIVE, path)
        for _ in range(5):
            for step in ("read\n", "wrote\n"):
                for proc in procs:
                    self.assertEqual(proc.stdout.readline(), step)
                self._go(procs)
        with open(path, "rb") as handle:
            rows = [json.loads(line) for line in handle]
        self.assertEqual([row["seq"] for row in rows], [1, 1, 2, 2, 3, 3, 4, 4, 5, 5])
        self.assertTrue(audit.verify(rows))

    def test_a_restart_continues_the_chain(self):
        for expected in (1, 2):
            proc, _ = self.spawn()
            self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(10), 0)
            self.assertEqual(len(self.rows()), expected)
            self.assertFalse(os.path.exists(self.path))
        self.assertEqual(audit.verify(self.rows()), [])

    def test_a_killed_daemon_leaves_every_answered_call_in_the_chain(self):
        proc, _ = self.spawn()
        answers, refusals = [], []

        def work():
            while not refusals:
                try:
                    answers.append(daemon_client.call(self.path, {
                        "op": "decide", "event": to_events_v1(_event(), "test", TS),
                        "policies": [GUARD], "ancestry": []})["audit"]["hash"])
                except Exception as exc:
                    refusals.append(exc)

        pool = [threading.Thread(target=work) for _ in range(4)]
        for thread in pool:
            thread.start()
        while len(answers) < 40 and not refusals:
            time.sleep(0.01)
        proc.kill()                     # in the middle of the load
        proc.wait()
        for thread in pool:
            thread.join(10)
        self.assertGreaterEqual(len(answers), 40)
        self.assertRefused(self.client().decide(_event()), "daemon is not reachable (ConnectionRefusedError)")
        self.assertTrue(os.path.exists(self.path))      # the stale socket the next one replaces
        self.spawn()
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
        rows = self.rows()
        self.assertEqual(audit.verify(rows), [])
        self.assertLessEqual(set(answers), {row["hash"] for row in rows})
        self.assertGreater(len(rows), len(answers))


class RecordTest(_Case):
    def test_the_record_and_the_answer(self):
        self.start()
        answer = daemon_client.call(self.path, {
            "op": "decide", "event": to_events_v1(_event(tool_input={"command": "rm -rf /"}, person=Person("alice")),
                                                  "test", TS),
            "policies": [GUARD], "ancestry": None})
        row, = self.rows()
        self.assertEqual(answer["audit"], {k: row[k] for k in ("chain", "seq", "hash")})
        self.assertEqual(answer["verdict"]["decision"], "deny")
        self.assertEqual(row["outcome"], "deny")
        self.assertEqual(row["attrs"]["policies"], [GUARD])
        self.assertNotIn("rm -rf", json.dumps(row))

    def test_the_outcome_is_the_one_the_worker_would_have_reached(self):
        from bulletproof_core.decide import decide

        self.start()
        ctx = policies.PolicyContext(ancestry=lambda: [(1, "init")], redactor_path="", python_path=sys.executable)
        for event in (_event(), _event(tool_input={"command": "rm -rf /"}, person=Person("alice"))):
            here = decide(event, [policies.get_policy(GUARD)], ctx)
            there = self.client().decide(event)
            self.assertEqual((there.verdict, there.refused, there.notes, there.person),
                             (here.verdict, here.refused, here.notes, here.person))

    def test_a_policy_the_daemon_does_not_run_refuses_and_is_recorded(self):
        self.start()
        self.assertRefused(self.client(GUARD, "self_kill_guard").decide(_event()),
                           "daemon does not run policy 'self_kill_guard'")
        self.assertEqual(self.rows()[0]["outcome"], "refused")

    def test_the_policies_see_the_workers_process_chain_and_the_shared_state_directory(self):
        seen = []
        self.register("_probe", lambda event, ctx: seen.append((ctx.ancestry(), ctx.state_dir, ctx.env)) or ALLOW)
        self.start("_probe")
        self.client("_probe").decide(_event())
        self.assertEqual(seen, [([(1, "init")], os.path.join(self.store, "state"), None)])

    def test_a_policy_that_raises_passes_unless_it_declares_fail_closed(self):
        def act(event, ctx):
            raise RuntimeError("x")

        self.register("_probe", act)
        self.start("_probe")
        self.assertIs(self.client("_probe").decide(_event()).verdict.decision, Decision.ALLOW)
        policies.get_policy("_probe").fail_closed = True
        self.assertIsNotNone(self.client("_probe").decide(_event()).refused)

    def test_a_person_the_caller_calls_verified_is_not_accepted(self):
        self.start()
        envelope = to_events_v1(_event(person=Person("alice")), "test", TS)
        envelope["payload"]["person"]["assurance"] = "verified"
        with self.assertRaisesRegex(daemon_client.DaemonRefused, "verified"):
            daemon_client.call(self.path, {"op": "decide", "event": envelope, "policies": [GUARD],
                                           "ancestry": None})
        self.assertEqual(self.rows(), [])

    def test_two_workers_share_session_state(self):
        self.start(COLLISION, env={"SESSION_COLLISION_ENFORCE": "1"})
        path = os.path.join(self.dir, "file.txt")
        decisions = [self.client(COLLISION).decide(
            _event("Write", {"file_path": path, "content": "x"}, ToolCategory.FILE_WRITE, session)).verdict.decision
            for session in ("s1", "s1", "s2")]
        self.assertEqual(decisions[:2], [Decision.ALLOW, Decision.ALLOW])
        self.assertIsNot(decisions[2], Decision.ALLOW)


    def _write(self, session, *more):
        path = os.path.join(self.dir, "file.txt")
        return self.client(COLLISION, *more).decide(
            _event("Write", {"file_path": path, "content": "x"}, ToolCategory.FILE_WRITE, session))

    def test_two_sessions_at_the_same_moment_do_not_both_pass_the_collision_check(self):
        from bulletproof_core.policies import session_collision_guard as guard

        self.start(COLLISION, env={"SESSION_COLLISION_ENFORCE": "1"})
        scan = guard._recent_other_writer

        def slow(*arguments):       # room for the other call between the look and the note
            found = scan(*arguments)
            time.sleep(0.3)
            return found

        outcomes = []
        with mock.patch.object(guard, "_recent_other_writer", slow):
            pool = [threading.Thread(target=lambda s=s: outcomes.append(self._write(s))) for s in ("s1", "s2")]
            for thread in pool:
                thread.start()
            for thread in pool:
                thread.join(10)
        self.assertEqual(sum(o.verdict.decision is Decision.ALLOW for o in outcomes), 1, outcomes)

    def test_a_policy_that_hangs_makes_calls_with_shared_state_refuse_and_no_others(self):
        entered, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        self.register("_probe", lambda event, ctx: (entered.set(), gate.wait(20), ALLOW)[2])
        self.start(COLLISION, "_probe", GUARD)
        hung = threading.Thread(target=self._write, args=("s1", "_probe"))
        hung.start()
        self.assertTrue(entered.wait(10))
        with mock.patch.object(daemon, "TURN_S", 0.2):
            started = time.monotonic()
            self.assertRefused(self._write("s1"), "did not finish in time")
            self.assertLess(time.monotonic() - started, 8)
        self.assertEqual(self.rows()[-1]["outcome"], "refused")
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
        gate.set()
        hung.join(10)
        self.assertIs(self._write("s1").verdict.decision, Decision.ALLOW)


class ApprovalTest(_Case):
    def setUp(self):
        super().setUp()
        self.now = 0.0                  # added to the real time
        self.served, self.stop = self.gate()

    def gate(self):
        return self.start(GATE, approver_key_sha256=KEY_HASH, clock=lambda: time.time() + self.now)

    def ask(self, op, key=KEY, **fields):
        return daemon_client.call(self.path, dict(fields, op=op, key=key))

    def approve(self, uses=1):
        request, = self.ask("requests")["requests"]
        return self.ask("approve", content_sha256=request["content_sha256"], tool=request["tool"], uses=uses,
                        session=request["session"], person="alice")["audit"]["seq"]

    def decide(self, event=None):
        return self.client(GATE).decide(event or _send())

    def assertDecisions(self, outcomes, allowed):
        self.assertEqual(sum(o.verdict is not None and o.verdict.decision is Decision.ALLOW for o in outcomes),
                         allowed, outcomes)

    def test_one_approval_is_seen_by_every_worker_and_used_once(self):
        first = self.decide()
        self.assertIs(first.verdict.decision, Decision.DENY)
        seq = self.approve()
        self.assertDecisions([self.decide(), self.decide()], 1)
        used = [row for row in self.rows() if "approval_seq" in row["attrs"]]
        self.assertEqual([(row["outcome"], row["attrs"]["approval_seq"]) for row in used], [("allow", seq)])
        self.assertEqual(audit.verify(self.rows()), [])

    def test_two_processes_racing_for_one_approval(self):
        self.decide()
        self.approve()
        source = ("import json,sys\nfrom bulletproof_core.events import *\nfrom bulletproof_core.daemon_client import *\n"
                  "e=CoreEvent.from_dict(json.loads(sys.argv[2]))\nc=DaemonClient(sys.argv[1],['approval_gate'],list)\n"
                  "print('ready',flush=True)\nsys.stdin.readline()\n"
                  "print(sum(o.verdict is not None and o.verdict.decision.value=='allow'"
                  " for o in [c.decide(e) for _ in range(10)]))")
        procs = [subprocess.Popen([sys.executable, "-c", source, self.path, json.dumps(_send().to_dict())], env=_ENV,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(2)]
        for proc in procs:
            self.assertEqual(proc.stdout.readline(), "ready\n")
        for proc in procs:
            proc.stdin.write("\n")
            proc.stdin.flush()
        self.assertEqual(sum(int(proc.communicate(timeout=30)[0]) for proc in procs), 1)

    def test_calls_that_found_the_same_approval_get_it_once(self):
        """Every call has passed the gate's check before the first one is recorded."""
        self.decide()
        self.approve()
        barrier = threading.Barrier(4)
        commit = self.served._commit

        def wait_then_commit(*arguments):
            barrier.wait(10)
            return commit(*arguments)

        outcomes = []
        with mock.patch.object(self.served, "_commit", wait_then_commit):
            pool = [threading.Thread(target=lambda: outcomes.append(self.decide())) for _ in range(4)]
            for thread in pool:
                thread.start()
            for thread in pool:
                thread.join(10)
        self.assertDecisions(outcomes, 1)
        self.assertEqual(sum(o.refused is not None and "has been used" in o.refused for o in outcomes), 3)

    def test_an_approval_for_several_uses(self):
        self.decide()
        self.approve(uses=3)
        self.assertDecisions([self.decide() for _ in range(5)], 3)

    def test_it_covers_only_that_content_and_that_tool(self):
        self.decide()
        self.approve()
        self.assertDecisions([self.decide(_send("other")), self.decide(_send(name="mcp__claude_ai_Gmail__reply"))], 0)
        self.assertDecisions([self.decide()], 1)

    def test_an_approval_belongs_to_the_session_that_asked(self):
        for session, other in (("s1", "s2"), ("", "s1"), ("s1", "")):
            with self.subTest(session=session, other=other):
                self.decide(_send(session=session))
                self.approve()
                self.assertDecisions([self.decide(_send(session=other))], 0)
                self.stop()
                _, self.stop = self.gate()      # and a restart finds the same session
                self.assertDecisions([self.decide(_send(session=other))], 0)
                self.assertDecisions([self.decide(_send(session=session)) for _ in range(2)], 1)
                self.stop()
                _, self.stop = self.gate()      # without the requests that wait

    def test_a_session_named_like_the_short_form_of_another_has_its_own_approval(self):
        """The chain shortens a long session id, and the short form is itself a valid id."""
        whole = "a" * 257
        short = audit._text(whole)
        for session in (whole, short):
            self.decide(_send(session=session))
        waiting = self.ask("requests")["requests"]
        self.assertEqual([item["session"] for item in waiting], [whole, short])
        done = subprocess.run([sys.executable, "-m", "bulletproof_core.daemon", "approve", "--socket", self.path,
                               waiting[0]["content_sha256"], "--session", whole, "--person", "alice"],
                              env=_ENV, input=KEY + "\n", capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertDecisions([self.decide(_send(session=short))], 0)
        self.stop()
        _, self.stop = self.gate()
        self.assertDecisions([self.decide(_send(session=short))], 0)
        self.assertDecisions([self.decide(_send(session=whole)) for _ in range(2)], 1)

    def test_the_operator_can_name_the_session(self):
        def approve(*options):
            return subprocess.run([sys.executable, "-m", "bulletproof_core.daemon", "approve", "--socket", self.path,
                                   digest, "--person", "alice"] + list(options), env=_ENV, input=KEY + "\n",
                                  capture_output=True, text=True)

        for session in ("s1", "s2", ""):
            self.decide(_send(session=session))
        waiting = self.ask("requests")["requests"]
        self.assertEqual([item["session"] for item in waiting], ["s1", "s2", None])
        digest = waiting[0]["content_sha256"]
        self.assertIn("name one with --tool or --session", approve().stderr)
        for option, session in (("s2", "s2"), ("", "")):
            self.assertEqual(approve("--session", option).returncode, 0)
            self.assertDecisions([self.decide(_send(session=session))], 1)
        self.assertDecisions([self.decide()], 0)

    def test_a_restart_keeps_an_unused_approval_and_not_a_used_one(self):
        self.decide()
        self.approve(uses=2)
        self.assertDecisions([self.decide()], 1)
        self.stop()
        _, stop = self.gate()
        self.assertDecisions([self.decide(), self.decide()], 1)
        stop()
        self.gate()
        self.assertDecisions([self.decide()], 0)
        self.assertEqual(audit.verify(self.rows()), [])

    def test_an_approval_expires(self):
        self.decide()
        self.approve()
        self.now = daemon.APPROVAL_TTL_S + 5
        self.assertDecisions([self.decide()], 0)

    def test_only_the_key_lists_and_approves(self):
        self.decide()
        digest = self.ask("requests")["requests"][0]["content_sha256"]
        for key in (None, "", "wrong", KEY_HASH):
            for op in ("requests", "approve"):
                with self.subTest(key=key, op=op), self.assertRaisesRegex(daemon_client.DaemonRefused, "key is wrong"):
                    self.ask(op, key=key, content_sha256=digest, tool=SEND, uses=1)
        self.assertDecisions([self.decide()], 0)

    def test_what_cannot_be_approved(self):
        self.decide()
        digest = self.ask("requests")["requests"][0]["content_sha256"]
        for fields in ({"content_sha256": "0" * 64}, {"tool": "other"}, {"uses": 0}, {"uses": True}, {"uses": 101},
                       {"session": "s2"}, {"session": 1}, {"tool": None}, {"person": "not an id!"}):
            with self.subTest(fields=fields), self.assertRaises(daemon_client.DaemonRefused):
                self.ask("approve", **dict({"content_sha256": digest, "tool": SEND, "session": "s1", "uses": 1}, **fields))
        self.assertDecisions([self.decide()], 0)

    def test_a_relative_file_is_refused_and_not_offered(self):
        path = os.path.join(self.dir, "notes.txt")
        with open(path, "w") as handle:
            handle.write("readable from the daemon's directory")
        outcome = self.decide(_send(file_path=os.path.relpath(path)))
        self.assertIs(outcome.verdict.decision, Decision.DENY)
        self.assertIn("relative path", outcome.verdict.reason)
        self.assertEqual(self.ask("requests")["requests"], [])

    def test_a_file_changed_after_the_approval_is_not_covered(self):
        path = os.path.join(self.dir, "report.txt")
        for text, allowed in (("one", 0), ("two", 0), ("one", 1)):
            with open(path, "w") as handle:
                handle.write(text)
            self.assertDecisions([self.decide(_send(file_path=path))], allowed)
            if not self.rows()[1:]:
                self.approve()

    def test_an_approval_is_not_used_by_a_call_another_policy_stops(self):
        self.stop()
        act = {"now": Verdict(Decision.DENY, reason="no", policy="_probe")}
        self.register("_probe", lambda event, ctx: act["now"])
        self.start(GATE, "_probe", approver_key_sha256=KEY_HASH)
        both = self.client(GATE, "_probe")
        both.decide(_send())
        self.approve()
        self.assertDecisions([both.decide(_send())], 0)
        act["now"] = Verdict(Decision.MODIFY, updated_input={"to": "b@example.com"}, policy="_probe")
        self.assertRefused(both.decide(_send()), "would change the content that was approved")
        act["now"] = ALLOW
        self.assertDecisions([both.decide(_send()), both.decide(_send())], 1)

    def test_a_send_that_is_only_observed_needs_an_approval_when_the_operator_says_so(self):
        send = _send(name="mcp__mail__send_message")
        self.assertDecisions([self.decide(send)], 1)
        self.stop()
        self.start(GATE, approver_key_sha256=KEY_HASH, env={"CLAUDE_DATA_CLASSIFICATION_GATE": "1"})
        self.assertDecisions([self.decide(send)], 0)
        self.approve()
        self.assertDecisions([self.decide(send), self.decide(send)], 1)

    def test_waiting_requests_are_bounded(self):
        with mock.patch.object(daemon, "MAX_PENDING", 2):
            for text in ("a", "b", "c"):
                self.decide(_send(text))
        self.assertEqual(len(self.ask("requests")["requests"]), 2)

    def test_without_a_key_nothing_can_be_approved(self):
        self.stop()
        self.start(GATE)
        self.assertDecisions([self.decide()], 0)
        with self.assertRaisesRegex(daemon_client.DaemonRefused, "no approver key"):
            self.ask("requests")

    def test_the_commands(self):
        def run(*arguments, key=KEY):
            return subprocess.run([sys.executable, "-m", "bulletproof_core.daemon"] + list(arguments), env=_ENV,
                                  input=key + "\n", capture_output=True, text=True)

        self.decide(_send("esc \x1b[2J"))
        listed = run("requests", "--socket", self.path)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertNotIn("\x1b", listed.stdout)
        digest = json.loads(listed.stdout)["content_sha256"]
        wrong = run("approve", "--socket", self.path, digest, key="wrong")
        self.assertEqual(wrong.returncode, 2)
        self.assertIn("key is wrong", wrong.stderr)
        done = run("approve", "--socket", self.path, digest, "--person", "alice")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertDecisions([self.decide(_send("esc \x1b[2J"))], 1)
        key, option = run("new-key").stdout.splitlines()
        self.assertEqual(option.split()[1], hashlib.sha256(key.split()[-1].encode()).hexdigest())


class FailureTest(_Case):
    def raw(self, data, close=False):
        """What the daemon answers to these bytes, or None when it only closes."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(self.path)
            sock.sendall(data)
            if close:
                sock.shutdown(socket.SHUT_WR)
            try:
                return daemon_client.recv_frame(sock, time.monotonic() + 10)
            except daemon_client.ProtocolError:
                return None

    def fake(self, reply):
        """A listener that answers each request with the bytes ``reply``."""
        os.makedirs(self.store, mode=0o700)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(self.path)
        listener.listen(5)

        def run():
            conn = listener.accept()[0]
            daemon_client.recv_frame(conn, time.monotonic() + 10)
            conn.sendall(reply)
            conn.close()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)

    def test_no_daemon(self):
        self.assertRefused(self.client().decide(_event()), "daemon is not reachable (FileNotFoundError)")

    def test_the_daemon_dies_before_it_answers(self):
        self.fake(b"")
        self.assertRefused(self.client().decide(_event()), "daemon gave no usable answer (ProtocolError)")

    def test_answers_that_are_not_an_outcome_refuse(self):
        receipt = {"chain": "core", "seq": 1, "hash": "a" * 64}
        good = {"v": 1, "verdict": ALLOW.to_dict(), "refused": None, "notes": [], "audit": receipt}
        self.assertIsNotNone(daemon_client._outcome(good, _event()).verdict)
        change = Verdict(Decision.MODIFY, updated_input={"command": "ls"}).to_dict()
        self.assertIsNotNone(daemon_client._outcome(dict(good, verdict=change), _event()).verdict)
        for bad in (None, {}, "x", dict(receipt, chain=None), dict(receipt, chain=""), dict(receipt, chain=1),
                    dict(receipt, chain="\ud800"),
                    dict(receipt, seq=2 ** 53), dict(receipt, seq=0), dict(receipt, seq=True), dict(receipt, seq="1"),
                    dict(receipt, hash=None), dict(receipt, hash="a" * 63), dict(receipt, hash="A" * 64)):
            for verdict in (good["verdict"], change):
                with self.subTest(audit=bad), self.assertRaisesRegex(SchemaError, "recorded row"):
                    daemon_client._outcome(dict(good, verdict=verdict, audit=bad), _event())
        deny = Verdict(Decision.DENY, reason="no").to_dict()    # a refusal needs no receipt
        self.assertIs(daemon_client._outcome(dict(good, verdict=deny, audit=None), _event()).verdict.decision,
                      Decision.DENY)
        for change in ({"verdict": None}, {"refused": "x"}, {"verdict": "allow"}, {"notes": None}, {"notes": [1]},
                       {"verdict": None, "refused": ""}, {"verdict": None, "refused": 0},
                       {"verdict": {"decision": "yes"}}, {"verdict": True}):
            with self.subTest(change=change), self.assertRaises(Exception):
                daemon_client._outcome(dict(good, **change), _event())
        self.fake(struct.pack(">I", 8) + b'{"v": 2}')
        self.assertRefused(self.client().decide(_event()), "ProtocolError")

    def test_a_daemon_that_does_not_answer_in_time(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        self.register("_probe", lambda event, ctx: gate.wait(10) and ALLOW or ALLOW)
        self.start("_probe")
        started = time.monotonic()
        self.assertRefused(self.client("_probe", timeout=0.3).decide(_event()), "daemon gave no usable answer")
        self.assertLess(time.monotonic() - started, 5)
        gate.set()

    def test_requests_that_are_too_large_or_malformed(self):
        self.start()
        frame = lambda value: struct.pack(">I", len(value)) + value  # noqa: E731
        event = to_events_v1(_event(), "test", TS)
        good = {"v": 1, "op": "decide", "event": event, "policies": [GUARD], "ancestry": None}
        bad = [struct.pack(">I", daemon_client.MAX_FRAME + 1), frame(b"{"), frame(b"\xff"), frame(b"[" * 200000),
               frame(b"[]"), frame(b"{}")]
        bad += [frame(json.dumps(dict(good, **change)).encode()) for change in (
            {"v": 2}, {"op": "x"}, {"op": ["decide"]}, {"event": None}, {"event": dict(event, category="x")},
            {"event": dict(event, payload={})}, {"event": {k: event[k] for k in ("category", "payload")}},
            {"event": dict(event, more=1)}, {"event": dict(event, type="stop")}, {"event": dict(event, type=None)},
            {"event": dict(event, source="")}, {"event": dict(event, source=1)}, {"event": dict(event, timestamp="t")},
            {"event": dict(event, timestamp="2026-1-1T1:2:3.4Z")}, {"event": dict(event, timestamp=TS + "\n")},
            {"event": dict(event, timestamp="2026-13-01T00:00:00.000000Z")}, {"event": dict(event, timestamp=None)},
            {"event": dict(event, correlation_id=None)},
            {"event": dict(event, correlation_id="s2")}, {"policies": []}, {"policies": GUARD}, {"policies": [1]},
            {"ancestry": "x"}, {"ancestry": [[1]]}, {"ancestry": [["1", "x"]]})]
        for data in bad:
            with self.subTest(data=data[:60]):
                self.assertIn("error", self.raw(data))
        self.assertIsNone((self.raw(b"\x00\x00", close=True) or {}).get("verdict"))
        self.assertEqual(self.rows(), [])
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)

    def test_names_and_ids_that_are_too_long_are_refused(self):
        self.start()
        fits, longer = "x" * daemon.MAX_LABEL, "x" * (daemon.MAX_LABEL + 1)
        for field in ("session", "build_id", "tool_use_id", "agent_id", "parent_agent_id", "name"):
            with self.subTest(field=field):
                self.assertIs(self.client().decide(_event(**{field: fits})).verdict.decision, Decision.ALLOW)
                self.assertRefused(self.client().decide(_event(**{field: longer})), "is longer than")
        for field in ("framework", "adapter_version"):
            with self.subTest(field=field):
                event = CoreEvent.from_dict(dict(_event().to_dict(), **{field: longer}))
                self.assertRefused(self.client().decide(event), "is longer than")
        for name, refused in ((fits, False), (longer, True)):
            record = ToolRecord(1, ToolCategory.SHELL, name, {}, "", 0, TS)
            outcome = self.client().decide(_event(evidence=(record,)))
            if refused:
                self.assertRefused(outcome, "is longer than")
            else:
                self.assertIs(outcome.verdict.decision, Decision.ALLOW)
        self.assertRefused(self.client(longer).decide(_event()), "is longer than")
        self.assertEqual(len(self.rows()), 7)

    def test_the_client_does_not_send_an_event_that_is_too_large(self):
        self.start()
        event = _event(tool_input={"command": "x" * (daemon_client.MAX_FRAME + 1)})
        self.assertRefused(self.client().decide(event), "ProtocolError")

    def test_an_output_that_is_too_large_is_left_out_and_the_call_is_still_seen(self):
        seen = []
        self.register("_probe", lambda event, ctx: seen.append((event.tool.input, event.result)) or ALLOW)
        policies.get_policy("_probe").kinds = frozenset({EventKind.POST_TOOL})
        self.start("_probe")
        mib = 1 << 20
        for size, result, kept in ((0, "x" * (daemon_client.MAX_FRAME + 1), None), (0, "small", "small"),
                                   (2 * mib, "x" * (14 * mib), None)):
            given = {"file_path": "/a", "filter": "y" * size}
            event = CoreEvent(EventKind.POST_TOOL, "s", "test", "1", result=result,
                              tool=ToolRef("read", ToolCategory.FILE_READ, given))
            outcome = self.client("_probe").decide(event)
            self.assertIsNone(outcome.refused)
            self.assertTrue(seen.pop() == (given, kept))  # not assertEqual: megabytes in the message

    def test_the_largest_evidence_the_core_keeps_fits(self):
        self.register("_probe", lambda event, ctx: ALLOW)
        self.start("_probe")
        from bulletproof_core.events import cap_evidence

        records = cap_evidence([ToolRecord(i, ToolCategory.SHELL, "sh", {}, "\x01" * 65536, 0, "")
                                for i in range(1, 60)])
        event = CoreEvent(EventKind.STOP, "s", "test", "1", claim="done", evidence=records)
        self.assertIs(self.client("_probe").decide(event).verdict.decision, Decision.ALLOW)

    def test_a_slow_client_is_cut_off_and_holds_up_nobody(self):
        self.start(io_timeout=1.0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
            slow.settimeout(10)
            slow.connect(self.path)
            slow.sendall(struct.pack(">I", 1000))
            started = time.monotonic()
            closed = None
            while closed is None and time.monotonic() - started < 8:
                self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
                try:
                    slow.sendall(b"\x00")       # a byte now and then does not buy time
                    slow.settimeout(0.2)
                    closed = slow.recv(1) == b"" or None
                except socket.timeout:
                    continue
                except OSError:
                    closed = True
            self.assertTrue(closed)
            self.assertGreater(len(self.rows()), 1)

    def test_a_stale_socket_is_replaced_and_another_file_is_not(self):
        os.makedirs(self.store, mode=0o700)
        left = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        left.bind(self.path)
        left.close()
        self.assertRefused(self.client().decide(_event()), "ConnectionRefusedError")
        _, stop = self.start()
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
        stop()
        with open(self.path, "w") as handle:
            handle.write("mine")
        with self.assertRaisesRegex(daemon.DaemonError, "is not a socket"):
            daemon.Daemon(self.store, [GUARD])
        with open(self.path) as handle:
            self.assertEqual(handle.read(), "mine")

    def test_a_socket_another_program_listens_on_is_left_alone(self):
        os.makedirs(self.store, mode=0o700)
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with self.subTest(kind=kind), socket.socket(socket.AF_UNIX, kind) as other:
                other.bind(self.path)
                if kind == socket.SOCK_STREAM:
                    other.listen(5)
                with self.assertRaisesRegex(daemon.DaemonError, "another program is using"):
                    daemon.Daemon(self.store, [GUARD])
                with socket.socket(socket.AF_UNIX, kind) as caller:
                    caller.connect(self.path)
            os.unlink(self.path)

    def test_a_second_daemon_does_not_start(self):
        self.spawn()
        other = os.path.join(self.dir, "other")
        for arguments in (["--store", self.store, "--socket", os.path.join(other, "s.sock")],
                          ["--store", other, "--socket", self.path]):
            with self.subTest(arguments=arguments):
                done = subprocess.run([sys.executable, "-m", "bulletproof_core.daemon", "serve", "--policy", GUARD]
                                      + arguments, env=_ENV, capture_output=True, text=True, timeout=30)
                self.assertEqual(done.returncode, 2)
                self.assertIn("another daemon is using", done.stderr)
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)

    def test_an_unfinished_last_line_is_cut_and_the_chain_goes_on(self):
        _, stop = self.start()
        self.client().decide(_event())
        stop()
        with open(self.chain, "ab") as handle:
            handle.write(b'{"chain":"half a ro')
        self.assertEqual(self.verify().returncode, 0)
        self.start()
        self.assertIn("unfinished last line of 19 bytes", self.note.call_args_list[-1][0][0])
        self.client().decide(_event())
        self.assertEqual([row["seq"] for row in self.rows()], [1, 2])
        self.assertEqual(audit.verify(self.rows()), [])

    def test_a_whole_last_row_without_its_newline_is_kept(self):
        """It can be the use of an approval, and cutting it would give the approval back."""
        options = dict(approver_key_sha256=KEY_HASH)
        _, stop = self.start(GATE, **options)
        client = self.client(GATE)
        client.decide(_send())
        request, = daemon_client.call(self.path, {"op": "requests", "key": KEY})["requests"]
        daemon_client.call(self.path, dict(request, op="approve", key=KEY, uses=1, person="alice"))
        self.assertIs(client.decide(_send()).verdict.decision, Decision.ALLOW)
        stop()
        with open(self.chain, "rb") as handle:
            whole = handle.read()
        with open(self.chain, "wb") as handle:
            handle.write(whole[:-1])
        done = self.verify()
        self.assertEqual((done.returncode, done.stdout[:10]), (0, "ok: 3 rows"))
        _, stop = self.start(GATE, **options)
        with open(self.chain, "rb") as handle:
            self.assertEqual(handle.read(), whole)
        self.assertIs(client.decide(_send()).verdict.decision, Decision.DENY)
        self.assertEqual(audit.verify(self.rows()), [])
        self.assertEqual(len(self.rows()), 4)

    def test_a_chain_with_another_problem_stops_the_start(self):
        _, stop = self.start()
        for _ in range(3):
            self.client().decide(_event())
        stop()
        with open(self.chain, "rb") as handle:
            lines = handle.read().splitlines(True)
        for broken in (lines[:1] + lines[2:], [lines[0].replace(b'"allow"', b'"deny"')] + lines[1:],
                       lines[:2] + [b"not json\n"], lines[:2] + [lines[2].replace(b'"allow"', b'"deny"')[:-1]]):
            with self.subTest(broken=broken[0][:40]):
                with open(self.chain, "wb") as handle:
                    handle.writelines(broken)
                self.assertEqual(self.verify().returncode, 1)
                with self.assertRaisesRegex(daemon.DaemonError, "does not verify"):
                    daemon.Daemon(self.store, [GUARD])
                with open(self.chain, "rb") as handle:
                    self.assertEqual(handle.read(), b"".join(broken))

    def test_a_row_that_cannot_be_written_refuses_every_call_until_a_restart(self):
        for call in ("fsync", "write"):        # the row is in the file, or none of it is
            with self.subTest(call=call):
                _, stop = self.start()
                with mock.patch.object(daemon.os, call, side_effect=OSError(28, "full")):
                    self.assertRefused(self.client().decide(_event()), "could not be recorded (StoreFailed)")
                self.assertRefused(self.client().decide(_event()), "could not be recorded (StoreFailed)")
                stop()
        self.start()
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
        self.assertEqual(audit.verify(self.rows()), [])

    def test_a_chain_replaced_during_the_write_refuses(self):
        self.start()
        self.assertIs(self.client().decide(_event()).verdict.decision, Decision.ALLOW)
        write = os.write

        def replace_first(fd, data):
            with open(self.chain, "rb") as handle:
                copy = handle.read()
            with open(self.chain + ".new", "wb") as handle:
                handle.write(copy)
            os.replace(self.chain + ".new", self.chain)
            return write(fd, data)

        with mock.patch.object(daemon.os, "write", replace_first):
            self.assertRefused(self.client().decide(_event()), "could not be recorded")
        self.assertRefused(self.client().decide(_event()), "could not be recorded")

    def test_a_chain_somebody_else_wrote_to_refuses(self):
        self.start()
        self.client().decide(_event())
        with open(self.chain, "ab") as handle:
            handle.write(b"{}\n")
        self.assertRefused(self.client().decide(_event()), "could not be recorded (StoreFailed)")
        self.assertEqual(len(self.rows()), 2)

    def test_start_up_mistakes(self):
        for names, options, text in (
                ([], {}, "at least one policy"), (["nope"], {}, "'nope' cannot be used"),
                ([GUARD], {"approver_key_sha256": KEY_HASH}, "needs --policy approval_gate"),
                ([GATE], {"approver_key_sha256": "x"}, "64 lowercase hex"),
                ([GUARD], {"socket_path": os.path.join(self.store, "x" * 200)}, "real path has")):
            with self.subTest(text=text), self.assertRaisesRegex((daemon.DaemonError, OSError), text):
                daemon.Daemon(self.store, names, **options)
        self.start()        # and a failed start left no lock behind


class PermissionTest(_Case):
    def test_everything_is_open_to_the_owner_only(self):
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        self.start()
        self.client().decide(_event())
        modes = {name: stat.S_IMODE(os.lstat(os.path.join(self.store, name)).st_mode)
                 for name in os.listdir(self.store)}
        self.assertEqual(modes, {"chain.jsonl": 0o600, "lock": 0o600, "daemon.sock": 0o600, "daemon.sock.lock": 0o600,
                                 "state": 0o700})
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o700)

    def test_an_open_directory_is_refused_by_both_sides(self):
        self.start()
        os.chmod(self.store, 0o777)
        self.addCleanup(os.chmod, self.store, 0o700)
        self.assertRefused(self.client().decide(_event()), "PermissionError")
        with self.assertRaisesRegex(daemon.DaemonError, "mode 700"):
            daemon.Daemon(self.store, [GUARD])

    def test_a_folder_above_that_others_can_write_to_is_refused_by_both_sides(self):
        _, stop = self.start()
        above = os.path.join(self.dir, "link")
        os.symlink(self.dir, above)
        through = daemon_client.DaemonClient(os.path.join(above, "store", "daemon.sock"), [GUARD], list)
        for mode, safe in ((0o777, False), (0o720, False), (0o1777, True), (0o755, True)):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.dir, mode)
                for client in (self.client(), through):
                    if safe:
                        self.assertIs(client.decide(_event()).verdict.decision, Decision.ALLOW)
                    else:
                        self.assertRefused(client.decide(_event()), "PermissionError")
        stop()
        os.chmod(self.dir, 0o777)
        apart = os.path.join(self.dir, "apart", "s.sock")
        with self.assertRaisesRegex(daemon.DaemonError, "others can replace"):
            daemon.Daemon(self.store, [GUARD])
        os.chmod(self.dir, 0o1777)
        self.start(socket_path=apart)
        self.assertTrue(os.path.exists(apart))

    def test_a_link_to_a_folder_below_an_open_one_is_refused(self):
        above, link = os.path.join(self.dir, "open"), os.path.join(self.dir, "link")
        inner = os.path.join(above, "inner")
        os.makedirs(inner, mode=0o700)
        os.symlink(inner, link)
        os.chmod(above, 0o777)
        with self.assertRaisesRegex(PermissionError, "others can replace"):
            daemon_client.trusted_folder(link)
        os.chmod(above, 0o755)
        self.assertEqual(daemon_client.trusted_folder(link), os.path.realpath(inner))

    def test_a_link_put_into_the_real_path_during_the_check_is_refused(self):
        base = os.path.realpath(self.dir)
        inner = os.path.join(base, "a", "b")
        os.makedirs(inner, mode=0o700)
        os.symlink(os.path.join(base, "a"), os.path.join(base, "above"))
        os.symlink(inner, os.path.join(base, "last"))
        for path in (os.path.join(base, "above", "b"), os.path.join(base, "last")):
            with self.subTest(path=path), mock.patch.object(daemon_client.os.path, "realpath", return_value=path):
                with self.assertRaisesRegex(PermissionError, "changed during the check"):
                    daemon_client.trusted_folder(path)

    def test_a_real_path_that_is_too_long_is_a_clear_error_on_both_sides(self):
        base = os.path.realpath(self.dir)
        longest = daemon_client.MAX_SOCKET_PATH - 1
        room = longest - len(os.fsencode(base)) - len("//s.sock")
        for extra, fits in ((0, True), (1, False)):
            with self.subTest(fits=fits):
                folder = os.path.join(base, "x" * (room + extra))
                link = os.path.join(base, "l%d" % extra)
                os.mkdir(folder, 0o700)
                os.symlink(folder, link)
                path = os.path.join(link, "s.sock")     # short itself
                client = daemon_client.DaemonClient(path, [GUARD], list)
                if fits:
                    _, stop = self.start(socket_path=path)
                    self.assertIs(client.decide(_event()).verdict.decision, Decision.ALLOW)
                    stop()
                else:
                    self.assertRefused(client.decide(_event()), "real path has %d bytes" % (longest + 1))
                    with self.assertRaisesRegex(daemon.DaemonError, "real path has %d bytes" % (longest + 1)):
                        daemon.Daemon(self.store, [GUARD], socket_path=path)

    def test_a_link_in_place_of_the_chain_is_refused(self):
        os.makedirs(self.store, mode=0o700)
        target = os.path.join(self.dir, "target")
        open(target, "w").close()
        os.symlink(target, self.chain)
        with self.assertRaises(OSError):
            daemon.Daemon(self.store, [GUARD])


def _fake_langchain():
    """The names ``langgraph._middleware_class`` imports."""
    class Message:
        def __init__(self, content="", id=None, tool_calls=(), **fields):
            self.content, self.id, self.tool_calls = content, id, list(tool_calls)
            self.__dict__.update(fields)

    class HumanMessage(Message):
        pass

    class AIMessage(Message):
        pass

    class ToolMessage(Message):
        pass

    middleware = types.ModuleType("langchain.agents.middleware")
    middleware.AgentMiddleware = type("AgentMiddleware", (), {})
    middleware.hook_config = lambda **_: lambda function: function
    messages = types.ModuleType("langchain_core.messages")
    messages.HumanMessage, messages.AIMessage, messages.ToolMessage = HumanMessage, AIMessage, ToolMessage
    return {"langchain": types.ModuleType("langchain"), "langchain.agents": types.ModuleType("langchain.agents"),
            "langchain.agents.middleware": middleware, "langchain_core": types.ModuleType("langchain_core"),
            "langchain_core.messages": messages}


class AdapterTest(_Case):
    def setUp(self):
        super().setUp()
        self.modules = _fake_langchain()
        for patcher in (mock.patch.dict(sys.modules, dict(self.modules, agents=_fake_sdk())),
                        mock.patch.object(lg, "_MIDDLEWARE_CLASS", None), mock.patch.object(lg, "_note"),
                        mock.patch.object(oa, "_log")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def langgraph(self, command, use_async=False, **options):
        """Whether the tool ran, and the refusal's text."""
        ran = []
        middleware = lg.BulletproofMiddleware([GUARD], {"shell": "shell"}, **options)
        request = types.SimpleNamespace(tool_call={"name": "shell", "args": {"command": command}, "id": "c1"},
                                        runtime=None)
        if use_async:
            async def handler(value):
                ran.append(value)
            result = asyncio.run(middleware.awrap_tool_call(request, handler))
        else:
            result = middleware.wrap_tool_call(request, ran.append)
        return bool(ran), getattr(result, "content", "")

    def openai(self, command, **options):
        agent = oa.protect(Agent([FunctionTool("shell")]), [GUARD], category_map={"shell": "shell"}, **options)
        guardrail, = agent.tools[0].tool_input_guardrails
        data = _Data("shell", json.dumps({"command": command}), agent=agent)
        behavior = asyncio.run(guardrail.guardrail_function(data)).behavior
        return behavior["type"] == "allow", behavior.get("message", "")

    def paths(self):
        return (("langgraph", self.langgraph), ("langgraph async", lambda c, **o: self.langgraph(c, True, **o)),
                ("openai_agents", self.openai))

    def test_both_adapters_decide_through_the_daemon(self):
        self.start()
        for number, (name, run) in enumerate(self.paths()):
            with self.subTest(adapter=name):
                self.assertEqual(run("ls", daemon=self.path), (True, ""))
                ran, message = run("rm -rf /", daemon=self.path)
                self.assertFalse(ran)
                self.assertEqual((ran, message), run("rm -rf /"))       # as in the process itself
                self.assertEqual(len(self.rows()), 2 * number + 2)
        self.assertEqual(self.rows()[0]["attrs"]["framework"], "langgraph")

    def test_both_adapters_refuse_without_the_daemon(self):
        for name, run in self.paths():
            with self.subTest(adapter=name):
                self.assertEqual(run("ls", daemon=self.path),
                                 (False, "bulletproof: daemon is not reachable (FileNotFoundError)"))

    def test_the_done_check_goes_through_the_daemon_and_does_not_accept_without_it(self):
        self.register("_probe", lambda event, ctx: ALLOW)
        message = self.modules["langchain_core.messages"].AIMessage("all done")
        middleware = lg.BulletproofMiddleware(["_probe"], daemon=self.path)
        self.assertIn("daemon is not reachable", middleware.after_model({"messages": [message]}, None)
                      ["messages"][0].content)
        self.assertEqual(asyncio.run(middleware.aafter_model({"messages": [message]}, None))["jump_to"], "model")
        self.start("_probe")
        self.assertIsNone(middleware.after_model({"messages": [message]}, None))
        self.assertIsNone(asyncio.run(middleware.aafter_model({"messages": [message]}, None)))
        self.assertEqual([row["attrs"]["event_kind"] for row in self.rows()], ["stop", "stop"])

    def test_a_setting_that_names_no_socket_is_an_error(self):
        for bad in ("", b"x", 3, False):
            for name, run in self.paths():
                with self.subTest(bad=bad, adapter=name), self.assertRaisesRegex(ValueError, "daemon must be"):
                    run("ls", daemon=bad)

    def test_a_waiting_call_does_not_hold_the_event_loop(self):
        release = threading.Event()
        self.addCleanup(release.set)
        self.register("_probe", lambda event, ctx: ALLOW if release.wait(10) else None)
        self.start("_probe")
        middleware = lg.BulletproofMiddleware(["_probe"], daemon=self.path)
        request = types.SimpleNamespace(tool_call={"name": "t", "args": {}, "id": "c"}, runtime=None)

        async def handler(value):
            return "ran"

        async def main():
            call = asyncio.ensure_future(middleware.awrap_tool_call(request, handler))
            await asyncio.sleep(0.05)
            release.set()       # reached only while the call is still waiting elsewhere
            return await call

        self.assertEqual(asyncio.run(main()), "ran")


class OptInTest(unittest.TestCase):
    def test_nothing_of_it_is_loaded_without_the_setting(self):
        source = '''
import sys
sys.path.insert(0, sys.argv[1])
import bulletproof_core
from bulletproof_core.adapters import claude_code_hook, codex, langgraph, openai_agents
import types
context = types.SimpleNamespace(tool_name="shell", tool_arguments='{"command": "ls"}', tool_call_id="c", run_config=None)
from bulletproof_core.policies import get_policy
assert openai_agents.decide_tool_call(context, [get_policy("destructive_action_guard")], {"shell": "shell"})[0] == "allow"
print(sorted(m for m in sys.modules if m.startswith("bulletproof_core.daemon") or m == "bulletproof_core.audit"))
import bulletproof_core.daemon_client
assert "bulletproof_core.daemon_client" in sys.modules and "bulletproof_core.daemon" not in sys.modules
'''
        done = subprocess.run([sys.executable, "-I", "-c", source, _SRC], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (0, "[]\n"), done.stderr)


if __name__ == "__main__":
    unittest.main()
