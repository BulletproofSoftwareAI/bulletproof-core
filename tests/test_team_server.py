"""The optional team server: claims, approvals, removal, one audit trail (docs/team.md).

The server is a real process, started and administered through its command line. Members are
``TeamClient`` connections, or the ``team`` command in processes of its own. Two tests run the
server in this process, because they move its clock or need a store in a state it does not make.
"""

import io
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from bulletproof_core import audit, daemon, policies, team, team_server
from bulletproof_core.daemon_client import DaemonClient
from bulletproof_core.decide import decide
from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext
from bulletproof_core.verdict import Decision

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
_ENV = {k: v for k, v in os.environ.items() if k != "BULLETPROOF_PERSON"}
_ENV["PYTHONPATH"] = _SRC
SEND = "mcp__claude_ai_Gmail__send_message"


def action(*argv, tool="command", cwd="/repo", content=None):
    return {"tool": tool, "input": {"argv": list(argv), "cwd": cwd}, "content_sha256": content}


class Base(unittest.TestCase):
    listen = ("--listen", "127.0.0.1:0")

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = os.path.realpath(folder.name)
        self.store = os.path.join(self.folder, "s")
        self.tokens = {}
        self.output = []        # everything any process printed, but for the lines that show tokens
        self.server = None
        self.addCleanup(self.stop)

    def start(self, *listen):
        self.log = open(os.path.join(self.folder, "log"), "ab+")
        self.addCleanup(self.log.close)
        self.log.seek(0, 2)
        begin = self.log.tell()
        self.server = subprocess.Popen([sys.executable, "-m", "bulletproof_core.team_server", "serve", "--store",
                                        self.store, *(listen or self.listen)], env=_ENV, stderr=self.log)
        end = time.monotonic() + 20
        while time.monotonic() < end:
            self.log.seek(begin)
            for line in self.log.read().decode().splitlines():
                if "listening on " in line:
                    self.address = line.split("listening on ")[1]
                    return
            if self.server.poll() is not None:
                break
            time.sleep(0.02)
        self.fail("the server did not start")

    def stop(self, number=signal.SIGTERM):
        if self.server is not None:
            self.server.send_signal(number)
            code = self.server.wait(20)
            self.server = None
            return code

    def restart(self, number=signal.SIGTERM):
        self.stop(number)
        self.start()

    def admin(self, command, *args, code=0, who="root-admin"):
        extra = ("--as", who) if command not in ("people", "verify") else ()
        done = subprocess.run([sys.executable, "-m", "bulletproof_core.team_server", command, "--store", self.store,
                               *args, *extra], env=_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(done.returncode, code, done.stderr)
        self.output.append(done.stderr)
        if command not in ("add", "new-tokens"):
            self.output.append(done.stdout)
        return done.stdout.decode()

    def add(self, *people, command="add"):
        for person in people:
            lines = self.admin(command, person).splitlines()
            self.tokens[person] = {"work": lines[1].split()[-1], "approval": lines[2].split()[-1]}

    def connect(self, person, kind="work", **kw):
        client = team.TeamClient(self.address, self.tokens[person][kind], **kw)
        self.addCleanup(client.close)
        return client

    def rows(self):
        with open(os.path.join(self.store, "chain.jsonl"), "rb") as handle:
            rows, problems, unfinished = daemon.read_chain(handle.read())
        self.assertEqual((problems, unfinished), ([], 0))
        return rows

    def refused(self, text, call, *args, **kw):
        with self.assertRaises(team.TeamRefused) as caught:
            call(*args, **kw)
        self.assertIn(text, str(caught.exception))

    def gone(self, call, *args, **kw):
        with self.assertRaises(team.TeamError) as caught:
            call(*args, **kw)
        self.assertNotIsInstance(caught.exception, team.TeamRefused)


class Team(Base):
    def setUp(self):
        super().setUp()
        self.start()
        self.add("ana", "ben", "cleo")


def at_once(*calls):
    """Run ``calls`` in threads released together; what each returned or raised."""
    barrier, results = threading.Barrier(len(calls)), [None] * len(calls)

    def run(i, call):
        barrier.wait()
        try:
            results[i] = call()
        except Exception as exc:
            results[i] = exc

    threads = [threading.Thread(target=run, args=pair) for pair in enumerate(calls)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    return results


class ClaimTests(Team):
    def test_a_claimed_task_is_refused_to_everybody_until_it_is_released(self):
        ana, ben = self.connect("ana"), self.connect("ben")
        task = ana.call("task_add", title="write the parser")["task"]
        ana.call("claim", task=task)
        self.refused("%s is claimed by ana" % task, ben.call, "claim", task=task)
        self.refused("you hold", self.connect("ana").call, "claim", task=task)
        self.refused("not claimed by you", ben.call, "release", task=task)
        self.refused("not claimed by you", ben.call, "done", task=task)
        self.assertEqual(ben.call("tasks")["tasks"],
                         [{"id": task, "title": "write the parser", "added_by": "ana", "holder": "ana"}])
        ana.call("release", task=task)
        ben.call("claim", task=task)
        ben.call("done", task=task)
        self.refused("no open task", ana.call, "claim", task=task)

    def test_of_two_claims_at_the_same_moment_one_wins(self):
        ana, ben = self.connect("ana"), self.connect("ben")
        winners = set()
        for i in range(60):
            task = ana.call("task_add", title="task %d" % i)["task"]
            results = at_once(lambda: ana.call("claim", task=task), lambda: ben.call("claim", task=task))
            won = [who for who, result in zip(("ana", "ben"), results) if isinstance(result, dict)]
            self.assertEqual(len(won), 1, results)
            self.assertEqual(sum(isinstance(r, team.TeamRefused) for r in results), 1, results)
            holder = [t["holder"] for t in ana.call("tasks")["tasks"] if t["id"] == task]
            self.assertEqual(holder, won)
            winners.update(won)
        claims = [r["attrs"]["task"] for r in self.rows() if r["type"] == "team.task_claimed" and r["outcome"] == "done"]
        self.assertEqual(len(claims), 60)
        self.assertEqual(len(set(claims)), 60)

    def test_a_claim_outlives_a_killed_server(self):
        task = self.connect("ana").call("task_add", title="x")["task"]
        self.connect("ana").call("claim", task=task)
        self.restart(signal.SIGKILL)
        self.refused("claimed by ana", self.connect("ben").call, "claim", task=task)
        self.admin("release", task)
        self.connect("ben").call("claim", task=task)

    def test_a_title_is_one_printable_line(self):
        ana = self.connect("ana")
        for title in ("", " ", "a\nb", "a\x1b[2J", "a\u202eb", "\ud800", "x" * 201, None, 5):
            self.refused("a title is", ana.call, "task_add", title=title)


class ApprovalTests(Team):
    def approved(self, act, person="ana", by="ben"):
        with self.connect(person) as asker, self.connect(by, "approval") as approver:
            key = asker.ask(act)["request"]
            approver.call("approve", request=key)
        return key

    def test_it_is_for_the_person_who_asked(self):
        act = action("deploy", "staging")
        key = self.approved(act)
        with self.assertRaises(team.NotApproved) as caught:
            self.connect("cleo").permit(act)
        self.assertEqual(caught.exception.state, "waiting")
        for other in ("ben", "cleo"):
            self.refused("no unused approval", self.connect(other).call, "use", action=act, request=key)
        self.assertEqual(self.connect("ana").permit(act), {"request": key, "given_by": "ben"})

    def test_it_is_for_exactly_this_action(self):
        key = self.approved(action("deploy", "staging", content="a" * 64))
        ana = self.connect("ana")
        for changed in (action("deploy", "production", content="a" * 64),
                        action("deploy", "staging", "--force", content="a" * 64),
                        action("deploy staging", content="a" * 64),
                        action("deploy", "staging", cwd="/other", content="a" * 64),
                        action("deploy", "staging", tool="other", content="a" * 64),
                        action("deploy", "staging", content="b" * 64),
                        action("deploy", "staging")):
            self.refused("no unused approval", ana.call, "use", action=changed, request=key)
        ana.call("use", action=action("deploy", "staging", content="a" * 64), request=key)

    def test_values_that_python_calls_equal_are_different_actions(self):
        key = self.approved({"tool": "t", "input": {"n": 1}, "content_sha256": None})
        for value in (True, 1.0, "1"):
            self.refused("no unused approval", self.connect("ana").call, "use", request=key,
                         action={"tool": "t", "input": {"n": value}, "content_sha256": None})

    def test_it_counts_once(self):
        act = action("deploy")
        key = self.approved(act)
        ana = self.connect("ana")
        ana.permit(act)
        self.refused("no unused approval", ana.call, "use", action=act, request=key)
        self.restart(signal.SIGKILL)
        self.refused("no unused approval", self.connect("ana").call, "use", action=act, request=key)

    def test_a_client_uses_up_only_the_request_it_saw_approved(self):
        act = action("deploy")
        first = self.approved(act)
        one, two = self.connect("ana"), self.connect("ana")
        seen = one.ask(act)
        two.permit(act)
        second = self.approved(act)
        self.assertEqual((seen["request"], seen["state"]), (first, "approved"))
        with mock.patch.object(one, "ask", return_value=seen):      # one goes on with what it saw
            self.refused("no unused approval", one.permit, act)
        self.refused("no unused approval", one.call, "use", action=act)
        self.assertEqual(two.permit(act), {"request": second, "given_by": "ben"})

    def test_of_two_uses_at_the_same_moment_one_wins(self):
        one, two = self.connect("ana"), self.connect("ana")
        for i in range(30):
            act = action("deploy", str(i))
            key = self.approved(act)
            results = at_once(lambda: one.call("use", action=act, request=key),
                              lambda: two.call("use", action=act, request=key))
            self.assertEqual(sorted(type(r).__name__ for r in results), ["TeamRefused", "dict"], results)

    def test_nobody_answers_their_own_request(self):
        act = action("deploy")
        key = self.connect("ana").ask(act)["request"]
        for op in ("approve", "refuse"):
            self.refused("nobody answers their own", self.connect("ana", "approval").call, op, request=key)
        self.refused("no unused approval", self.connect("ana").call, "use", action=act, request=key)

    def test_the_two_tokens_of_a_person_do_different_things(self):
        key = self.connect("ana").ask(action("deploy"))["request"]
        for op in ("approve", "refuse"):
            self.refused("needs your approval token", self.connect("ben").call, op, request=key)
        for op in ("ask", "use", "claim", "task_add", "sign_in"):
            self.refused("only answers requests", self.connect("ben", "approval").call, op, action=action("x"))

    def test_a_refusal_stands_and_can_be_changed(self):
        act = action("deploy")
        ana, ben = self.connect("ana"), self.connect("ben", "approval")
        key = ana.ask(act)["request"]
        ben.call("refuse", request=key)
        with self.assertRaises(team.NotApproved) as caught:
            ana.permit(act)
        self.assertEqual((caught.exception.request, caught.exception.state), (key, "refused"))
        ben.call("approve", request=key)
        self.refused("approved already", self.connect("cleo", "approval").call, "approve", request=key)
        ben.call("refuse", request=key)     # taken back before it was used
        self.refused("no unused approval", ana.call, "use", action=act, request=key)

    def test_the_approver_sees_the_text_the_approval_is_bound_to(self):
        act = action("deploy", "x" * 5000)
        key = self.connect("ana").ask(act)["request"]
        ben = self.connect("ben", "approval")
        listed = ben.call("requests")["requests"][0]
        self.assertTrue(listed["cut"])
        shown = ben.call("show", request=key)
        self.assertEqual((json.loads(shown["action"]), shown["cut"]), (act, False))
        self.assertEqual(shown["action_sha256"], team.action_sha256(act))

    def test_after_a_restart_an_approval_still_counts_and_a_request_needs_its_text_again(self):
        given, waiting = action("one"), action("two")
        self.approved(given)
        key = self.connect("ana").ask(waiting)["request"]
        self.restart()
        ben = self.connect("ben", "approval")
        self.refused("has to ask again", ben.call, "approve", request=key)
        self.connect("ana").permit(given)
        self.assertEqual(self.connect("ana").ask(waiting)["request"], key)
        ben.call("approve", request=key)

    def test_malformed_actions_are_refused(self):
        ana = self.connect("ana")
        for bad in (None, [], {}, dict(action("x"), more=1), dict(action("x"), input=[]), dict(action("x"), tool=""),
                    dict(action("x"), tool="a\nb"), dict(action("x"), content_sha256=5)):
            self.refused("an action has", ana.call, "ask", action=bad)
        self.refused("larger than", ana.call, "ask", action=action("x" * team_server.MAX_ACTION))
        self.assertEqual(ana.call("requests")["requests"], [])


class RemovalTests(Team):
    def test_it_ends_open_connections_and_both_tokens(self):
        ben, cleo = self.connect("ben"), self.connect("cleo")
        approver = self.connect("ben", "approval")
        ended = []
        idle = self.connect("ben")

        def listen():       # a connection that is waiting to read, not one that asks again
            try:
                team.receive(idle._sock, time.monotonic() + 20)
            except team.ProtocolError:
                ended.append(time.monotonic())

        reader = threading.Thread(target=listen)
        reader.start()
        self.assertIn("connections ended: 3", self.admin("remove", "ben"))
        removed = time.monotonic()
        reader.join(20)
        self.assertEqual(len(ended), 1)
        self.assertLess(ended[0] - removed, 1.0)
        self.gone(ben.call, "tasks")
        self.gone(approver.call, "requests")
        for kind in ("work", "approval"):
            self.refused("not valid", self.connect, "ben", kind)
        self.assertEqual(cleo.call("tasks"), {"tasks": []})
        self.restart()
        self.refused("not valid", self.connect, "ben")

    def test_nothing_is_done_for_the_person_after_the_removal(self):
        done, stop = [], threading.Event()

        def work(client):
            try:
                while not stop.is_set():
                    done.append(client.call("task_add", title="more"))
            except team.TeamError:
                pass

        workers = [threading.Thread(target=work, args=(self.connect("ben"),)) for _ in range(6)]
        [t.start() for t in workers]
        while len(done) < 20:
            time.sleep(0.005)
        self.admin("remove", "ben")
        [t.join(20) for t in workers]
        self.assertFalse(any(t.is_alive() for t in workers))
        stop.set()
        rows = self.rows()
        at = [r["type"] for r in rows].index("team.person_removed")
        self.assertGreater(sum(r["person"]["id"] == "ben" for r in rows[:at]), 19)
        self.assertEqual([r for r in rows[at:] if r["person"]["id"] == "ben"], [])

    def test_the_check_is_made_with_the_action_and_not_only_by_ending_the_connection(self):
        server = in_process(self)
        who = team_server._Who("ben", "work", server._people["ben"]["work"])
        server._member(who, {"op": "tasks"})
        with mock.patch.object(team_server, "_cut", lambda conn: None):
            server._administer({"v": 1, "op": "remove", "person": "ben", "admin": "root-admin"})
        with self.assertRaises(team_server._SignedOut):
            server._member(who, {"op": "tasks"})

    def test_a_reader_of_the_output_that_stopped_holds_nobody_up(self):
        self.stop()
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)       # before the server is stopped: it frees a blocked write
        self.server = subprocess.Popen([sys.executable, "-m", "bulletproof_core.team_server", "serve",
                                        "--store", self.store, *self.listen], env=_ENV, stderr=writer)
        said = b""
        while not said.endswith(b"\n"):
            said += os.read(reader, 4096)
        self.address = said.decode().split("listening on ")[1].strip()
        os.set_blocking(writer, False)
        with self.assertRaises(BlockingIOError):
            while True:
                os.write(writer, b"x")
        os.set_blocking(writer, True)
        os.close(writer)
        ana, ben = self.connect("ana", timeout=5), self.connect("ben", timeout=5)
        for _ in range(team_server.MAX_CONNECTIONS + 1):
            self.refused("not valid", team.TeamClient, self.address, "wrong", None, 5)
        self.assertEqual(ana.call("tasks"), {"tasks": []})
        self.admin("remove", "ben")
        self.gone(ben.call, "tasks")
        self.assertEqual(self.stop(), 0)

    def test_claims_and_approvals_go_with_the_person(self):
        ana, ben = self.connect("ana"), self.connect("ben")
        task = ben.call("task_add", title="x")["task"]
        ben.call("claim", task=task)
        ben.ask(action("theirs"))
        key = ana.ask(action("mine"))["request"]
        self.connect("ben", "approval").call("approve", request=key)
        self.admin("remove", "ben")
        self.assertEqual(ana.call("requests")["requests"], [])
        self.refused("no unused approval", ana.call, "use", action=action("mine"), request=key)
        ana.call("claim", task=task)

    def test_new_tokens_replace_the_old_ones(self):
        old, client = dict(self.tokens["ben"]), self.connect("ben")
        self.add("ben", command="new-tokens")
        self.gone(client.call, "tasks")
        for token in old.values():
            self.refused("not valid", team.TeamClient, self.address, token)
        self.connect("ben").call("tasks")


class TrailTests(Team):
    def story(self):
        ana, ben = self.connect("ana"), self.connect("ben")
        ana.call("sign_in")
        task = ana.call("task_add", title="x")["task"]
        ana.call("claim", task=task)
        with self.assertRaises(team.TeamRefused):
            ben.call("claim", task=task)
        key = ana.ask(action("deploy", "marker-in-the-action"))["request"]
        with self.assertRaises(team.TeamRefused):
            self.connect("ana", "approval").call("approve", request=key)
        self.connect("ben", "approval").call("approve", request=key)
        ana.permit(action("deploy", "marker-in-the-action"))
        self.admin("remove", "ben")

    def test_one_trail_names_the_person_of_each_step_and_verifies(self):
        self.story()
        found = [(r["type"][5:], r["outcome"], r["person"]["id"]) for r in self.rows()]
        self.assertEqual(found, [
            ("person_added", "done", "root-admin"), ("person_added", "done", "root-admin"),
            ("person_added", "done", "root-admin"), ("signed_in", "done", "ana"), ("task_added", "done", "ana"),
            ("task_claimed", "done", "ana"), ("task_claimed", "refused", "ben"), ("approval_asked", "done", "ana"),
            ("approval_given", "refused", "ana"), ("approval_given", "done", "ben"), ("approval_used", "done", "ana"),
            ("person_removed", "done", "root-admin")])
        rows = self.rows()
        self.assertEqual([r["seq"] for r in rows], list(range(1, len(rows) + 1)))
        self.assertEqual(rows[-2]["attrs"]["given_by"], "ben")
        self.assertEqual(rows[-3]["attrs"]["requested_by"]["id"], "ana")
        self.assertIn("ok: 12 rows", self.admin("verify"))       # while the server runs
        log = self.connect("ana").call("log")["rows"]
        self.assertEqual([r["seq"] for r in log], [r["seq"] for r in rows])
        self.assertNotIn("work_sha256", json.dumps(log))
        self.stop()
        path = os.path.join(self.store, "chain.jsonl")
        with open(path, "rb") as handle:
            lines = handle.read().splitlines(True)
        for changed in (lines[:5] + lines[6:], lines[:6] + [lines[6].replace(b'"ben"', b'"eva"')] + lines[7:]):
            with open(path, "wb") as handle:
                handle.writelines(changed)
            self.assertIn("row ", self.admin("verify", code=1))

    def test_no_token_and_no_action_text_is_written_anywhere(self):
        self.story()
        with self.assertRaises(team.TeamRefused):
            self.connect("ben")
        wrong = "work-of-nobody-0123456789"
        with self.assertRaises(team.TeamRefused) as caught:
            team.TeamClient(self.address, wrong)
        self.stop()
        self.output.append(str(caught.exception).encode())
        for name in os.listdir(self.store) + [os.path.join("..", "log")]:
            with open(os.path.join(self.store, name), "rb") as handle:
                self.output.append(handle.read())
        text = b"\n".join(self.output)
        self.assertIn(b"person_removed", text)
        self.assertIn(b"token that is not valid", text)
        for token in [t for pair in self.tokens.values() for t in pair.values()] + [wrong, "marker-in-the-action"]:
            self.assertNotIn(token.encode(), text)

    def test_rows_from_many_people_at_once_make_one_chain(self):
        clients = [self.connect(p) for p in ("ana", "ben", "cleo") for _ in range(3)]

        def work(client):
            for _ in range(20):
                client.call("task_add", title="t")

        results = at_once(*[lambda c=c: work(c) for c in clients])
        self.assertEqual(results, [None] * 9)
        self.assertEqual(len(self.rows()), 3 + 180)


class AdministratorTests(Team):
    def test_who_can_be_added(self):
        for person, text in (("ana", "already"), ("ANA", "already"), ("a b", "a person id"), ("verified", "a person id")):
            self.admin("add", person, code=2)
            self.assertIn(text.encode(), self.output[-1])
        self.admin("remove", "nobody", code=2)
        self.admin("add", "eva", who="", code=2)
        self.assertIn(b"names you", self.output[-1])
        self.assertIn("ana  connections: 0", self.admin("people"))

    def test_a_second_server_does_not_start(self):
        done = subprocess.run([sys.executable, "-m", "bulletproof_core.team_server", "serve", "--store", self.store,
                               "--listen", "127.0.0.1:0"], env=_ENV, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(done.returncode, 2)
        self.connect("ana").call("tasks")

    def test_strangers_get_nothing(self):
        for first in ({"op": "tasks"}, {"team": 1}, {"team": 1, "token": None}, {"team": 2, "token": "x"}, [], 5):
            sock = team.socket.create_connection(("127.0.0.1", int(self.address.rpartition(":")[2])), 10)
            with sock:
                team.send(sock, first, time.monotonic() + 10)
                self.assertEqual(list(team.receive(sock, time.monotonic() + 10)), ["error"])
                with self.assertRaises((team.ProtocolError, OSError)):
                    team.send(sock, {"op": "tasks"}, time.monotonic() + 10)
                    team.receive(sock, time.monotonic() + 10)

    def test_one_person_cannot_take_every_connection(self):
        for _ in range(team_server.MAX_PER_PERSON):
            self.connect("ana")
        self.refused("too many open connections", self.connect, "ana")
        self.connect("ben").call("tasks")

    def test_a_disk_error_stops_everything_and_changes_nothing(self):
        server = in_process(self)
        who = team_server._Who("ana", "work", server._people["ana"]["work"])
        with mock.patch.object(daemon.os, "fsync", side_effect=OSError("no space")), redirect_stderr(io.StringIO()):
            with self.assertRaises(daemon.StoreFailed):
                server._member(who, {"op": "task_add", "title": "x"})
        self.assertEqual(server._tasks, {})
        with self.assertRaises(daemon.StoreFailed):
            server._member(who, {"op": "tasks"})

    def test_answers_and_requests_expire(self):
        now = [time.time()]
        server = in_process(self, clock=lambda: now[0])

        def member(person, kind, **request):
            return server._member(team_server._Who(person, kind, server._people[person][kind]), request)

        key = member("ana", "work", op="ask", action=action("x"))["request"]
        member("ben", "approval", op="approve", request=key)
        waiting = member("ana", "work", op="ask", action=action("y"))["request"]
        now[0] += team_server.ANSWER_TTL_S + 5
        with self.assertRaisesRegex(daemon.DaemonError, "no unused approval"):
            member("ana", "work", op="use", action=action("x"), request=key)
        self.assertEqual([r["request"] for r in member("ana", "work", op="requests")["requests"]], [waiting])
        now[0] += team_server.WAITING_TTL_S
        self.assertEqual(member("ana", "work", op="requests")["requests"], [])


def in_process(test, **kw):
    """The same store, opened by a ``TeamServer`` of this process."""
    test.stop()
    server = team_server.TeamServer(test.store, "127.0.0.1:0", **kw)
    test.addCleanup(server.close)
    return server


class ListenTests(Base):
    def refuses(self, *args):
        done = subprocess.run([sys.executable, "-m", "bulletproof_core.team_server", "serve", "--store", self.store,
                               *args], env=_ENV, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertFalse(os.path.exists(self.store))        # refused before anything was opened
        return done.stderr.decode()

    def test_other_addresses_need_the_setting_and_the_files(self):
        for address in ("0.0.0.0:0", "[::]:0", "192.0.2.1:7420", "example.org:7420", "[::ffff:127.0.0.1]:0"):
            for extra in ((), ("--allow-network",), ("--tls-cert", "a", "--tls-key", "b"),
                          ("--allow-network", "--tls-cert", "a")):
                self.refuses("--listen", address, *extra)
        self.assertIn("--allow-network", self.refuses("--listen", "0.0.0.0:0"))
        self.assertIn("cannot be used" if ssl.HAS_TLSv1_3 else "no TLS 1.3",
                      self.refuses("--listen", "0.0.0.0:0", "--allow-network", "--tls-cert", "/no", "--tls-key", "/no"))

    def test_the_client_sends_no_token_to_another_machine_in_the_open(self):
        with mock.patch.object(team.socket, "create_connection") as opened:
            for address in ("192.0.2.1:7420", "example.org:7420"):
                with self.assertRaisesRegex(team.AddressError, "use tls:"):
                    team.TeamClient(address, "t")
        opened.assert_not_called()

    def test_addresses(self):
        for text in ("", ":1", "host", "host:", "host:x", "::1:5", "host:70000", "unix:rel", "unix:", "tls::1", None):
            with self.subTest(text=text), self.assertRaises(team.AddressError):
                team.parse_address(text)
        self.assertEqual(team.parse_address("localhost:1").host, "127.0.0.1")
        self.assertTrue(team.parse_address("[::1]:1").loopback)
        self.assertFalse(team.parse_address("127.0.0.1.example.org:1").loopback)

    def test_a_unix_socket(self):
        self.start("--listen", "unix:" + os.path.join(self.folder, "m", "team.sock"))
        self.add("ana")
        self.assertTrue(self.address.startswith("unix:/"))
        self.assertEqual(self.connect("ana").call("tasks"), {"tasks": []})
        self.stop()
        self.assertEqual(sorted(os.listdir(self.store)), ["admin.sock.lock", "chain.jsonl", "lock"])

    @unittest.skipUnless(ssl.HAS_TLSv1_3 and shutil.which("openssl"), "needs TLS 1.3 and the openssl command")
    def test_tls(self):
        cert, key = os.path.join(self.folder, "c.pem"), os.path.join(self.folder, "k.pem")
        conf = os.path.join(self.folder, "conf")
        with open(conf, "w") as handle:
            handle.write("[req]\ndistinguished_name=d\nx509_extensions=e\nprompt=no\n[d]\nCN=localhost\n"
                         "[e]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", conf,
                        "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL, timeout=60)
        files = ("--allow-network", "--tls-cert", cert, "--tls-key", key)
        os.chmod(key, 0o644)
        self.assertIn("others cannot read", self.refuses("--listen", "0.0.0.0:0", *files))
        os.chmod(key, 0o600)
        self.start("--listen", "0.0.0.0:0", *files)
        self.add("ana", "ben")
        port = int(self.address.rpartition(":")[2])
        self.address = "tls:localhost:%d" % port
        ana, ben = self.connect("ana", ca=cert), self.connect("ben", ca=cert)
        self.assertEqual(ben._sock.version(), "TLSv1.3")
        task = ana.call("task_add", title="x")["task"]
        ben.call("claim", task=task)
        self.admin("remove", "ben")
        self.gone(ben.call, "tasks")
        self.gone(self.connect, "ana")                              # a certificate nobody vouches for
        self.gone(team.TeamClient, "tls:127.0.0.1:%d" % port, self.tokens["ana"]["work"], cert)    # another name
        self.gone(team.TeamClient, "127.0.0.1:%d" % port, self.tokens["ana"]["work"])
        old = ssl.create_default_context(cafile=cert)
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        with team.socket.create_connection(("127.0.0.1", port), 10) as sock, self.assertRaises(OSError):
            old.wrap_socket(sock, server_hostname="localhost").recv(1)


class CommandTests(Team):
    def command(self, person, *args, given="", code=0, before=(), pass_fds=()):
        done = subprocess.run([*before, sys.executable, "-m", "bulletproof_core.team", "--sign-in-file",
                               os.path.join(self.folder, person, "team.json"), *args], env=_ENV, cwd=self.folder,
                              pass_fds=pass_fds, input=given.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        out = done.stdout.decode() + done.stderr.decode()
        self.assertEqual(done.returncode, code, out)
        for pair in self.tokens.values():
            for token in pair.values():
                self.assertNotIn(token, out)
        return out

    def sign_in(self, *people):
        for person in people:
            self.command(person, "sign-in", self.address, given=self.tokens[person]["work"] + "\n")

    def test_three_people(self):
        self.sign_in("ana", "ben", "cleo")
        self.assertEqual(os.stat(os.path.join(self.folder, "ana", "team.json")).st_mode & 0o777, 0o600)
        task = self.command("ana", "add-task", "release 1.2").split()[-1]
        self.command("ben", "claim", task)
        self.assertIn("claimed by ben", self.command("cleo", "claim", task, code=1))
        self.assertIn("ben", self.command("ana", "tasks"))
        run = ("run", "--", sys.executable, "-c", "open('made', 'a').write('x')")
        made = os.path.join(self.folder, "made")
        out = self.command("ben", *run, code=1)
        key = [word for word in out.split() if word.startswith("R")][0]
        self.assertFalse(os.path.exists(made))
        self.assertIn("made", self.command("ana", "requests"))
        self.assertIn("nobody answers", self.command("ben", "approve", key, given=self.tokens["ben"]["approval"], code=1))
        self.assertIn("needs your approval token",
                      self.command("ana", "approve", key, given=self.tokens["ana"]["work"], code=1))
        self.command("ana", "approve", key, given=self.tokens["ana"]["approval"] + "\n")
        self.command("cleo", *run, code=1)
        self.command("ben", "run", "--", sys.executable, "-c", "open('made', 'a').write('y')", code=1)
        self.assertFalse(os.path.exists(made))
        self.assertIn("approved by ana", self.command("ben", *run))
        self.command("ben", *run, code=1)       # used up; this asks again
        with open(made) as handle:
            self.assertEqual(handle.read(), "x")
        self.command("ben", "done", task)
        self.assertIn("team.approval_used", self.command("cleo", "log"))

    def test_waiting_for_the_answer(self):
        self.sign_in("ana")
        waiting = threading.Thread(target=self.command, args=("ana", "run", "--wait", "30", "--", "touch", "made"))
        waiting.start()
        ben = self.connect("ben", "approval")
        while not ben.call("requests")["requests"]:
            time.sleep(0.05)
        ben.call("approve", request=ben.call("requests")["requests"][0]["request"])
        waiting.join(40)
        self.assertTrue(os.path.exists(os.path.join(self.folder, "made")))

    def approve_next(self):
        ben = self.connect("ben", "approval")
        while not [r for r in ben.call("requests")["requests"] if r["state"] == "waiting"]:
            time.sleep(0.05)
        found = [r for r in ben.call("requests")["requests"] if r["state"] == "waiting"][0]
        ben.call("approve", request=found["request"])
        return json.loads(found["action"])

    def write(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def test_a_file_changed_after_the_approval_is_refused(self):
        self.sign_in("ana")
        good, bad = "open('made', 'w').write('good')", "open('made', 'w').write('bad')"
        for args in (("deploy.py",), ("-c", "exec(open('deploy.py').read())", "--file=deploy.py")):
            with self.subTest(args=args):
                run = ("run", "--", sys.executable) + args
                script = self.write("deploy.py", good)
                self.command("ana", *run, code=1)
                files = self.approve_next()["input"]["files"]
                self.assertEqual(files[0][:2], [0, os.path.realpath(sys.executable)])
                self.assertEqual(files[1:], [[len(args), script, team.hashlib.sha256(good.encode()).hexdigest()]])
                self.write("deploy.py", bad)
                self.assertIn("waits for", self.command("ana", *run, code=1))
                self.assertFalse(os.path.exists(os.path.join(self.folder, "made")))
                self.write("deploy.py", good)
                self.command("ana", *run)
                os.unlink(os.path.join(self.folder, "made"))
                key = self.connect("ana").call("requests")["requests"][0]["request"]
                self.connect("ben", "approval").call("refuse", request=key)

    def test_the_listed_file_is_the_one_that_runs_behind_a_link(self):
        self.sign_in("ana")
        os.makedirs(os.path.join(self.folder, "other", "inner"))
        os.symlink(os.path.join("other", "inner"), os.path.join(self.folder, "link"))
        self.write("deploy.sh", "#!/bin/sh\necho decoy > made\n")       # what link/../deploy.sh says as text
        real = self.write("other/deploy.sh", "#!/bin/sh\necho real > made\n")
        for name in (real, os.path.join(self.folder, "deploy.sh")):
            os.chmod(name, 0o700)
        made = os.path.join(self.folder, "made")
        for run in (("run", "--", "/bin/sh", "link/../deploy.sh"), ("run", "--", "link/../deploy.sh")):
            with self.subTest(run=run):
                self.command("ana", *run, code=1)
                files = [path for _, path, _ in self.approve_next()["input"]["files"]]
                self.assertIn(real, files)
                self.assertNotIn(os.path.join(self.folder, "deploy.sh"), files)
                self.write("other/deploy.sh", "#!/bin/sh\necho changed > made\n")
                self.command("ana", *run, code=1)
                self.assertFalse(os.path.exists(made))
                self.write("other/deploy.sh", "#!/bin/sh\necho real > made\n")
                self.command("ana", *run)
                with open(made) as handle:
                    self.assertEqual(handle.read(), "real\n")
                os.unlink(made)
                key = self.connect("ana").call("requests")["requests"][0]["request"]
                self.connect("ben", "approval").call("refuse", request=key)

    def test_links_that_change_places_make_another_action(self):
        self.sign_in("ana")
        links = [os.path.join(self.folder, name) for name in ("left", "right")]
        for name in ("a", "b"):
            os.chmod(self.write(name, "#!/bin/sh\necho %s > made\n" % name), 0o700)

        def lead_to(*names):
            for link, name in zip(links, names):
                if os.path.islink(link):
                    os.unlink(link)
                os.symlink(name, link)

        made = os.path.join(self.folder, "made")
        for run in (("run", "--", "/bin/sh", "-c", '. "./$1"', "sh", "left", "right"),
                    ("run", "--", "./left", "right")):
            with self.subTest(run=run):
                lead_to("a", "b")
                self.command("ana", *run, code=1)
                self.approve_next()
                lead_to("b", "a")
                self.assertIn("waits for", self.command("ana", *run, code=1))
                self.assertFalse(os.path.exists(made))
                lead_to("a", "b")
                self.command("ana", *run)
                with open(made) as handle:
                    self.assertEqual(handle.read(), "a\n")
                os.unlink(made)
                key = self.connect("ana").call("requests")["requests"][0]["request"]
                self.connect("ben", "approval").call("refuse", request=key)

    def test_a_pipe_or_a_socket_as_an_argument_is_refused(self):
        self.sign_in("ana")
        os.mkfifo(os.path.join(self.folder, "pipe"))
        sock = team.socket.socket(team.socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(os.path.join(self.folder, "sock"))
        for name in ("pipe", "--file=pipe", "sock"):
            self.assertIn("is a pipe or a socket", self.command("ana", "ask", "--", "/bin/cat", name, code=2))
        self.assertEqual(self.connect("ana").call("requests")["requests"], [])
        self.command("ana", "ask", "--", "/bin/cat", "/dev/null", code=1)

    def test_a_pipe_without_a_path_is_refused(self):
        self.sign_in("ana")
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        name = "/dev/fd/%d" % reader
        self.assertIn("is a pipe or a socket", self.command("ana", "ask", "--", "/bin/cat", name, code=2,
                                                            pass_fds=(reader,)))
        # Linux resolves such a name to a path that does not exist. Here on every system:
        there, resolve = self.write("there", "x"), os.path.realpath
        with mock.patch.object(team.os.path, "realpath",
                               lambda path: "/proc/1/fd/pipe:[1]" if path in (name, there) else resolve(path)):
            with self.assertRaisesRegex(team.TeamError, "is a pipe or a socket"):
                team.command_action(["/bin/cat", name])
            with self.assertRaisesRegex(team.TeamError, "cannot be read, so an approval cannot cover it"):
                team.command_action(["/bin/cat", there])

    def test_the_command_gets_no_standard_input(self):
        self.sign_in("ana")
        run = ("run", "--", "/bin/sh", "-s")
        self.command("ana", *run, given="echo one > made", code=1)
        self.approve_next()
        self.command("ana", *run, given="echo two > made")
        self.assertFalse(os.path.exists(os.path.join(self.folder, "made")))

    def test_a_closed_standard_input_is_replaced_too(self):
        self.sign_in("ana")
        run = ("run", "--", "/bin/cat")
        self.command("ana", *run, code=1)
        self.approve_next()
        self.command("ana", *run, before=("/bin/sh", "-c", 'exec "$@" <&-', "sh"))

    def test_the_exit_status_is_the_one_of_the_command(self):
        self.sign_in("ana")
        run = ("run", "--", "/bin/sh", "-c", "exit 7")
        self.command("ana", *run, code=1)
        self.approve_next()
        self.command("ana", *run, code=7)

    @unittest.skipIf(os.geteuid() == 0, "root can read every file")
    def test_a_file_that_cannot_be_read_is_refused_with_a_reason(self):
        self.sign_in("ana")
        path = self.write("deploy.sh", "x")
        os.chmod(path, 0)
        self.assertIn("cannot be read, so an approval cannot cover it",
                      self.command("ana", "ask", "--", "/bin/sh", "deploy.sh", code=2))
        self.assertEqual(self.connect("ana").call("requests")["requests"], [])
        self.command("ana", "ask", "--", "/bin/sh", "missing", self.folder, "x" * 5000, code=1)

    def test_a_file_changed_during_the_wait_is_refused(self):
        self.sign_in("ana")
        self.write("deploy.py", "open('made', 'w')")
        out = []
        waiting = threading.Thread(target=lambda: out.append(self.command(
            "ana", "run", "--wait", "30", "--", sys.executable, "deploy.py", code=1)))
        waiting.start()
        ben = self.connect("ben", "approval")
        while not ben.call("requests")["requests"]:
            time.sleep(0.05)
        self.write("deploy.py", "open('made', 'w').write('other')")
        self.approve_next()
        waiting.join(40)
        self.assertIn("changed while this waited", out[0])
        self.assertFalse(os.path.exists(os.path.join(self.folder, "made")))
        self.assertNotIn("team.approval_used", [r["type"] for r in self.rows()])

    def test_the_approval_token_is_not_stored(self):
        self.assertIn("not stored", self.command("ana", "sign-in", self.address, code=2,
                                                 given=self.tokens["ana"]["approval"]))
        self.assertFalse(os.path.exists(os.path.join(self.folder, "ana")))
        self.command("ana", "tasks", code=2)

    def test_a_sign_in_file_others_can_read_is_refused(self):
        self.sign_in("ana")
        os.chmod(os.path.join(self.folder, "ana", "team.json"), 0o644)
        self.assertIn("mode 600", self.command("ana", "tasks", code=2))

    def test_without_the_server_nothing_runs(self):
        self.sign_in("ana")
        key = self.connect("ana").ask(action("x"))["request"]
        self.stop()
        for args in (("run", "--", "touch", "made"), ("ask", "--", "touch", "made"), ("tasks",), ("claim", "T1")):
            self.assertIn("cannot be reached", self.command("ana", *args, code=2))
        self.command("ben", "approve", key, code=2)
        self.assertFalse(os.path.exists(os.path.join(self.folder, "made")))


class PinnedServerTests(Team):
    """The administrator's file. Its path and owner are replaced here; no option can do that."""

    def setUp(self):
        super().setUp()
        self.pin = os.path.join(self.folder, "pin.json")
        self.mine = os.path.join(self.folder, "mine", "team.json")
        for name, value in (("SERVER_FILE", self.pin), ("SERVER_FILE_OWNER", os.geteuid())):
            patched = mock.patch.object(team, name, value)
            patched.start()
            self.addCleanup(patched.stop)

    def write_pin(self, **data):
        with open(self.pin, "w") as handle:
            json.dump(data, handle)
        os.chmod(self.pin, 0o644)

    def sign_in(self, address):
        team.save_sign_in({"address": address, "ca": None, "token": self.tokens["ana"]["work"]}, self.mine)

    def status(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(team.main(["--sign-in-file", self.mine, "status"]), 0)
        return out.getvalue()

    def test_a_sign_in_that_names_another_server_is_refused(self):
        self.write_pin(address=self.address)
        self.sign_in(self.address)
        self.assertIn("your account cannot change", self.status())
        self.sign_in("127.0.0.1:1")
        with mock.patch.object(team.socket, "create_connection") as opened:
            with self.assertRaisesRegex(team.TeamError, "names another server"):
                team.connect(self.mine)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(team.main(["--sign-in-file", self.mine, "sign-in", "127.0.0.1:1"]), 2)
        opened.assert_not_called()

    def test_the_ca_comes_from_the_pinned_file(self):
        ca = os.path.join(self.folder, "ca.pem")
        open(ca, "w").close()
        self.write_pin(address="tls:team.example.org:1", ca=ca)
        self.assertEqual(team._server("tls:team.example.org:1", "/elsewhere.pem"), ("tls:team.example.org:1", ca))
        self.write_pin(address="tls:team.example.org:1")
        with self.assertRaisesRegex(team.TeamError, "needs the absolute path"):
            team.pinned_server()

    def test_a_unix_address_cannot_be_pinned(self):
        self.sign_in("unix:/srv/team.sock")
        self.write_pin(address="unix:/srv/team.sock")
        with mock.patch.object(team, "TeamClient") as opened:
            with self.assertRaisesRegex(team.TeamError, "names a unix: address"):
                team.connect(self.mine)
        opened.assert_not_called()

    def test_a_file_others_can_change_is_an_error_and_not_ignored(self):
        self.sign_in(self.address)
        self.write_pin(address=self.address)
        os.chmod(self.pin, 0o664)
        with self.assertRaisesRegex(team.TeamError, "is not safe"):
            team.connect(self.mine)
        os.chmod(self.pin, 0o644)
        os.chmod(self.folder, 0o770)
        with self.assertRaisesRegex(team.TeamError, "is not safe"):
            team.connect(self.mine)
        os.chmod(self.folder, 0o700)
        team.connect(self.mine).close()
        with mock.patch.object(team, "SERVER_FILE_OWNER", os.geteuid() + 1):
            with self.assertRaisesRegex(team.TeamError, "is not safe"):
                team.connect(self.mine)
        with open(self.pin, "w") as handle:
            handle.write("{")
        with self.assertRaisesRegex(team.TeamError, "cannot be used"):
            team.connect(self.mine)

    def test_a_link_to_the_ca_in_a_folder_others_can_write_is_refused(self):
        os.mkdir(os.path.join(self.folder, "open"))
        ca, link = os.path.join(self.folder, "ca.pem"), os.path.join(self.folder, "open", "ca.pem")
        open(ca, "w").close()
        os.symlink(os.path.join("..", "ca.pem"), link)
        self.write_pin(address="tls:team.example.org:1", ca=link)
        self.assertEqual(team.pinned_server()["ca"], link)
        os.chmod(os.path.dirname(link), 0o770)
        with self.assertRaisesRegex(team.TeamError, "is not safe"):
            team.pinned_server()

    def test_without_the_file_status_says_that_approvals_do_not_hold(self):
        self.sign_in(self.address)
        out = self.status()
        self.assertIn("do NOT hold against an agent", out)
        self.assertIn("signed in as ana", out)


def tool_event(name, **tool_input):
    category = ToolCategory.SHELL if name == "Bash" else ToolCategory.OTHER
    return CoreEvent(EventKind.PRE_TOOL, "s", "test", "1", tool=ToolRef(name, category, tool_input))


class GateTests(Team):
    """``team_approval_gate``, the policy an adapter names."""

    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.folder, "team.json")
        patched = mock.patch.object(team, "sign_in_file", lambda: self.path)
        patched.start()
        self.addCleanup(patched.stop)

    def as_person(self, person):
        team.save_sign_in({"address": self.address, "ca": None, "token": self.tokens[person]["work"]}, self.path)

    def decide(self, event, *names):
        ctx = PolicyContext(ancestry=lambda: [(4242, "agent")], redactor_path="", python_path=sys.executable, env={"HOME": self.folder},
                            state_dir=self.folder)
        return decide(event, [policies.get_policy(name) for name in names or ("team_approval_gate",)], ctx).verdict

    def test_a_send_runs_once_after_a_teammates_approval(self):
        self.as_person("ana")
        send = tool_event(SEND, to="x@example.org", body="hello")
        first = self.decide(send)
        self.assertEqual(first.decision, Decision.DENY)
        ben = self.connect("ben", "approval")
        request = ben.call("requests")["requests"][0]
        self.assertIn(request["request"], first.reason)
        self.assertEqual(json.loads(request["action"])["input"], {"to": "x@example.org", "body": "hello"})
        ben.call("approve", request=request["request"])
        self.assertEqual(self.decide(tool_event(SEND, to="x@example.org", body="changed")).decision, Decision.DENY)
        self.as_person("cleo")
        self.assertEqual(self.decide(send).decision, Decision.DENY)
        self.as_person("ana")
        self.assertEqual(self.decide(send).decision, Decision.ALLOW)
        self.assertEqual(self.decide(send).decision, Decision.DENY)

    def test_the_content_of_a_file_belongs_to_the_action(self):
        self.as_person("ana")
        path = os.path.join(self.folder, "letter.txt")
        with open(path, "w") as handle:
            handle.write("one")
        send = tool_event(SEND, to="x@example.org", file_paths=[path])
        self.decide(send)
        ben = self.connect("ben", "approval")
        ben.call("approve", request=ben.call("requests")["requests"][0]["request"])
        with open(path, "w") as handle:
            handle.write("two")
        self.assertEqual(self.decide(send).decision, Decision.DENY)
        with open(path, "w") as handle:
            handle.write("one")
        self.assertEqual(self.decide(send).decision, Decision.ALLOW)

    def test_without_the_server_sends_are_refused_and_local_policies_go_on(self):
        send, both = tool_event(SEND, to="x@example.org", body="hello"), ("self_kill_guard", "team_approval_gate")
        self.assertIn("not signed in", self.decide(send).reason)
        self.as_person("ana")
        self.stop()
        verdict = self.decide(send, *both)
        self.assertEqual(verdict.decision, Decision.DENY)
        self.assertIn("cannot be reached", verdict.reason)
        self.assertEqual(self.decide(tool_event("Bash", command="ls"), *both).decision, Decision.ALLOW)
        self.assertEqual(self.decide(tool_event("Bash", command="kill 4242"), *both).decision, Decision.DENY)

    def test_in_the_daemon_it_does_not_use_the_sign_in_of_that_account(self):
        self.as_person("ana")
        send = tool_event(SEND, to="x@example.org", body="hello")
        self.decide(send)
        ben = self.connect("ben", "approval")
        ben.call("approve", request=ben.call("requests")["requests"][0]["request"])
        served = daemon.Daemon(os.path.join(self.folder, "d"), ["team_approval_gate"])
        thread = threading.Thread(target=served.serve)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(served.stop)
        worker = DaemonClient(served.socket_path, ["team_approval_gate"], lambda: [(1, "init")])
        verdict = worker.decide(send).verdict
        self.assertEqual(verdict.decision, Decision.DENY)
        self.assertIn("The daemon cannot ask for it", verdict.reason)
        self.assertEqual(worker.decide(tool_event("Bash", command="ls")).verdict.decision, Decision.ALLOW)
        self.assertEqual(self.decide(send).decision, Decision.ALLOW)        # not used up

    def test_the_claude_code_hook_takes_it(self):
        self.as_person("ana")
        script = ("import sys\nfrom bulletproof_core import team\nteam.sign_in_file = lambda: %r\n"
                  "from bulletproof_core.adapters import claude_code_hook as hook\n"
                  "sys.exit(hook.main(['team_approval_gate']))\n" % self.path)
        payload = json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": SEND,
                              "tool_input": {"to": "x@example.org", "body": "hello"}})

        def hook():
            done = subprocess.run([sys.executable, "-c", script], env=dict(_ENV, HOME=self.folder),
                                  input=payload.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            return done.returncode, done.stdout.decode() + done.stderr.decode()

        self.assertIn("deny", hook()[1])
        ben = self.connect("ben", "approval")
        ben.call("approve", request=ben.call("requests")["requests"][0]["request"])
        code, out = hook()
        self.assertEqual(code, 0)
        self.assertNotIn("deny", out)
        self.assertIn("deny", hook()[1])


if __name__ == "__main__":
    unittest.main()
