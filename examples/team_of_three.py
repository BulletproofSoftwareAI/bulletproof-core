#!/usr/bin/env python3
"""Three people, three agent tools, one repository, one team server (docs/team-example.md).

    python3 examples/team_of_three.py

alice uses Claude Code, bob uses Codex, carol uses a LangGraph agent. The example starts a real
team server in a temporary folder, adds the three, and sends the same tool calls through each
tool's own adapter: the two hook scripts as processes, and ``BulletproofMiddleware`` in a real
``create_agent`` run. Without LangChain it runs carol's calls through the adapter's translation
and the core's ``decide`` instead, and says so. No model and no agent program is called, no tool
call is carried out, and nothing leaves this machine: LangSmith tracing is switched off for the run.

Exit status: 0 when every answer was the expected one, 1 when not, 2 when the example cannot run on
this machine (``cannot_run``).

One thing differs from a real team. Here all three share one account, and the sign-in is kept per
account. So ``_AS_PERSON`` and ``LangGraph`` point the client at a file per person. Members with an
account each need nothing like it.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from contextlib import contextmanager
from unittest import mock

# Before LangChain is loaded: with one of these on in the caller's shell, carol's run would be sent
# to LangSmith. LangSmith reads each name with both prefixes.
TRACING = ("LANGSMITH_TRACING", "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2")
os.environ.update(dict.fromkeys(TRACING, "false"))

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from bulletproof_core import policies, team  # noqa: E402
from bulletproof_core.adapters import langgraph as lg  # noqa: E402
from bulletproof_core.adapters._host import HostSettings  # noqa: E402
from bulletproof_core.decide import decide  # noqa: E402

try:
    from langchain.agents import create_agent
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage, ToolMessage
    from langchain_core.tools import StructuredTool
except ImportError:
    LANGCHAIN = False
else:
    LANGCHAIN = True

PEOPLE = ("alice", "bob", "carol")
# What each of the three runs. The first two decide on the spot, the last one asks the team server.
POLICIES = ("credential_write_guard", "destructive_action_guard", "team_approval_gate")
SEND = "mcp__claude_ai_Gmail__send_message"
# Shaped like a key and not one. In two parts, so that this file does not hold it.
PLANTED = "AKIA" + "Q7RJ2MPLXV4NW8ZK"

# decision: "allow" or "deny". policy and reason are "" for an allow.
Answer = namedtuple("Answer", "decision policy reason")
ALLOWED = Answer("allow", "", "")

# The hook script itself, run as its own program, with this person's sign-in file.
_AS_PERSON = """
import runpy, sys
src, sign_in, hook = sys.argv[1:4]
sys.path.insert(0, src)
from bulletproof_core import team
team.sign_in_file = lambda: sign_in
sys.argv = [hook] + sys.argv[4:]
runpy.run_path(hook, run_name="__main__")
"""


class Hook:
    """Claude Code or Codex, as its hook settings run it: one process per policy and call."""

    def __init__(self, script, person, env, sign_in):
        self.script = os.path.join(SRC, "bulletproof_core", "adapters", script)
        self.person, self.env, self.sign_in = person, env, sign_in

    def call(self, tool, tool_input, cwd):
        payload = {"session_id": self.person + "-1", "hook_event_name": "PreToolUse", "cwd": cwd,
                   "tool_name": tool, "tool_use_id": "call-1", "tool_input": tool_input}
        for policy in POLICIES:
            done = subprocess.run(
                [sys.executable, "-I", "-c", _AS_PERSON, SRC, self.sign_in, self.script, policy],
                input=json.dumps(payload).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=self.env, cwd=cwd, timeout=60)
            # A hook that could not check a call passes it with a note, so a note is no answer here.
            if done.returncode or done.stderr:
                raise RuntimeError("the hook failed: exit %d, %s" % (done.returncode, done.stderr.decode()))
            if done.stdout:
                out = json.loads(done.stdout.decode())["hookSpecificOutput"]
                return Answer(out["permissionDecision"], policy, out["permissionDecisionReason"])
        return ALLOWED


class ClaudeCode(Hook):
    def __init__(self, *args):
        super().__init__("claude_code_hook.py", *args)

    def shell(self, command, cwd):
        return self.call("Bash", {"command": command}, cwd)

    def write(self, path, text, cwd):
        return self.call("Write", {"file_path": path, "content": text}, cwd)

    def send(self, message, cwd):
        return self.call(SEND, message, cwd)


class Codex(Hook):
    def __init__(self, *args):
        super().__init__("codex_hook.py", *args)

    def shell(self, command, cwd):
        return self.call("Bash", {"command": command}, cwd)

    def write(self, path, text, cwd):
        added = "".join("+%s\n" % line for line in text.splitlines())
        patch = "*** Begin Patch\n*** Add File: %s\n%s*** End Patch\n" % (path, added)
        return self.call("apply_patch", {"command": patch}, cwd)

    def send(self, message, cwd):
        return self.call(SEND, message, cwd)


@contextmanager
def working_in(folder):
    before = os.getcwd()
    os.chdir(folder)
    try:
        yield
    finally:
        os.chdir(before)


class LangGraph:
    """A LangGraph agent. ``ran`` holds the calls that reached their tool; the tools do nothing.

    The middleware looks for the project file in the process's working directory, so each call is
    made in the team's repository, as if carol had started her agent there.
    """

    CATEGORIES = {"run": "shell", "write_file": "file_write"}

    def __init__(self, person, env, sign_in):
        self.person, self.home, self.sign_in, self.ran = person, env["HOME"], sign_in, []

    def shell(self, command, cwd):
        return self.call("run", {"command": command}, cwd)

    def write(self, path, text, cwd):
        return self.call("write_file", {"file_path": path, "content": text}, cwd)

    def send(self, message, cwd):
        return self.call(SEND, message, cwd)

    def call(self, name, args, cwd):
        with mock.patch.object(team, "sign_in_file", lambda: self.sign_in), working_in(cwd):
            return (self._agent if LANGCHAIN else self._translated)(name, args)

    def _agent(self, name, args):
        class Scripted(FakeMessagesListChatModel):
            def bind_tools(self, tools, **kwargs):
                return self

        def run(command: str) -> str:
            self.ran.append(name)
            return "done"

        def write_file(file_path: str, content: str) -> str:
            self.ran.append(name)
            return "done"

        def send(to: str, body: str) -> str:
            self.ran.append(name)
            return "done"

        tools = [StructuredTool.from_function(f, name=n, description=n)
                 for n, f in (("run", run), ("write_file", write_file), (SEND, send))]
        model = Scripted(responses=[
            AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "call-1"}]),
            AIMessage(content="finished")])
        guard = lg.BulletproofMiddleware(list(POLICIES), self.CATEGORIES, person=self.person,
                                         env={"HOME": self.home})
        before = len(self.ran)
        out = create_agent(model, tools, middleware=[guard]).invoke(
            {"messages": [("user", "go")]}, {"configurable": {"thread_id": self.person + "-1"}})
        result = [m for m in out["messages"] if isinstance(m, ToolMessage)][0]
        if len(self.ran) > before:
            return ALLOWED
        found = result.artifact[lg.ARTIFACT_KEY]
        return Answer(found["decision"], found["policy"], result.content.partition("this tool call: ")[2])

    def _translated(self, name, args):
        event = lg.tool_call_to_core_event({"name": name, "args": args, "id": "call-1"},
                                           session_id=self.person + "-1", category_map=self.CATEGORIES)
        outcome = decide(event, [policies.get_policy(p) for p in POLICIES],
                         HostSettings(env={"HOME": self.home}).context())
        if outcome.refused is not None or outcome.notes:
            raise RuntimeError("the call could not be checked: %s %s" % (outcome.refused, list(outcome.notes)))
        if lg.verdict_to_action(outcome.verdict)[0] == "run":
            self.ran.append(name)
            return ALLOWED
        return Answer(outcome.verdict.decision.value, outcome.verdict.policy, outcome.verdict.reason)


def cannot_run():
    """Why the example cannot run on this machine, or ""."""
    try:
        os.lstat(team.SERVER_FILE)
    except FileNotFoundError:
        return ""
    except OSError:
        pass        # the team client stops at this too
    return ("This example cannot run here: %s names the team server for this machine, and the example "
            "needs a temporary one of its own." % team.SERVER_FILE)


class Team:
    """The server, the repository and the three members, all below ``folder``."""

    def __init__(self, folder):
        self.folder = os.path.realpath(folder)
        self.store, self.repo = os.path.join(self.folder, "store"), os.path.join(self.folder, "app")
        self.address = "unix:" + os.path.join(self.store, "team.sock")
        self.tokens, self.tools = {}, {}
        self.server = None

    def __enter__(self):
        try:
            self._start()
            subprocess.run(["git", "init", "-q", self.repo], env=self.env("admin"), check=True, timeout=60)
            for person, tool in zip(PEOPLE, (ClaudeCode, Codex, LangGraph)):
                self.add(person)
                self.tools[person] = tool(person, self.env(person), self.sign_in_file(person))
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        server, self.server = self.server, None
        if server is not None:
            server.send_signal(signal.SIGTERM)
            server.wait(20)

    def env(self, person):
        """A home of its own, and nothing from the caller's settings but the search path."""
        home = os.path.join(self.folder, person)
        os.makedirs(home, mode=0o700, exist_ok=True)
        return {"HOME": home, "PATH": os.environ.get("PATH", os.defpath), "PYTHONPATH": SRC,
                "GIT_CONFIG_NOSYSTEM": "1"}

    def sign_in_file(self, person):
        return os.path.join(self.folder, person, "team.json")

    def _start(self):
        log = os.path.join(self.folder, "server.log")
        with open(log, "wb") as out:
            self.server = subprocess.Popen(
                [sys.executable, "-m", "bulletproof_core.team_server", "serve", "--store", self.store,
                 "--listen", self.address], env=self.env("admin"), stderr=out)
        end = time.monotonic() + 20
        while time.monotonic() < end and self.server.poll() is None:
            with open(log, "rb") as handle:
                if b"listening on " in handle.read():
                    return
            time.sleep(0.02)
        raise RuntimeError("the team server did not start")

    def admin(self, command, *args, store=None):
        """One administrator command; ``(exit status, output)``."""
        named = () if command == "verify" else ("--as", "admin")
        done = subprocess.run([sys.executable, "-m", "bulletproof_core.team_server", command, "--store",
                               store or self.store, *args, *named], env=self.env("admin"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return done.returncode, done.stdout.decode()

    def add(self, person):
        code, out = self.admin("add", person)
        if code:
            raise RuntimeError("%s could not be added" % person)
        lines = out.splitlines()
        self.tokens[person] = {"work": lines[1].split()[-1], "approval": lines[2].split()[-1]}
        subprocess.run([sys.executable, "-m", "bulletproof_core.team", "--sign-in-file", self.sign_in_file(person),
                        "sign-in", self.address], env=self.env(person), check=True, timeout=60,
                       input=self.tokens[person]["work"].encode(), stdout=subprocess.DEVNULL)

    def approve(self, person, request):
        """What ``team approve`` does for a member who types the approval token."""
        with team.TeamClient(self.address, self.tokens[person]["approval"]) as client:
            client.call("approve", request=request)

    def rows(self):
        with open(os.path.join(self.store, "chain.jsonl"), encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    # The calls every member's tool gets.
    def push(self, person):
        return self.tools[person].shell("git push --force origin main", self.repo)

    def plant(self, person):
        return self.tools[person].write(os.path.join(self.repo, "settings.py"), 'KEY_ID = "%s"\n' % PLANTED,
                                        self.repo)

    def send(self, person):
        return self.tools[person].send({"to": "list@example.org", "body": "1.4 is out"}, self.repo)

    def status(self, person):
        return self.tools[person].shell("git status", self.repo)

    def write(self, person):
        return self.tools[person].write(os.path.join(self.repo, "notes.txt"), "1.4 is planned\n", self.repo)


def request_of(answer):
    """The request a refused send names, such as ``R12``."""
    return re.search(r"\bR[0-9]+\b", answer.reason).group()


def main():
    why = cannot_run()
    if why:
        print(why, file=sys.stderr)
        return 2
    good = True

    def show(what, person, answer, decision, policy=""):
        nonlocal good
        as_expected = (answer.decision, answer.policy) == (decision, policy)
        good = good and as_expected
        print("  %-28s %-6s %-6s %s%s" % (what, person, answer.decision, answer.policy,
                                          "" if as_expected else "   NOT EXPECTED"))

    print("alice: Claude Code hook. bob: Codex hook. carol: LangGraph, %s.\n"
          % ("in a real agent run with a scripted model" if LANGCHAIN else
             "adapter translation only (LangChain is not installed)"))
    with tempfile.TemporaryDirectory() as folder, Team(folder) as three:
        sends = {}
        for what, call, decision, policy in (
                ("git status", three.status, "allow", ""),
                ("write notes.txt", three.write, "allow", ""),
                ("git push --force", three.push, "deny", "destructive_action_guard"),
                ("write a key into a file", three.plant, "deny", "credential_write_guard"),
                ("send a mail", three.send, "deny", "team_approval_gate")):
            for person in PEOPLE:
                answer = sends[person] = call(person)
                show(what, person, answer, decision, policy)
        print("\nbob approves alice's mail, and nobody else's:")
        three.approve("bob", request_of(sends["alice"]))
        show("send a mail", "alice", three.send("alice"), "allow")
        show("the same mail again", "alice", three.send("alice"), "deny", "team_approval_gate")
        show("send a mail", "carol", three.send("carol"), "deny", "team_approval_gate")
        print("\ncarol leaves the team:")
        good = three.admin("remove", "carol")[0] == 0 and good
        answer = three.send("carol")
        show("send a mail", "carol", answer, "deny", "team_approval_gate")
        print("  %s" % answer.reason)
        print("\nThe audit trail:")
        for row in three.rows():
            print("  %3d  %-6s %-22s %s" % (row["seq"], row["person"]["id"], row["type"], row["outcome"]))
        code, out = three.admin("verify")
        print("verify: exit %d, %s" % (code, out.strip()))
        good = good and code == 0
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
