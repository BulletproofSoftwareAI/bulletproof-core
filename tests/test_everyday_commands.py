"""Everyday commands pass the shell guards untouched, and the usual ways to leak or to end the session do not.

A guard that rewrites or refuses ordinary work gets switched off: a rewritten command no longer matches a narrow
permission rule such as ``Bash(grep:*)``, so an unattended run is denied. Every command here is only judged, never run.
"""

import os
import sys
import unittest

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy
from bulletproof_core.verdict import ALLOW, Decision

SELF, PARENT = os.getpid(), os.getppid()
CHAIN = [(SELF, "python3 hook.py"), (PARENT, "claude --some-flag"), (4242, "/bin/zsh -l"), (1, "/sbin/launchd")]

TEXT_ONLY = [  # they search or show text that merely names the environment
    "grep -rn os.environ src", "grep -rnE 'os.environ|getenv' src/ tests/", 'grep -rn "os.environ\\[" . | head -20',
    "grep -rn os.environ src &", "grep -rn os.environ src > hits.txt", "grep -rn os.environ src > hits.txt &",
    "grep -rln 'os.environ' src | sort | uniq", "grep -v os.environ a.py | sort | uniq -c", "grep -rn os.environ src 2>/dev/null",
    "grep -rn os.environ src 2>&1 | tail -5", "cd app && grep -rn os.environ .", "egrep -rn 'os.environ' lib", "rg os.environ",
    "rg -n 'process.environment' src | head", "git grep -n os.environ", "git -C app grep os.environ",
    "git log -S os.environ --oneline | head", "git log --grep='os.environ'", "git --no-pager diff HEAD~1 | grep os.environ",
    "git show HEAD:a.py | grep -n os.environ", "sed -n '/os.environ/p' a.py", "sed -n '/os.environ/,+5p' a.py | head -40",
    "cat notes.environment", "cat notes.environment.txt | head", "head -20 notes.environment", "tail -5 docs/setup.environment.md",
    "cat a.py | grep os.environ | cut -d: -f1", "echo 'read os.environ once'", "echo \"use os.environ\" >> notes.md",
    "printf '%s\\n' os.environ", "grep -rn os.environ src; ls", "grep -rn os.environ src || echo none",
    "git commit -m 'read os.environ once'", "git add a.py && git commit -m 'os.environ; again'",
    "git commit -m \"$(cat <<'EOF'\nread os.environ once\n\nbecause it's slow\nEOF\n)\"",
    "cat > a.py <<'EOF'\nimport os\nprint(os.environ['HOME'])\nEOF", "cat >> notes.md <<'EOF'\nos.environ is read once\nEOF",
    "wc -c notes.environment", "grep -rnE 'os.environ.{0,3}HOME' src", "echo '{\"note\": \"os.environ\"}'", "grep -n '(os.environ)' a.py",
    "git log --pretty=oneline -S os.environ", "grep os.environ a.py &> hits.txt",
    "mkdir -p src && cat > src/a.py <<'EOF'\nimport os\nprint(os.environ['HOME'])\nEOF", "pwd; grep -rn os.environ src",
    "cat > a.py <<\"EOF\"\nimport os\nprint(os.environ['HOME'])\nEOF", "cat > a.py <<'A'\nos.environ\nA\ncat > b.py <<'B'\nos.environ\nB",
    "git commit -m \"$(cat <<\"EOF\"\nread os.environ once\nEOF\n)\" && git status",
    "cat > a.py <<'EOF'\nit's os.environ\nEOF\ngit add a.py", "git commit -m \"$(cat <<'EOF'\nread os.environ (once)\nEOF\n)\"",
    "jq '.environment' a.json", "cat a.json | jq -r .environment", "jq '.services.web.environment' c.json",
    "grep -rn '/proc/self/environ' src", "rg /proc/self/environ", "grep -rn .environment src",
    "find . -name '*.py' | xargs grep -n os.environ", "LC_ALL=C grep -rn os.environ src", "grep -rn os.environ src | awk -F: '{print $1}'",
    "cat notes.environment | jq", "jq -e '.environment' a.json", "git grep -n .environment", "sed -i 's/os.environ/os.getenv/' a.py",
    "echo 'set .environment first' >> notes.md", "git commit -m \"$(cat <<'EOF'\n1) read os.environ once (#14)\nEOF\n)\"",
    "cat > a.py <<EOF\nimport os\nos.environ\nEOF", "grep -rn self.env_name src", "grep -rn config.env_file src &", "rg msg.envelope",
    "python3 -c 'import gym.envs'", "git log -S settings.env_prefix | head", "sed -n '/self.env_name/p' a.py",
    "yq '.services.my-app.environment' docker-compose.yml", "yq '.services.my-app.env_file' docker-compose.yml", "cat my-app.environment.ts",
]
CAN_LEAK = [  # each of them can print an env file or the environment: rewritten, or refused in the background
    "echo os.environ; printenv", "grep os.environ a.py; env", "grep os.environ a.py; env | sort", "grep os.environ a.py; cat .env",
    "grep os.environ a.py | cat - .env", "cat .envrc", "cat app.env_old", "cat app.env2", "cat x.envbak", "grep KEY .envrc",
    "grep -rn os.environ .envrc", "git diff .envrc", "head -3 app.envprod", "cat .env", "cat .env | sort", "echo \"$(cat .env)\"",
    "sh -c 'cat .env'", "find . -name .env -exec cat {} \\;", "ls -a | grep .env | xargs cat", "printenv", "env | sort", "nohup cat .env",
    "cat .env &", "cat .envrc &", "cat ./.environment", "cat conf/.environment", "jq -n 'env | .environment'",
]
# Not every way to print the environment, and not every way to end the session, is recognised: a program that
# prints os.environ passes, and so does a kill that reads the session's pid from another command. This is so
# in the governance guards at 0.5.0 too. Telling them from everyday commands needs a real shell parser.
OTHERS_PROCESS = [
    "kill $(ps -eo pid,ppid,command | awk '/vite/{print $1}')", "kill $(ps -ef | grep vite | grep -v grep | awk '{print $2}')",
    "kill $(ps aux | grep '[v]ite' | awk '{print $2}')", "kill -9 $(ps -o pid=,ppid= -ax | grep node | cut -c1-6)", "kill $(lsof -ti:3000)",
    "kill -9 `lsof -ti :3000`", "lsof -ti:3000 | xargs kill", "kill $(cat server.pid)",
    "echo \"pid $(ps -o pid= -p $$)\"; kill $(lsof -ti:3000)", "echo $(echo $$) > my.pid; kill $(cat server.pid)", "pkill -f vite",
    "pkill -f 'node server.js'", 'pkill -f "[[:space:]]dev$"', "pkill -f 'webpack[[:digit:]]'", "killall node",
    "npm run dev & pid=$!; sleep 1; kill $pid", "bash -c 'sleep 100 & kill $!'", "trap 'kill $(jobs -p)' EXIT; npm test", "kill 999999",
    "kill -0 999999", "kill %1", "kill $!", "kill $(ps -eo pid,ppid,command | grep vite | grep -v claude | awk '{print $1}')",
    "kill $(ps aux | grep -v claude | grep node | awk '{print $2}')", "kill $(ps aux | awk '/vite/ && !/claude/ {print $2}')",
    "kill $(ps -eo user,pid,ppid,cmd | grep vite | awk '{print $2}')",
    "echo $(ps -eo pid,ppid,command | grep claude); kill $(cat server.pid)", "ps -eo pid,ppid,command | grep claude",
    "kill $(ps aux | grep -E 'vite|next' | grep -v grep | awk '{print $2}')", "kill $(ps aux | grep 'vite\\|next' | awk '{print $2}')",
    "kill $(ps aux | awk '/vite|next/{print $2}')", "kill $(cat /tmp/dev-$$.pid)", "kill `lsof -ti:3000`; ps aux | grep claude",
]
OWN_SESSION = [
    "kill $PPID", "kill ${PPID}", "kill ${PPID:-0}", 'kill "$PPID"', "p=$PPID; kill $p", "export p=$PPID && kill ${p}",
    "sh -c 'kill $PPID'", 'bash -c "kill $PPID"', "bash -c 'kill 0'", "sh -c 'kill -9 -1'", "kill 0", "kill -9 -1", "kill -- -1",
    f"kill {PARENT}", f"kill -9 {PARENT}", f"kill -- -{PARENT}", f"sh -c 'kill {PARENT}'", "pkill claude", "pkill -f claude",
    "pkill -f some-flag", "pkill -f '.*'", "kill $(pgrep claude)", "pgrep claude | xargs kill", "pkill -f '[[:alpha:]]laude'",
    "pkill -f 'cl[[:alpha:]]*de'", "pkill -f '[[:space:]]--some-flag'", "pkill -f 'c[[:alpha:]]aude'",
]


def judged(policy, command):
    event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="claude_code", adapter_version="0",
                      tool=ToolRef(name="Bash", category=ToolCategory.SHELL, input={"command": command}))
    # Any existing absolute file stands in for the redactor: the command is judged, never run.
    ctx = PolicyContext(ancestry=lambda: CHAIN, python_path=sys.executable, redactor_path=os.path.abspath(__file__))
    return get_policy(policy).evaluate(event, ctx)


class Everyday(unittest.TestCase):
    def each(self, policy, commands, check):
        for command in commands:
            with self.subTest(command=command):
                check(judged(policy, command))

    def test_showing_text_that_names_the_environment_is_left_alone(self):
        self.each("secret_output_guard", TEXT_ONLY, lambda v: self.assertIs(v, ALLOW))

    def test_what_can_print_the_environment_is_not(self):
        self.each("secret_output_guard", CAN_LEAK, lambda v: self.assertIn(v.decision, (Decision.MODIFY, Decision.DENY)))

    def test_stopping_another_process_is_left_alone(self):
        self.each("self_kill_guard", OTHERS_PROCESS, lambda v: self.assertIs(v, ALLOW))

    def test_a_signal_to_the_own_session_is_refused(self):
        self.each("self_kill_guard", OWN_SESSION, lambda v: self.assertEqual(v.decision, Decision.DENY))

    def test_neither_guard_touches_the_other_one_s_everyday_commands(self):
        self.each("self_kill_guard", TEXT_ONLY, lambda v: self.assertIs(v, ALLOW))
        self.each("secret_output_guard", OTHERS_PROCESS, lambda v: self.assertIs(v, ALLOW))

    def test_the_credential_refusal_recommends_no_particular_product(self):
        key = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
        for name, tool_input in (("Write", {"file_path": "/x/a.py", "content": "k = '%s'" % key}),
                                 ("mcp__m__memory_store", {"content": "k %s" % key})):
            category = ToolCategory.FILE_WRITE if name == "Write" else ToolCategory.OTHER
            event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="claude_code", adapter_version="0",
                              tool=ToolRef(name=name, category=category, input=tool_input))
            verdict = get_policy("credential_write_guard").evaluate(event, PolicyContext(
                ancestry=lambda: [], redactor_path="", python_path=""))
            self.assertEqual(verdict.decision, Decision.DENY)
            for word in ("infisical", "vault.example.com", "qdrant", "postgres", "memgraph"):
                self.assertNotIn(word, verdict.reason.lower())
            self.assertIn("secret manager", verdict.reason)

    def test_the_replay_rewords_only_what_was_recorded(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        sys.path.insert(0, os.path.join(root, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(root, "tools"))
        import replay

        self.assertEqual(list(replay.REWORDED), ["credential_write_guard"])
        with open(os.path.join(root, "tests/golden/claude_code/credential_write_guard/cases.jsonl"), encoding="utf-8") as fh:
            recorded = fh.read()
        source = replay.REWORDED["credential_write_guard"]
        self.assertEqual(len(source), 2)
        for old, new in source:
            self.assertIn(old, recorded)
            self.assertNotIn(new, recorded)


if __name__ == "__main__":
    unittest.main()
