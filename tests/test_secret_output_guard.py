"""The ``secret_output_guard`` policy: decisions, the wrapper under real shells, parity."""

import importlib.util
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.policies import secret_output_guard as sog
from bulletproof_core.verdict import ALLOW, Decision

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_REPLAY = os.path.join(_ROOT, "tools", "replay.py")

# A stand-in redactor: replaces the canary, so a test can see the output went through it.
_STUB = "import sys\nsys.stdout.write(sys.stdin.read().replace('CANARY-SECRET', '<redacted>'))\n"


def pre_tool(command, name="Bash", category=ToolCategory.SHELL, extra=None):
    tool_input = {"command": command}
    tool_input.update(extra or {})
    return CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="test", adapter_version="0",
                     tool=ToolRef(name=name, category=category, input=tool_input))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="core-sog-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.redactor = os.path.join(self.dir, "redact-secrets.py")
        with open(self.redactor, "w") as fh:
            fh.write(_STUB)

    def evaluate(self, command, redactor=None, python=sys.executable, **kw):
        ctx = PolicyContext(ancestry=lambda: [], python_path=python,
                            redactor_path=self.redactor if redactor is None else redactor)
        return sog.POLICY.evaluate(pre_tool(command, **kw), ctx)


class Decisions(Base):
    def test_registered_as_a_built_in(self):
        self.assertIs(get_policy("secret_output_guard"), sog.POLICY)
        self.assertIn("secret_output_guard", policy_names())

    def test_secret_touching_output_is_rewritten_with_a_notice(self):
        for command in ("cat .env", "grep API_KEY config.yaml", "bash -x deploy.sh", "printenv",
                        "docker inspect web", "cat /secrets/db", "grep -A3 host app.conf"):
            with self.subTest(command=command):
                v = self.evaluate(command, extra={"timeout": 5})
                self.assertEqual(v.decision, Decision.MODIFY)
                self.assertEqual(v.notice, sog.NOTICE)
                self.assertEqual(v.updated_input["timeout"], 5)   # other input kept
                self.assertEqual(v.updated_input["command"],
                                 sog.wrap(command, sys.executable, self.redactor))

    def test_safe_or_harmless_commands_are_allowed(self):
        for command in ("ls -la", "cp .env .env.bak", "chmod 600 id_ed25519",
                        "cat .env | sha256sum", "grep -c TOKEN .env", "", "echo hello"):
            with self.subTest(command=command):
                self.assertIs(self.evaluate(command), ALLOW)
        self.assertIs(self.evaluate("cat .env", name="Read", category=ToolCategory.FILE_READ), ALLOW)

    def test_a_safe_shape_in_one_segment_does_not_exempt_another(self):
        self.assertEqual(self.evaluate("cat .env; cat .env | wc -l").decision, Decision.MODIFY)
        self.assertEqual(self.evaluate("cat ~/.ssh/id_ed25519 # shasum").decision, Decision.MODIFY)

    def test_fails_closed_without_a_redactor_or_an_absolute_interpreter(self):
        v = self.evaluate("cat .env", redactor=os.path.join(self.dir, "missing.py"))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("the redactor is missing at %s" % os.path.join(self.dir, "missing.py"), v.reason)
        v = self.evaluate("cat .env", python="python3")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("interpreter path (sys.executable) is not absolute", v.reason)

    def test_background_and_nohup_are_denied_with_instructions(self):
        for command in ("cat .env &", "nohup cat .env"):
            with self.subTest(command=command):
                v = self.evaluate(command)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertTrue(v.reason.startswith("BLOCKED: this command can print secret material, "
                                                    "and its shape cannot be\nwrapped safely"), v.reason)

    def test_a_command_that_is_not_text_raises_as_the_guard_failed_open(self):
        with self.assertRaises(TypeError):
            self.evaluate(["cat", ".env"])


class ReviewFindings(Base):
    def test_env_file_variants_with_a_word_character_suffix_are_wrapped(self):
        # ``\.env\b`` misses a name like ``app.env_old``; the guard caught some of these
        # only through a line of operator-specific file names, which the port leaves out.
        for command in ("cat ~/.config/notify.env_20261218", "cat app.env2", "tail project.envrc",
                        "cat notify-bot.env_old", "cat .env_bak", "head -5 .envrc"):
            with self.subTest(command=command):
                self.assertEqual(self.evaluate(command).decision, Decision.MODIFY)
        v = self.evaluate("nohup cat notify-bot.env_old")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertTrue(v.reason.startswith("BLOCKED: this command can print secret material"), v.reason)

    def test_envrc_variants_with_a_suffix_are_wrapped(self):
        # Round 2 nit: ``rc\b`` missed ``.envrc_old`` and ``.envrc2``.
        for command in ("cat notify-bot.envrc_old", "cat .envrc2", "tail app.envrc_bak"):
            with self.subTest(command=command):
                self.assertEqual(self.evaluate(command).decision, Decision.MODIFY)

    def test_a_listed_ending_right_after_env_is_wrapped(self):
        # The guard's left-out line also matched endings without a separator (``.envbak``),
        # so the generic pattern takes the listed ones that way too, with or without ``.txt``.
        for command in ("cat notify-bot.envbak", "cat app.envprod", "cat notes.env_old.txt"):
            with self.subTest(command=command):
                self.assertEqual(self.evaluate(command).decision, Decision.MODIFY)
        self.assertEqual(self.evaluate("nohup cat notify-bot.envbak").decision, Decision.DENY)
        # Still only when the command can emit content.
        self.assertIs(self.evaluate("ls ~/.envs"), ALLOW)

    def test_a_relative_redactor_path_fails_closed(self):
        # A relative path resolves against the shell's cwd when the wrapper runs, which
        # the session controls, so a planted redact-secrets.py there would be run.
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.dir)
        v = self.evaluate("cat .env", redactor="redact-secrets.py")
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("the redactor is missing at redact-secrets.py", v.reason)


# A name in code: something stands before the dot, and what follows is not an ending of a file name.
CODE_LINES = (
    "self.env_name", "return self.env_name)", "config.env_file: str", "msg.envelope", "gym.envs", "import gym.envs as envs",
    "settings.env_prefix", "process.envVars", "cfg.env_file = None", "f(self.env_vars, x)", "obj?.env_name", "f().env_name",
    "rows[0].env_name", "self.env_device", "self.env_oldest", "self.env_production_name", "os.environ", "notes.environment",
    "\\.env_name", "smtp.envelope_from", "self.env_rcfile", "self.env2_name", "self.env_test_dir", "self.env_nested_delimiter", "self.env_localtime",
    "from ..env_utils import x", "obj!.env_name", "{...envConfig}", "${cfg}.env_name", "*.env_name", "n = -self.env_count", "my-app.env_file", "my-app.environment",
    ".services.my-app.environment", "module.web-app.environment", "https://my-app.environment.example.com", "self.env_",
)
FILE_NAMES = (  # a name that begins with .env, one with an ending of the list
    ".envrc", ".env_old", ".env_mycompany", ".env2", ".envs/prod", "conf/.envrc", "~/.env_x", "$HOME/.envrc", "../.env_bak", ".envrc_old",
    "app.env_old", "app.env2", "app.env_2", "app.env_20261218", "app.envbak", "app.env_bak", "app.env_backup", "app.envprod", "app.env_prod",
    "app.env_production", "app.env_dev", "app.env_local", "app.env_staging", "app.env_test", "app.env_copy", "app.env_orig", "app.env_save",
    "app.env_secret", "app.env_secrets", "app.env_live", "app.envrc", "app.env_old.txt", "app.env_old2", "app.env_old_2", "app.env_prod_backup", "app.env_2026_12_18", "app.env_OLD", "app.envProd", "conf/app.env_old",
    "app.env_development", "app.env_stage", "my-bot.env_old",
)


class NamesAfterEnv(Base):
    def test_a_name_in_code_is_left_alone(self):
        for line in CODE_LINES:
            for command in ("grep -rn '%s' src" % line, 'rg "%s" src | head' % line, "git log -S '%s' &" % line,
                            "cat > a.py <<'EOF'\n%s\nEOF" % line):
                with self.subTest(command=command):
                    self.assertIs(self.evaluate(command), ALLOW)
        self.assertIs(self.evaluate("grep -rn self.env_name src"), ALLOW)

    def test_a_file_name_is_masked_however_it_is_written(self):
        for name in FILE_NAMES:
            for form in ("cat %s", "cat '%s'", 'cat "%s"', "cat /srv/x/%s", "echo $(cat %s)", "cat %s; ls", "cat a %s:", "grep -n KEY %s | head",
                         "git show HEAD:%s | cat", "cat <%s", "cat {a,%s}"):
                with self.subTest(command=form % name):
                    self.assertEqual(self.evaluate(form % name).decision, Decision.MODIFY)
            self.assertEqual(self.evaluate("cat %s &" % name).decision, Decision.DENY)

    def test_an_ending_the_shell_fills_in_counts(self):
        for name in ("app.env_*", "app.env_{old,bak}", "app.env_?ld", "app.env_$STAGE", "app.env_$(date +%F)", "app.env_`date`", "app.env*", "app.env{,_x}"):
            with self.subTest(name=name):
                self.assertEqual(self.evaluate("cat " + name).decision, Decision.MODIFY)

    def test_the_refusal_quotes_a_whole_pattern_name(self):
        reason = self.evaluate("cat app.env_old &").reason
        self.assertIn("Matched risk pattern: a file name after .env (ENV_FILE_NAME)\n", reason)

    def test_the_endings_are_the_documented_ones(self):
        with open(os.path.join(_ROOT, "tests", "golden", "KNOWN_DIFFS.md"), encoding="utf-8") as fh:
            text = " ".join(fh.read().split())
        self.assertIn(", ".join("`%s`" % e for e in sog.ENV_FILE_ENDINGS) + " or a number", text)
        self.assertIn("An env file with another ending is shown", text)
        for ending in sog.ENV_FILE_ENDINGS:
            self.assertEqual(self.evaluate("cat app.env_" + ending).decision, Decision.MODIFY)
        self.assertIs(self.evaluate("cat app.env_mycompany"), ALLOW)   # the documented limit

    def test_long_input_is_scanned_in_linear_time(self):
        for text in ("a-" * 100000, "a" * 200000, "-" + "a" * 200000, ".env_" * 40000, ".env" + "_old" * 50000 + "x", ".env" + "1" * 200000 + "x", "a-b" * 60000 + ".envx"):
            start = time.monotonic()
            sog.ENV_FILE_NAME.search(text)
            self.assertLess(time.monotonic() - start, 2)


@unittest.skipUnless(os.environ.get("BULLETPROOF_GOVERNANCE_GUARDS"),
                     "set BULLETPROOF_GOVERNANCE_GUARDS to <governance checkout at the baseline tag>/guards")
class ReleasedGuard(Base):
    def test_not_weaker_than_the_released_guard_apart_from_its_fixed_names(self):
        # The guard also masks a few fixed file names with whatever follows. They belong to one
        # operator, so they are read from the guard, and the generic endings hold for them.
        path = os.path.join(os.environ["BULLETPROOF_GOVERNANCE_GUARDS"], "secret_output_guard.py")
        spec = importlib.util.spec_from_file_location("released_secret_output_guard", path)
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        named = {p: re.findall(r"[\w-]+\w(?=\\\.env)", getattr(p, "pattern", "")) for p in guard.RISKY}
        fixed = [name for names in named.values() for name in names]
        self.assertGreaterEqual(len(fixed), 3)
        for name in fixed:
            for ending in ["", ".bak", "-old", "~", "_*", "_{a,b}", "2", "_20261218"] + [s + e for e in sog.ENV_FILE_ENDINGS for s in ("", "_")]:
                with self.subTest(ending=ending):
                    self.assertEqual(self.evaluate("cat %s.env%s" % (name, ending)).decision, Decision.MODIFY)
        rest = [p for p, names in named.items() if not names]
        self.assertEqual(len(guard.RISKY) - len(rest), 1)  # only the pattern with the fixed names is left out below
        rng, checked = random.Random(6), 0
        for _ in range(8000):
            name = "".join(rng.choice(["a", "-", "_", "/", ".env", ".", "local", "iron", "rc", "1", "~", "x-y"]) for _ in range(5))
            if any(p.search("cat " + name) for p in rest):
                checked += 1
                with self.subTest(name=name):
                    self.assertTrue(any(p.search("cat " + name) for p in sog.RISKY))
        self.assertGreater(checked, 1000)


class MergeReviewFindings(Base):
    """Pre-merge reviews (Claude, Codex): report order, the hook's relative redactor, and
    patterns that were quadratic on a padded command."""

    def test_a_command_matching_a_guard_pattern_is_reported_under_it(self):
        # The guard reported the first of its own patterns; the env-variant pattern added
        # in the port comes last, so it never takes that place.
        for command, pattern in (("nohup cat app.env_old credentials.json", "credentials\\.json"),
                                 ("cat .env_x TOKEN &", "TOKEN")):
            with self.subTest(command=command):
                v = self.evaluate(command)
                self.assertEqual(v.decision, Decision.DENY)
                line = next(x for x in v.reason.splitlines() if x.startswith("Matched risk pattern:"))
                self.assertIn(pattern, line)
                self.assertNotIn("ENV_FILE_NAME", line)
        self.assertIs(sog.RISKY[-1], sog.ENV_FILE_NAME)

    def test_a_relative_redactor_through_the_hook_fails_closed(self):
        hook = os.path.join(_ROOT, "src", "bulletproof_core", "adapters", "claude_code_hook.py")
        payload = '{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env"}}'
        proc = subprocess.run([sys.executable, "-I", hook, "secret_output_guard", "--redactor",
                               "redact-secrets.py"], input=payload.encode(), capture_output=True,
                              cwd=self.dir, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b'"permissionDecision": "deny"', proc.stdout)
        self.assertIn(b"the redactor is missing at redact-secrets.py", proc.stdout)

    def test_padded_commands_are_scanned_in_linear_time(self):
        for command in ("echo " + "grep " * 20000, "echo " + "python3 " * 20000,
                        "echo " + "docker " * 20000, "echo " + "openssl x509 " * 10000,
                        "cat .env; " + "grep " * 20000,
                        # past the risk check, with no earlier emitter, so the emitter
                        # scans run too (Codex, agy)
                        "ls .env " + "python3 " * 20000, "ls .env " + "docker -a " * 20000,
                        "ls .env " + "docker -a compose " * 10000, "docker compose " * 10000):
            with self.subTest(command=command[:20]):
                started = time.monotonic()
                self.evaluate(command)
                self.assertLess(time.monotonic() - started, 2.0)

    def test_compose_heads_are_scanned_in_linear_time(self):
        # Round 3 (Claude): every compose head searched for the next | or ; to the end.
        timings = []
        for n in (20000, 80000):
            command = "docker -a compose " * n
            started = time.monotonic()
            self.evaluate(command)
            timings.append(time.monotonic() - started)
        self.assertLess(timings[1], 2.0)
        self.assertLess(timings[1], 8 * timings[0] + 0.2)   # linear: about 4x, quadratic: 16x

    def test_monitor_through_the_claude_code_adapter(self):
        from bulletproof_core.adapters.claude_code import to_core_event
        event = to_core_event({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Monitor",
                               "tool_input": {"command": "cat .env"}}, "PreToolUse")
        ctx = PolicyContext(ancestry=lambda: [], python_path=sys.executable, redactor_path=self.redactor)
        self.assertEqual(sog.POLICY.evaluate(event, ctx).decision, Decision.MODIFY)

    def test_only_pre_tool_events_are_judged(self):
        event = CoreEvent(kind=EventKind.POST_TOOL, session_id="s", framework="claude_code",
                          adapter_version="0", tool=ToolRef(name="Bash", category=ToolCategory.SHELL,
                                                            input={"command": "cat .env"}))
        ctx = PolicyContext(ancestry=lambda: [], python_path=sys.executable, redactor_path=self.redactor)
        self.assertIs(sog.POLICY.evaluate(event, ctx), ALLOW)

    def test_a_bar_inside_a_docker_option_word_is_still_matched(self):
        # Round 2: the option word of the compose head can hold `|` or `;`.
        for command in ("docker --config='a|b' compose config", "docker -H'x;y' compose config", "docker --label=a;b compose config"):
            with self.subTest(command=command):
                self.assertEqual(self.evaluate(command).decision, Decision.MODIFY)

    def test_per_chunk_search_agrees_with_the_plain_regex(self):
        rng = random.Random(1218)
        words = ["grep", "python3", "python", "docker", "compose", "config", "exec", "openssl",
                 "x509", "-noout", "-c", "-A", "2", "-l", "-x", "|", ";", "a", "grepx", "-", "  ",
                 "-docker", "xdocker", "compose,", "composer", "--", "-f", "\n", "\t",
                 "-a|b", "-x;y", "--config='a|b'", "compose|x", "a|docker", ";config"]
        patterns = [p for p in sog.RISKY + sog.SAFE_SHAPES + sog.EMITTERS
                    if isinstance(p, (sog._PerChunk, sog._ComposeConfig))]
        self.assertEqual(len(patterns), 7)
        for _ in range(3000):
            n = rng.choice((3, 8, 40, 120, 300))
            cmd = " ".join(rng.choice(words) for _ in range(n))
            for p in patterns:
                self.assertEqual(p.search(cmd), bool(re.search(p.pattern, cmd)), (p.pattern, cmd))


class Wrapper(Base):
    """The rewritten command, run by bash and zsh: output redacted, exit code kept."""

    def run_wrapped(self, shell, command):
        wrapped = sog.wrap(command, sys.executable, self.redactor)
        return subprocess.run([shell, "-c", wrapped], capture_output=True, text=True,
                              timeout=30, cwd=self.dir)

    def test_output_goes_through_the_redactor_and_the_code_is_kept(self):
        secret = os.path.join(self.dir, ".env")
        with open(secret, "w") as fh:
            fh.write("TOKEN=CANARY-SECRET\n")
        os.chmod(secret, stat.S_IRUSR | stat.S_IWUSR)
        shells = [s for s in ("/bin/bash", "/bin/zsh", shutil.which("bash")) if s and os.path.exists(s)]
        self.assertTrue(shells)
        for shell in shells:
            with self.subTest(shell=shell):
                proc = self.run_wrapped(shell, "cat .env; echo err >&2; exit 3")
                self.assertNotIn("CANARY-SECRET", proc.stdout + proc.stderr)
                self.assertIn("TOKEN=<redacted>", proc.stdout)
                self.assertIn("err", proc.stdout)          # stderr went through the redactor too
                self.assertEqual(proc.returncode, 3)
                # A line that is just "}" cannot close the group and run outside the pipe.
                proc = self.run_wrapped(shell, "true\n} ; cat .env ; {\ntrue")
                self.assertNotIn("CANARY-SECRET", proc.stdout + proc.stderr)


class Parity(Base):
    def test_replay_is_identical(self):
        # The policy only checks that the redactor exists; the corpus records its path as
        # <REDACTOR>, so any directory holding a redact-secrets.py replays the recording.
        proc = subprocess.run([sys.executable, "-I", _REPLAY, "--guard", "secret_output_guard", "--core",
                               "--guards-dir", self.dir],
                              capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("secret_output_guard via core policy secret_output_guard: 40 cases: identical=40 "
                      "known_diff=0 pending=0 mismatch=0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
