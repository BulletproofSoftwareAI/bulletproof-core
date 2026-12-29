"""The ``self_kill_guard`` policy: unit cases and the Claude Code parity replay."""

import os
import random
import re
import subprocess
import sys
import time
import unittest
import warnings

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.policies import self_kill_guard as skg
from bulletproof_core.verdict import ALLOW, Decision

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_REPLAY = os.path.join(_ROOT, "tools", "replay.py")

SELF, PARENT, SHELL = os.getpid(), os.getppid(), 4242
CHAIN = [(SELF, "/usr/bin/python3 hook.py"), (PARENT, "claude --dangerously-skip-permissions"),
         (SHELL, "-zsh")]


def pre_tool(command, name="Bash", category=ToolCategory.SHELL, kind=EventKind.PRE_TOOL,
             framework="claude_code"):
    # claude_code: the policy runs in a short-lived hook process, CHAIN[0] (SELF).
    return CoreEvent(kind=kind, session_id="s", framework=framework, adapter_version="0",
                     tool=ToolRef(name=name, category=category, input={"command": command}))


def ctx(chain=CHAIN):
    def ancestry():
        if isinstance(chain, Exception):
            raise chain
        return list(chain)
    return PolicyContext(ancestry=ancestry, redactor_path="", python_path=sys.executable)


def evaluate(command, chain=CHAIN, **kw):
    return skg.POLICY.evaluate(pre_tool(command, **kw), ctx(chain))


class Policy(unittest.TestCase):
    def test_registered_as_a_built_in(self):
        self.assertIs(get_policy("self_kill_guard"), skg.POLICY)
        self.assertIn("self_kill_guard", policy_names())
        self.assertEqual(skg.POLICY.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_signals_to_the_chain_are_denied(self):
        for command, needle in (("kill %d" % PARENT, "this session's own process"),
                                ("kill -9 %d" % SHELL, "an ancestor of this session"),
                                ("kill -TERM -%d" % SHELL, "process group %d" % SHELL),
                                ("kill -9 -1", "broadcasts"), ("kill 0", "process group"),
                                ("kill $PPID", "`$PPID`"), ("sudo kill ${PPID}", "`$PPID`"),
                                ("pkill -f claude", "matches PID %d" % PARENT),
                                ("pkill -f dangerously-skip", "matches PID %d" % PARENT),
                                ("kill $(pgrep -x claude)", "`pgrep claude`"),
                                ("pgrep claude | xargs kill", "`pgrep claude`")):
            with self.subTest(command=command):
                v = evaluate(command)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertEqual(v.policy, "self_kill_guard")
                self.assertTrue(v.reason.startswith("BLOCKED — self-directed signal. "), v.reason)
                self.assertIn(needle, v.reason)
                self.assertIn("Your own ancestry right now: %d(python3) <- %d(claude) <- %d(-zsh)"
                              % (SELF, PARENT, SHELL), v.reason)

    def test_everything_else_is_allowed(self):
        for command in ("kill 999999", "kill -0 %d" % PARENT, "pkill -f scanner", "ls -la",
                        "echo kill", "pgrep -x claude; kill 999999", "skill %d" % PARENT,
                        "pkill -f python3"):   # only the checking process runs python3
            with self.subTest(command=command):
                self.assertIs(evaluate(command), ALLOW)

    def test_only_shell_tools_on_pre_tool(self):
        self.assertIs(evaluate("kill $PPID", name="Write", category=ToolCategory.FILE_WRITE), ALLOW)
        event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="test",
                          adapter_version="0")
        self.assertIs(skg.POLICY.evaluate(event, ctx()), ALLOW)
        # Any framework's shell tool, not only Claude Code's Bash.
        self.assertEqual(evaluate("kill $PPID", name="shell").decision, Decision.DENY)

    def test_a_failed_check_asks_once_a_verb_is_present(self):
        v = evaluate("kill $PPID", chain=OSError("ps failed"))
        self.assertEqual(v.decision, Decision.ASK)
        self.assertEqual(v.reason, "self_kill_guard failed to verify this command (OSError: ps failed). "
                         "It could NOT confirm the signal target is not this session's own "
                         "process. Confirm the target PID is foreign before approving.")
        self.assertIs(evaluate("ls", chain=OSError("ps failed")), ALLOW)   # no verb, no check

    def test_a_command_that_is_not_text_raises_as_the_guard_crashed(self):
        for command in (["kill", "1"], 7):
            with self.subTest(command=command), self.assertRaises(TypeError):
                evaluate(command)


class ReviewFindings(unittest.TestCase):
    """Claude Opus review of PR #3: in-process adapters, parse bypasses, an agent-written
    regex that backtracks, and the smaller gaps."""

    def test_in_process_the_first_entry_is_the_agent_and_is_protected(self):
        # LangGraph / Agents SDK run the policy inside the agent: os.getpid() is the agent.
        chain = [(SELF, "/usr/bin/python3 agent.py"), (PARENT, "-zsh")]
        for framework in ("langgraph", "openai_agents"):
            with self.subTest(framework=framework):
                v = skg.POLICY.evaluate(pre_tool("pkill -f python3", framework=framework), ctx(chain))
                self.assertEqual(v.decision, Decision.DENY)
                self.assertIn("matches PID %d" % SELF, v.reason)
                v = skg.POLICY.evaluate(pre_tool("kill %d" % SELF, framework=framework), ctx(chain))
                self.assertIn("PID %d is this session's own process" % SELF, v.reason)
        # A hook process (Claude Code, Codex) is not the session: its own pid is skipped.
        for framework in ("claude_code", "codex"):
            with self.subTest(framework=framework):
                self.assertIs(skg.POLICY.evaluate(pre_tool("pkill -f python3", framework=framework),
                                                  ctx(CHAIN)), ALLOW)

    def test_indirect_ppid_forms_are_denied(self):
        for command in ("p=$PPID; kill $p", "export P=${PPID}; kill -9 ${P}", "kill ${PPID:-0}",
                        "kill -TERM \"${PPID-1}\"", 'sh -c "kill $PPID"', "bash -lc 'kill -9 %d'" % PARENT,
                        'nohup zsh -c "pkill -f claude"'):
            with self.subTest(command=command):
                v = evaluate(command)
                self.assertEqual(v.decision, Decision.DENY, v)
        for command in ("kill $(cat /tmp/server.pid)", "p=12; kill $p", 'sh -c "kill 999999"',
                        "kill $$"):
            with self.subTest(command=command):
                self.assertIs(evaluate(command), ALLOW)

    def test_a_pattern_with_a_posix_class_warns_about_nothing(self):
        # re warns about a set inside a set; on the hook's stderr that reads like a failure.
        for command, decision in (('pkill -f "[[:space:]]dev$"', Decision.ALLOW), ("pkill -f 'webpack[[:digit:]]'", Decision.ALLOW),
                                  ("pkill -f '[[:alpha:]]laude'", Decision.DENY), ("pkill 'x[a&&b]'", Decision.ALLOW), ("pkill 'x[a||b]'", Decision.ALLOW), ("pkill 'x[a~~b]'", Decision.ALLOW)):
            for how in ("always", "error"):
                with self.subTest(command=command, how=how), warnings.catch_warnings(record=True) as seen:
                    warnings.simplefilter(how)
                    before = list(warnings.filters)
                    self.assertEqual(evaluate(command).decision, decision)
                    self.assertEqual([str(w.message) for w in seen], [])
                    self.assertEqual(warnings.filters, before)

    def test_escaping_for_the_warning_changes_no_verdict(self):
        for pat in ("x[a--b]", "(?x)[[a]", "a[b", "abc"):   # left as they are
            self.assertEqual(skg._quiet(pat), pat)
        # The escaped pattern is valid exactly when the pattern is, and means the same.
        rng = random.Random(3)
        parts = ["[", "]", "[[", "[:alpha:]", "^", "-", "&&", "||", "~~", "&", "|", "~", "a", "b", "c", "\\", "\\]", "\\[", "(", ")", "*", "(?i)", "(?x)", "--", "#", " "]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for _ in range(20000):
                pat = "".join(rng.choice(parts) for _ in range(rng.randint(1, 8)))
                found = []
                for p in (pat, skg._quiet(pat)):
                    try:
                        found.append([m.span() for m in re.compile(p).finditer("ab-[]&|~:c^ \\ha#")])
                    except re.error:
                        found.append(None)
                self.assertEqual(found[0], found[1], pat)

    def test_agent_patterns_are_matched_in_linear_time_and_never_downgrade_a_deny(self):
        # Before: `.*` x 10 ran over 20 s on a claude argv (the hook's timeout lets the call
        # through), and the first fix turned some denials into asks.
        long_argv = "claude -p " + "x" * 1000 + " --dangerously-skip-permissions --model opus"
        chain = [(SELF, "hook"), (PARENT, long_argv)]
        for command, expected in (("pkill -f '" + ".*" * 10 + "!'", None),
                                  ("pkill -f '" + ".?" * 26 + "!'", None),
                                  ("pkill -f '.*.*.*!'", None),
                                  ("pkill -f '.*claude.*--model.*opus.*'", Decision.DENY),
                                  ("kill $PPID; pkill -f 'a+b+c+d+e'", Decision.DENY),
                                  ("kill $PPID; sh -c \"pkill -f 'a+b+c+d+'\"", Decision.DENY),
                                  ("pkill -f 'clau?de'", Decision.DENY),
                                  ("pkill -f 'dangerously-skip-perm[a-z]+'", Decision.DENY),
                                  ("pkill -f 'my-.*-server'", None)):
            with self.subTest(command=command[:40]):
                started = time.monotonic()
                v = evaluate(command, chain=chain)
                self.assertLess(time.monotonic() - started, 1.0)
                if expected is None:
                    self.assertIs(v, ALLOW)
                else:
                    self.assertEqual(v.decision, expected)
        # The parser cuts a pattern at `(` and `|`: the empty remainder matches everything.
        self.assertEqual(evaluate("pkill -f '(a|aa)+$'", chain=chain).decision, Decision.DENY)

    def test_padded_commands_are_scanned_in_linear_time(self):
        for command in ("kill $PPID; : " + "$(" * 40000, "kill 999999; sh " + "-c" * 20000 + " x",
                        "kill 1; " + "(" * 40000 + "sh -c 'x'", "kill $(" + "`" * 40000):
            with self.subTest(command=command[:30]):
                started = time.monotonic()
                evaluate(command)
                self.assertLess(time.monotonic() - started, 2.0)

    def test_escaped_quotes_inside_a_nested_command_are_unescaped(self):
        self.assertEqual(evaluate('sh -c "kill \\"$PPID\\""').decision, Decision.DENY)

    def test_the_adapters_name_the_hook_process_frameworks(self):
        from bulletproof_core.adapters import claude_code, codex
        payload = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash",
                   "tool_input": {"command": "ls"}}
        self.assertEqual(claude_code.to_core_event(payload, "PreToolUse").framework, "claude_code")
        self.assertEqual(codex.to_core_event(payload, "PreToolUse").framework, "codex")
        self.assertEqual(skg._HOOK_PROCESS_FRAMEWORKS, frozenset({"claude_code", "codex"}))

    def test_only_pre_tool_events_are_judged(self):
        self.assertIs(evaluate("kill $PPID", kind=EventKind.POST_TOOL), ALLOW)

    def test_a_failure_inside_the_analysis_asks(self):
        v = evaluate("pkill -f claude", chain=[(SELF, "hook"), (PARENT, 12345)])
        self.assertEqual(v.decision, Decision.ASK)
        self.assertIn("self_kill_guard failed to verify this command (AttributeError", v.reason)

    def test_monitor_through_the_claude_code_adapter(self):
        from bulletproof_core.adapters.claude_code import to_core_event
        event = to_core_event({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Monitor",
                               "tool_input": {"command": "kill $PPID"}}, "PreToolUse")
        self.assertEqual(skg.POLICY.evaluate(event, ctx()).decision, Decision.DENY)


class MergeReviewFindings(unittest.TestCase):
    """Pre-merge reviews (Claude, Codex): a compile failure the guard asked on, and two
    scans that were quadratic on a padded command."""

    def test_a_pattern_that_fails_to_compile_beyond_a_syntax_error_asks(self):
        # The guard's re.search raised OverflowError here and the guard asked.
        chain = [(SELF, "hook"), (PARENT, "demo-worker")]
        v = evaluate("pkill 'example{4294967296}'", chain=chain)
        self.assertEqual(v.decision, Decision.ASK)
        self.assertIn("OverflowError", v.reason)
        # A plain syntax error was a substring match in the guard: still no ask.
        self.assertIs(evaluate("pkill 'example('", chain=chain), ALLOW)
        self.assertEqual(evaluate("pkill 'demo-wor('", chain=[(SELF, "hook"), (PARENT, "demo-wor(")])
                         .decision, Decision.DENY)

    def test_an_invalid_regex_is_also_matched_as_a_substring(self):
        # The guard matched an invalid regex as a plain substring; the literal runs read
        # the escape ``\\.`` as ``.`` and missed it (agy review).
        chain = [(SELF, "hook"), (PARENT, r"claude -p foo\.bar[")]
        self.assertEqual(evaluate(r"pkill -f 'foo\.bar['", chain=chain).decision, Decision.DENY)

    def test_many_ppid_aliases_and_targets_are_checked_in_linear_time(self):
        command = ";".join("a%d=$PPID" % i for i in range(4000)) + "; kill " + " ".join(["$a99999"] * 4000)
        started = time.monotonic()
        self.assertIs(evaluate(command), ALLOW)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(evaluate("a1=$PPID; a2=7; kill \"${a1}\"").decision, Decision.DENY)
        self.assertIs(evaluate("a1=$PPID; kill $a12 $a1x"), ALLOW)

    def test_an_unclosed_ppid_default_run_is_scanned_in_linear_time(self):
        command = "kill 1; " + " a=${PPID-" * 20000
        started = time.monotonic()
        evaluate(command)
        self.assertLess(time.monotonic() - started, 2.0)
        # The bounded form still reads an ordinary default value.
        self.assertEqual(evaluate("p=${PPID:-1}; kill $p").decision, Decision.DENY)

    def test_many_pgrep_words_are_not_scanned_quadratically(self):
        claude = [(SELF, "hook"), (PARENT, "claude")]
        for command, chain, want in (
                ("kill " + "pgrep " * 20000, None, Decision.ALLOW),
                ("echo kill " + "pgrep " * 20000 + "end", None, Decision.ALLOW),
                ("echo kill " + "$( pgrep" * 20000, None, Decision.ALLOW),
                ("kill $(pgrep x) " + "| pgrep " * 20000, None, Decision.ALLOW),
                ("echo " + "pgrep " * 20000 + "q " * 20000 + "| xargs kill", [(SELF, "hook"), (PARENT, "demo-worker")], Decision.ALLOW),
                # Round 2 (Codex, agy): a word limit turned these denials into asks.
                ("kill $(pgrep -x claude " + "pgrep " * 20000 + ")", claude, Decision.DENY),
                ("kill $(pgrep -x claude) " + "pgrep " * 20000, claude, Decision.DENY)):
            with self.subTest(command=command[:24]):
                started = time.monotonic()
                v = evaluate(command, chain=chain) if chain else evaluate(command)
                self.assertLess(time.monotonic() - started, 2.0)
                self.assertEqual(v.decision, want, v.reason)
        self.assertEqual(evaluate("kill $(pgrep -x claude)", chain=claude).decision, Decision.DENY)
        self.assertIs(evaluate("kill $(pgrep -x " + " ".join(["nginx"] * 3) + ")"), ALLOW)

    def test_fed_patterns_are_the_guard_s_once_each_in_its_order(self):
        import random
        rng = random.Random(1220)
        words = ["pgrep", "pidof", "kill", "xargs", "-u", "-x", "-f", "a", "b", "'c'", "$(", "`",
                 ")", "|", "||", ";", "-g", "-P", "/usr/bin/pgrep", "claude"]
        for _ in range(4000):
            cmd = " ".join(rng.choice(words) for _ in range(rng.choice((3, 8, 20, 40))))
            want = list(dict.fromkeys(_guard_fed_pgrep_patterns(cmd)))
            self.assertEqual(skg._fed_pgrep_patterns(cmd), want, cmd)


class MergeReviewRound2(unittest.TestCase):
    """Second pre-merge review (Claude): nested optional groups were quadratic, and a
    failure in a check the guard did not have turned the guard's deny into an ask."""

    def test_nested_optional_groups_are_read_in_linear_time(self):
        # Timed on _literal_runs itself: a command splits on ")" before a pattern is read
        # (Codex, round 3).
        for n in (10000, 30000):
            started = time.monotonic()
            self.assertEqual(skg._literal_runs("(" * n + "a" + ")?" * n), [])
            self.assertLess(time.monotonic() - started, 2.0, n)
        # An optional group still drops its text, a required one keeps it.
        self.assertEqual(skg._literal_runs("ab(cd)?ef"), ["ab", "ef"])
        self.assertEqual(skg._literal_runs("ab(c(d)?e)f"), ["ab", "c", "e", "f"])
        self.assertEqual(skg._literal_runs("a((b)c)*d"), ["a", "d"])
        self.assertEqual(skg._literal_runs(r"x(\.y)?z"), ["x", "z"])

    def test_a_deny_is_never_turned_into_an_ask(self):
        chain = [(SELF, "hook"), (PARENT, "demo-worker")]
        for command in ("kill $PPID # " + "pgrep " * 65,
                        "kill $PPID; sh -c \"pkill 'x{4294967296}'\"",
                        "kill $PPID; pkill 'x{4294967296}'"):
            with self.subTest(command=command[:32]):
                self.assertEqual(evaluate(command, chain=chain).decision, Decision.DENY)
        # With nothing found, the failure still asks.
        self.assertEqual(evaluate("sh -c \"pkill 'x{4294967296}'\"", chain=chain).decision,
                         Decision.ASK)

    def test_a_posix_looking_class_matches_everything(self):
        # Round 2 (Codex, agy): reading [[:c] as a POSIX group ran the class past Python's
        # end and required text the guard's regex did not.
        for pat in (r"[[:c][:]?[]z]?laude", r"[[.c][.]?[]z]?laude", r"[[=c][=]?[]z]?laude",
                    r"[[.].][]ab]"):
            with self.subTest(pat=pat):
                self.assertEqual(skg._literal_runs(pat), [])
        self.assertTrue(skg._pattern_matches(r"[[.].][]ab]", ".X]a"))
        self.assertEqual(evaluate("pkill -f '[[:c][:]?[]z]?laude'",
                                  chain=[(SELF, "hook"), (PARENT, "claude")]).decision, Decision.DENY)
        # A plain class is still read as Python reads it.
        self.assertEqual(skg._literal_runs("foo[.]py"), ["foo", "py"])
        self.assertEqual(skg._literal_runs("a[]b]c"), ["a", "c"])

    def test_declaration_words_are_scanned_in_linear_time(self):
        for command in (";export -x" * 20000 + " end", "kill 1; export " + "-(export " * 20000,
                        "kill 1; local " + "-;local " * 20000):
            with self.subTest(command=command[:20]):
                started = time.monotonic()
                evaluate(command)
                self.assertLess(time.monotonic() - started, 2.0)
        for command in ("export p=$PPID; kill $p", "declare -x p=$PPID; kill $p",
                        "export -x;p=$PPID q=1; kill $p"):
            with self.subTest(command=command):
                self.assertEqual(evaluate(command).decision, Decision.DENY)

    def test_a_long_parent_argv_is_split_once(self):
        cmd = "pkill" + " absent" * 20000
        started = time.monotonic()
        self.assertIs(evaluate(cmd, chain=[(SELF, "hook"), (PARENT, "/bin/sh -c " + cmd)]), ALLOW)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_a_huge_decimal_target_is_not_converted(self):
        started = time.monotonic()
        evaluate("kill " + "9" * 200000)
        self.assertLess(time.monotonic() - started, 2.0)
        # Leading zeros, in any script, still leave a small pid.
        chain = [(SELF, "hook"), (PARENT, "demo-worker")]
        for zero in ("0", "\u0660"):
            with self.subTest(zero=zero):
                self.assertEqual(evaluate("kill " + zero * 40 + str(PARENT), chain=chain).decision,
                                 Decision.DENY)


class MergeReviewRound3(unittest.TestCase):
    """Third pre-merge review (Codex): repeated work per nested command and per repeated
    pattern, a repeat count converted in quadratic time, and which failure an ask names."""

    def test_the_chain_is_formatted_once(self):
        long_parent = "/bin/sh -c " + "x " * 20000
        command = "kill -0 1; " + "sh -c 'true'; " * 3000
        started = time.monotonic()
        self.assertIs(evaluate(command, chain=[(SELF, "hook"), (PARENT, long_parent)]), ALLOW)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(skg.analyse("true", [(1, "a b")], _depth=1)[1], "")

    def test_nested_commands_share_one_split_of_the_ancestry(self):
        # Round 3 (agy): each nested -c command split the long parent argv again.
        command = "kill 1; " + "sh -c 'pkill z';" * 8000
        started = time.monotonic()
        self.assertIs(evaluate(command, chain=[(SELF, "hook"), (PARENT, "/bin/sh -c " + command)]), ALLOW)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_a_repeated_pattern_is_matched_once(self):
        claude = "claude " + "--flag " * 60000
        for command in ("pkill -f " + "absent " * 60000, "pkill -f absent; " * 30000):
            with self.subTest(command=command[:24]):
                started = time.monotonic()
                self.assertIs(evaluate(command, chain=[(SELF, "hook"), (PARENT, claude)]), ALLOW)
                self.assertLess(time.monotonic() - started, 2.0)
        # The hit still names the tool of each call.
        v = evaluate("pkill -f claude; killall claude", chain=[(SELF, "hook"), (PARENT, "claude")])
        self.assertIn("`pkill claude` matches PID", v.reason)
        self.assertIn("`killall claude` matches PID", v.reason)

    @unittest.skipIf(skg._INT_DIGITS, "this Python limits int() digits itself")
    def test_a_huge_repeat_count_asks_without_converting_it(self):
        chain = [(SELF, "hook"), (PARENT, "demo-worker")]
        started = time.monotonic()
        v = evaluate("pkill 'x{1" + "0" * 200000 + "}'", chain=chain)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(v.decision, Decision.ASK)
        self.assertIn("OverflowError", v.reason)

    @unittest.skipIf(skg._INT_DIGITS, "this Python limits int() digits itself")
    def test_a_long_count_of_leading_zeros_is_still_the_small_count(self):
        # Round 4 (Claude): {000...01} is a valid count of 1; the guard matched it.
        chain = [(SELF, "hook"), (PARENT, "claude")]
        v = evaluate("pkill 'claude{" + "0" * 200000 + "1}'", chain=chain)
        self.assertEqual(v.decision, Decision.DENY)
        # Round 4 (Codex): a count of zeros only is {0}, which matches anything.
        v = evaluate("pkill 'x{" + "0" * 4301 + "}'", chain=chain)
        self.assertEqual(v.decision, Decision.DENY)
        # A genuine overflow asks with re's own message.
        v = evaluate("pkill 'x{" + "9" * 4301 + "}'", chain=chain)
        self.assertEqual(v.decision, Decision.ASK)
        self.assertIn("OverflowError: the repetition number is too large", v.reason)
        self.assertEqual(skg._short_count(skg._REPEAT_COUNT.match("{" + "0" * 5000 + "7,0012}")),
                         "{7,0012}")
        # Round 5 (Codex, agy): braces inside a bracket class, or escaped, are literal text.
        for pat in ("claud[e{" + "0" * 5000 + "}]", "[{" + "9" * 5000 + "}]claude",
                    "claude\\{" + "9" * 5000 + "}?"):
            with self.subTest(pat=pat[:12]):
                self.assertEqual(skg._short_counts(pat), pat)
                self.assertNotEqual(evaluate("pkill -f '%s'" % pat, chain=chain).decision, Decision.ASK)
        self.assertEqual(skg._short_counts("a{" + "0" * 5000 + "3}[{]" + "{" + "0" * 4301 + "}"),
                         "a{3}[{]{0}")
        # Round 5 (Codex): re's own error order. A trailing backslash, or a syntax error
        # before a long count, makes the pattern invalid (a literal match: deny).
        for pat in ("end\\", "*a{" + "9" * 4301 + "}"):
            with self.subTest(pat=pat[:8]):
                v = evaluate("pkill -f '%s'" % pat, chain=[(SELF, "hook"), (PARENT, "claude " + pat)])
                self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(skg._short_count(skg._REPEAT_COUNT.match("{2," + "9" * 5000 + "}")),
                         "{2," + skg._PAST_REPEAT_LIMIT + "}")
        # Non-ASCII digits are literal text to re, never a count.
        self.assertIsNone(skg._REPEAT_COUNT.match("{" + "\u0661" * 5000 + "}"))

    def test_the_ask_names_the_guard_s_first_failure(self):
        # The guard asked at the pattern that could not compile; a later failure must not
        # replace it.
        chain = [(SELF, "hook"), (PARENT, "demo-worker")]
        v = evaluate("pkill 'x{4294967296}'; kill 12345", chain=chain)
        self.assertEqual(v.decision, Decision.ASK)
        self.assertIn("OverflowError", v.reason)
        if skg._INT_DIGITS:
            v = evaluate("pkill 'x{4294967296}'; kill " + "9" * (skg._INT_DIGITS + 1), chain=chain)
            self.assertEqual(v.decision, Decision.ASK)
            self.assertIn("OverflowError", v.reason)
            self.assertNotIn("ValueError", v.reason)


class LiteralRunsAreNeverNarrowerThanTheRegex(unittest.TestCase):
    # Round 3 review of e252492: bracket classes opening with ``]`` (``[^]]``), escapes
    # whose payload is longer than one character (``\x63``) and POSIX classes made the
    # literal runs demand text the regex does not, so a self-matching pattern was allowed.
    REVIEW_FORMS = (r"[^]]laude", r"[^]a]laude", r"[\]c]laude", r"[]c]laude", r"\x63laude",
                    r"\143laude", r"\u0063laude", r"\U00000063laude", r"\N{LATIN SMALL LETTER C}laude",
                    r"[[:alpha:]]laude", r"[[.c.]]laude", r"(?i)CLAUDE", r"claude|zzz", r"zzz|claude",
                    r"cl(zz)?aude", r"cl(z(q)+)*aude", r"cla(xy){0,2}ude")

    def test_the_review_forms_match_their_target(self):
        for pat in self.REVIEW_FORMS:
            with self.subTest(pat=pat):
                self.assertTrue(skg._pattern_matches(pat, "claude"), skg._literal_runs(pat))

    def test_the_review_forms_are_denied_through_the_policy(self):
        for pat in (r"[^]]laude", r"\x63laude", r"[[:alpha:]]laude"):
            with self.subTest(pat=pat):
                self.assertEqual(evaluate("pkill -f '%s'" % pat).decision, Decision.DENY)

    def test_runs_still_exclude_text_that_cannot_match(self):
        # ([[:alpha:]]laude now matches everything: pkill and Python read it differently.)
        for pat, hay in ((r"\dclaude", "zzz"), (r"[^]]laude", "zzz"), (r"\x63laude", "cxyz"),
                         (r"node[0-9]+server", "claude")):
            with self.subTest(pat=pat):
                self.assertFalse(skg._pattern_matches(pat, hay))

    def test_differential_fuzz_against_re(self):
        import random
        import re
        rng = random.Random(20261219)
        alphabet = list("claude[]^\\x0123.*?+{},:=()N") + ["[:alpha:]", "\\x63", "\\143", "\\u0063", "\\]"]
        hays = ["claude", "/usr/bin/claude", "c]laude", "xc0laude", "]]", "c", "", "clau", "a1b2c3"]
        checked = 0
        for _ in range(6000):
            pat = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 7)))
            try:
                rx = re.compile(pat)
            except (re.error, OverflowError, ValueError):
                continue
            for hay in hays + ["".join(rng.choice("claude]x0^") for _ in range(rng.randint(0, 8)))]:
                if rx.search(hay):
                    checked += 1
                    self.assertTrue(skg._pattern_matches(pat, hay),
                                    "%r matches %r by re but not by literal runs %r"
                                    % (pat, hay, skg._literal_runs(pat)))
        self.assertGreater(checked, 1000)


def _guard_fed_pgrep_patterns(cmd):
    """The v0.5.0 guard's _fed_pgrep_patterns, verbatim, as the reference."""
    import re
    pats = []
    for seg in re.split(r"[;&\n]", cmd):
        if "kill" not in seg or ("pgrep" not in seg and "pidof" not in seg):
            continue
        toks = skg._FEED_TOKEN.findall(seg)
        for i, t in enumerate(toks):
            if os.path.basename(skg._unq(t)) not in ("pgrep", "pidof"):
                continue
            j, words = i + 1, []
            while j < len(toks) and toks[j] not in ("$(", "`", ")", "|", "||"):
                words.append(toks[j])
                j += 1
            in_subst = i > 0 and toks[i - 1] in ("$(", "`") and \
                any(os.path.basename(skg._unq(x)) == "kill" for x in toks[:i - 1])
            to_xargs = j < len(toks) and toks[j] == "|" and \
                any(os.path.basename(skg._unq(x)) == "xargs" for x in toks[j + 1:]) and \
                any(os.path.basename(skg._unq(x)) == "kill" for x in toks[j + 1:])
            if not (in_subst or to_xargs):
                continue
            k = 0
            while k < len(words):
                if words[k] in skg._PGREP_VALUE_OPTS:
                    k += 2
                    continue
                if not words[k].startswith("-"):
                    pats.append(skg._unq(words[k]))
                k += 1
    return pats


class Parity(unittest.TestCase):
    def test_replay_has_zero_unlisted_differences(self):
        proc = subprocess.run([sys.executable, "-I", _REPLAY, "--guard", "self_kill_guard", "--core"],
                              capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("self_kill_guard via core policy self_kill_guard: 37 cases: identical=35 "
                      "known_diff=2 pending=0 mismatch=0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
