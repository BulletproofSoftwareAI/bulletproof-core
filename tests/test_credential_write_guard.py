"""The ``credential_write_guard`` policy: decisions and the Claude Code parity replay.

Every credential-shaped value here is synthetic and structurally invalid, assembled
from parts at runtime so this file is not itself secret-bearing.
"""

import os
import random
import re
import subprocess
import sys
import time
import unittest

from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
from bulletproof_core.policies import PolicyContext, get_policy, policy_names
from bulletproof_core.policies import credential_write_guard as cwg
from bulletproof_core.verdict import ALLOW, Decision

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_REPLAY = os.path.join(_ROOT, "tools", "replay.py")

FAKE_HEX64 = "0123456789abcdef" * 4
FAKE_AWS = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
FAKE_GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
CTX = PolicyContext(ancestry=lambda: [], redactor_path="", python_path=sys.executable)


def evaluate(tool_input, name="Write", category=ToolCategory.FILE_WRITE):
    event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="test", adapter_version="0",
                      tool=ToolRef(name=name, category=category, input=tool_input))
    return cwg.POLICY.evaluate(event, CTX)


class Decisions(unittest.TestCase):
    def test_registered_as_a_built_in(self):
        self.assertIs(get_policy("credential_write_guard"), cwg.POLICY)
        self.assertIn("credential_write_guard", policy_names())
        self.assertEqual(cwg.POLICY.kinds, frozenset({EventKind.PRE_TOOL}))

    def test_a_credential_in_a_file_write_is_denied_without_its_value(self):
        for name, category, tool_input in (
                ("Write", ToolCategory.FILE_WRITE, {"file_path": "/w/c.py", "content": 'ID = "%s"\n' % FAKE_AWS}),
                ("Edit", ToolCategory.FILE_EDIT, {"file_path": "/w/c.sh", "new_string": "export GH=%s\n" % FAKE_GH}),
                ("MultiEdit", ToolCategory.FILE_EDIT,
                 {"file_path": "/w/c.py", "edits": [{"new_string": "b = 1"}, {"new_string": 'token = "%s"' % FAKE_HEX64}]}),
                ("NotebookEdit", ToolCategory.FILE_EDIT, {"notebook_path": "/w/n.ipynb", "new_source": 'API_KEY="%s"' % FAKE_HEX64}),
                ("write_file", ToolCategory.FILE_WRITE, {"file_path": "/w/x.env", "content": 'API_KEY="%s"\n' % FAKE_HEX64})):
            with self.subTest(tool=name):
                v = evaluate(tool_input, name, category)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertEqual(v.policy, "credential_write_guard")
                self.assertTrue(v.reason.startswith("BLOCKED: this write would put credential material into a file.\n\n"))
                for value in (FAKE_AWS, FAKE_GH, FAKE_HEX64):
                    self.assertNotIn(value, v.reason)

    def test_a_credential_into_any_memory_store_is_denied(self):
        for name in ("mcp__claude-memory__memory_store", "mcp__plugin_x_y__memory_store"):
            with self.subTest(name=name):
                v = evaluate({"content": "the key is %s" % FAKE_AWS, "project": "p"}, name, ToolCategory.MCP)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertIn("into the memory system.", v.reason)
                self.assertIn("Target: memory_store (project=p, type=fact)", v.reason)

    def test_placeholders_indirection_prose_and_other_tools_are_allowed(self):
        for tool_input in ({"file_path": "/w/d.md", "content": 'AWS_ID = "AKIAIOSFODNN7EXAMPLE"\n'},
                           {"file_path": "/w/.env.example", "content": 'API_KEY="your-api-key-here"\n'},
                           {"file_path": "/w/c.py", "content": 'API_KEY = os.environ["API_KEY"]\n'},
                           {"file_path": "/w/c.sh", "content": 'DB_PASSWORD="${DB_PASSWORD:?set it}"\n'},
                           {"file_path": "/w/SBOM.md", "content": "sha256: %s\n" % FAKE_HEX64},
                           {"file_path": "/w/doc.md", "content": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n"},
                           {"file_path": "/w/e", "content": ""}, {"file_path": "/w/e", "content": 7}):
            with self.subTest(tool_input=tool_input):
                self.assertIs(evaluate(tool_input), ALLOW)
        self.assertIs(evaluate({"command": 'echo "%s"' % FAKE_HEX64}, "Bash", ToolCategory.SHELL), ALLOW)
        self.assertIs(evaluate({"query": FAKE_AWS}, "mcp__claude-memory__memory_recall", ToolCategory.MCP), ALLOW)
        self.assertIs(evaluate({"content": FAKE_AWS}, "mcp__notes__append", ToolCategory.MCP), ALLOW)

    def test_the_report_is_capped_at_eight_findings(self):
        content = "".join('SVC%d_TOKEN="%s"\n' % (i, FAKE_HEX64[i:] + FAKE_HEX64[:i]) for i in range(10))
        v = evaluate({"file_path": "/w/many.env", "content": content})
        self.assertEqual(v.reason.count("assigned-secret-literal  (line "), 8)
        self.assertIn("\n  ... and 2 more\n", v.reason)


class OtherFrameworkPayloads(unittest.TestCase):
    # Review finding: a file tool whose payload is not under Claude Code's key names was
    # allowed unchecked. The text-editor tool shape (file_text, new_str, path) is read too.
    def test_text_editor_shaped_writes_are_checked(self):
        for tool_input in ({"command": "create", "path": "/w/x.env", "file_text": 'API_KEY="%s"\n' % FAKE_HEX64},
                           {"command": "str_replace", "path": "/w/c.py", "old_str": "x", "new_str": 'ID = "%s"' % FAKE_AWS}):
            with self.subTest(command=tool_input["command"]):
                v = evaluate(tool_input, "str_replace_based_edit_tool", ToolCategory.FILE_WRITE)
                self.assertEqual(v.decision, Decision.DENY)
                self.assertIn("Target: %s" % tool_input["path"], v.reason)
                for value in (FAKE_AWS, FAKE_HEX64):
                    self.assertNotIn(value, v.reason)

    def test_a_match_cannot_span_two_fields_and_mask_a_later_secret(self):
        # Round 2 nit: fields are joined with "\n", which ``\s*`` crosses. "token =" ending
        # one field let an assignment match run into the next field, swallow the opening
        # quote of a real secret there, and hide it from every later match.
        # (Round 2, Codex: the dangling "token =" must come BEFORE the secret in the
        # joined text, or the whole-text scan finds the secret on its own.)
        masked = {"file_path": "/w/c.py",
                  "edits": [{"new_string": "token ="},
                            {"new_string": '"abc ; api_key = "%s"' % FAKE_HEX64}]}
        self.assertEqual(cwg._scan("\n".join(cwg.written_parts(masked)),
                                   [(0, len("\n".join(cwg.written_parts(masked))))]), [])
        v = evaluate(masked, "multi_edit", ToolCategory.FILE_EDIT)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("assigned-secret-literal", v.reason)
        self.assertNotIn(FAKE_HEX64, v.reason)
        # Inside ONE field the text is scanned as the guard scanned it: unchanged.
        one = 'token =\n"abc ; api_key = "%s"' % FAKE_HEX64
        self.assertEqual(cwg.findings(one), cwg.findings(one, [(0, len(one))]))

    def test_old_str_alone_is_not_what_gets_written(self):
        v = evaluate({"command": "str_replace", "path": "/w/c.py", "old_str": 'ID = "%s"' % FAKE_AWS, "new_str": "ID = env()"},
                     "str_replace_based_edit_tool", ToolCategory.FILE_EDIT)
        self.assertIs(v, ALLOW)


class MergeReviewFindings(unittest.TestCase):
    """Pre-merge reviews (Claude, Codex, agy): field order, the Target line on Claude Code,
    and scans that were quadratic in the written text."""

    def evaluate_cc(self, tool_input, name="Write", category=ToolCategory.FILE_WRITE):
        event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="claude_code",
                          adapter_version="0", tool=ToolRef(name=name, category=category, input=tool_input))
        return cwg.POLICY.evaluate(event, CTX)

    def test_a_write_the_guard_denied_is_reported_as_the_guard_reported_it(self):
        # Round 2 (Codex): the per-field scan appended a finding to a denial the guard had
        # already made, which changed the reason's bytes.
        tool_input = {"file_path": "x", "edits": [
            {"new_string": "%s\ntoken =" % FAKE_AWS},
            {"new_string": '"abc ; api_key = "%s"' % FAKE_HEX64}]}
        v = self.evaluate_cc(tool_input, "MultiEdit", ToolCategory.FILE_EDIT)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("aws-access-key-id  (line 1 of the new content)", v.reason)
        self.assertNotIn("assigned-secret-literal", v.reason)

    def test_text_editor_keys_never_change_a_report_the_guard_made(self):
        # Round 3 (Codex): file_text beside content added its findings to the guard's.
        tool_input = {"file_path": "/w/x", "content": "token=" + FAKE_HEX64[:32],
                      "file_text": "password=" + FAKE_HEX64[:32]}
        v = self.evaluate_cc(tool_input)
        self.assertEqual(v.decision, Decision.DENY)
        self.assertNotIn("line 2", v.reason)
        self.assertEqual(cwg.findings(tool_input["content"]),
                         [(n, 1) for n, _ in cwg.findings(tool_input["content"])])
        # With nothing in the guard's text, the text-editor keys still deny.
        v = self.evaluate_cc({"file_path": "/w/x", "content": "prose", "file_text": "password=" + FAKE_HEX64[:32]})
        self.assertEqual(v.decision, Decision.DENY)

    def test_a_match_the_guard_made_across_its_own_fields_is_kept(self):
        # The text-editor keys used to sit between new_source and the edits, splitting it.
        tool_input = {"new_source": "token =", "file_text": "ordinary prose",
                      "edits": [{"new_string": '"%s"' % FAKE_HEX64}]}
        self.assertEqual(evaluate(tool_input, "NotebookEdit", ToolCategory.FILE_EDIT).decision, Decision.DENY)
        self.assertEqual(cwg.written_parts(tool_input),
                         ["token =", '"%s"' % FAKE_HEX64, "ordinary prose"])

    def test_the_target_line_on_claude_code_is_the_guard_s(self):
        tool_input = {"path": "/tmp/c.py", "content": 'ID = "%s"\n' % FAKE_AWS}
        self.assertIn("Target: ?\n", self.evaluate_cc(tool_input).reason)
        self.assertIn("Target: /tmp/c.py\n", evaluate(tool_input).reason)

    def test_only_pre_tool_events_are_judged(self):
        event = CoreEvent(kind=EventKind.POST_TOOL, session_id="s", framework="test", adapter_version="0",
                          tool=ToolRef(name="Write", category=ToolCategory.FILE_WRITE,
                                       input={"content": 'ID = "%s"\n' % FAKE_AWS}))
        self.assertIs(cwg.POLICY.evaluate(event, CTX), ALLOW)

    def test_padded_text_is_scanned_in_linear_time(self):
        header = "-----BEGIN " + "PRIVATE KEY-----\n"
        for content in ("pwd=" * 40000 + "!\nAWS_ID=\"%s\"\n" % FAKE_AWS,
                        "token=" * 40000 + "!",
                        'pwd="' + "${a:?" * 40000 + '!"',
                        header * 40000,
                        header.strip() * 40000,
                        header.strip() * 20000 + "\n" + "A" * 400000 + "\n",
                        (FAKE_AWS + " " + "x" * 20 + "\n") * 20000):
            with self.subTest(content=content[:16]):
                started = time.monotonic()
                evaluate({"file_path": "/tmp/x", "content": content})
                self.assertLess(time.monotonic() - started, 3.0)

    def test_the_linear_scans_agree_with_the_regexes(self):
        rng = random.Random(1219)
        bare = next(p for n, p, _ in cwg.ASSIGNMENT_PATS if n == "assigned-secret-bare")
        pieces = ["pwd", "token", "tok", "api_key", "=", " = ", "abcdefghij", "0123456789", "+/",
                  "\n", " ", "\t", "!", "x", "-", "_", "PASSWORD", "ſ", "K"]
        for _ in range(4000):
            text = "".join(rng.choice(pieces) for _ in range(rng.choice((4, 12, 40, 120))))
            start = rng.randrange(0, len(text) + 1)
            end = rng.randrange(start, len(text) + 1)
            want = [(m.start(), m.group(1)) for m in bare.finditer(text, start, end)]
            self.assertEqual(list(cwg._bare_matches(text, start, end)), want, (text, start, end))
        exp = ["${", "a", "B_1", ":?", ":+", ":-", "}", "$", "{", "x", "\n", "os.environ", " "]
        for _ in range(4000):
            v = "".join(rng.choice(exp) for _ in range(rng.choice((2, 6, 20))))
            self.assertEqual(cwg._indirection(v), bool(cwg.INDIRECTION_RE.search(v)), v)
        lines = ["AAAA" * 10, "AB==", "A B", "-----END", "", "Comment: x", ":", "-----X", "\r\n", "\n",
                 "\r", "\x0b", "\x1c", "\x1f", "\u2028", "\u00a0", " ", "\t", "-----BEGIN PRIVATE KEY-----"]
        for _ in range(2000):
            text = "".join(rng.choice(lines) for _ in range(rng.choice((5, 30, 60, 200))))
            bodies = cwg._KeyBodies(text)   # one instance, many positions: the caches are shared
            for pos in sorted(rng.randrange(0, len(text) + 1) for _ in range(8)):
                want = _guard_has_key_body(text[pos:])
                self.assertEqual(bodies(pos), want, (text, pos))
                self.assertEqual(cwg.has_key_body(text[pos:]), want, (text, pos))
            if text:
                idx = rng.randrange(0, len(text))
                self.assertEqual(cwg._Lines(text)(idx), cwg.line_of(text, idx))


def _guard_has_key_body(after_header, min_b64=120):
    """The v0.5.0 guard's has_key_body, verbatim, as the reference."""
    body_chars = 0
    for line in after_header.splitlines()[:20]:
        s = line.strip()
        if s.startswith("-----END"):
            break
        if not s or s.startswith("-----") or ":" in s:
            continue
        if re.fullmatch(r"[A-Za-z0-9+/=]+", s):
            body_chars += len(s)
            if body_chars >= min_b64:
                return True
    return body_chars >= min_b64


class Parity(unittest.TestCase):
    def test_replay_is_identical(self):
        proc = subprocess.run([sys.executable, "-I", _REPLAY, "--guard", "credential_write_guard", "--core"],
                              capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("credential_write_guard via core policy credential_write_guard: 52 cases: identical=52 "
                      "known_diff=0 pending=0 mismatch=0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
