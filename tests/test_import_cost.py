"""The hook's import path stays cheap: no dataclasses, inspect, typing, subprocess or
contextlib.

``subprocess`` (which imports ``contextlib``) is loaded only once a policy reads
``ancestry``; the hook itself never imports ``contextlib`` (it swaps ``sys.stdout``
itself).

The built-in guards keep what only some decisions need out of the import: an
ordinary command or write (the bench's ``ls -la`` and ``x = 1``) loads no
``shlex``, ``bisect`` or ``math`` and compiles none of a guard's ``LazyPattern``
patterns. An interpreter that cannot cache bytecode between
hook calls (Apple's ``/usr/bin/python3`` under ``-I`` ships no stdlib bytecode and
writes none) compiles each of those modules from source, and runs every
module-level ``re.compile``, on every call. The positive controls show the same
probe does see them load once a decision needs them.

Each check runs in a fresh ``python -I`` interpreter and reads ``sys.modules``
afterwards, so it guards the start-up cost without timing anything. It runs
under ``sys.executable`` and under ``/usr/bin/python3`` and ``python3`` when
they exist and are at least 3.9.
"""

import json
import os
import shutil
import subprocess
import sys
import unittest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC = os.path.join(_ROOT, "src")

# What the hook used to pull in on every call (bench/baseline.json, core_imports).
HEAVY = ("dataclasses", "inspect", "typing", "subprocess")
# HEAVY plus what running a policy used to load.
WATCH = HEAVY + ("contextlib",)

_PROBE = '''
import sys
at_start = set(sys.modules)   # what this interpreter loads by itself is not the core's
import json, os
sys.path.insert(0, {src!r})
mode = sys.argv[1]
import bulletproof_core.adapters.claude_code_hook as hook
if mode != "import":
    from bulletproof_core import policies
    from bulletproof_core.verdict import Decision, Verdict
    from bulletproof_core.events import EventKind

    class Probe:
        name = "_probe"
        kinds = frozenset({{EventKind.PRE_TOOL}})

        def evaluate(self, event, ctx):
            chain = ctx.ancestry() if mode == "ancestry" else []
            return Verdict(Decision.DENY, reason="pids %d" % len(chain), policy=self.name)

    # Direct write, not policies.register(): register() loads inspect, and this process measures the hook path.
    policies._POLICIES[Probe.name] = Probe()
    policy = "_probe" if mode != "unknown_policy" else "_not_registered"
    hook.main([policy])
    sys.stdout.write("\\n")
own = [m for m in {heavy!r} if m in sys.modules and m not in at_start]
sys.stdout.write("LOADED " + json.dumps([own, [m for m in {heavy!r} if m in at_start]]) + "\\n")
'''

_PAYLOAD = json.dumps({
    "session_id": "sess-1",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "ls"},
    "tool_use_id": "toolu-1",
}).encode("utf-8")


def _interpreters():
    found = [sys.executable]
    for candidate in ("/usr/bin/python3", shutil.which("python3")):
        if not candidate or not os.path.isfile(candidate):
            continue
        if os.path.realpath(candidate) in (os.path.realpath(p) for p in found):
            continue
        ok = subprocess.run([candidate, "-I", "-c", "import sys; print(sys.version_info >= (3, 9))"],
                            capture_output=True, text=True, timeout=30).stdout.strip()
        if ok == "True":
            found.append(candidate)
    return found


class ImportCostTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.interpreters = _interpreters()
        cls.probe = _PROBE.format(src=_SRC, heavy=WATCH)

    def _run(self, python, mode):
        proc = subprocess.run([python, "-I", "-c", self.probe, mode], input=_PAYLOAD,
                              capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        lines = proc.stdout.decode("utf-8").splitlines()
        self.assertTrue(lines and lines[-1].startswith("LOADED "), lines)
        loaded, self.preloaded = json.loads(lines[-1][len("LOADED "):])
        return lines[:-1], loaded

    def test_bare_interpreter_loads_none_of_them(self):
        # Control: the probes leave out what the interpreter loads by itself (a .pth
        # file can import one of these), so a module it preloads is one they cannot
        # watch; that shows here as a skip, not as a pass.
        for python in self.interpreters:
            with self.subTest(python=python):
                out = subprocess.run(
                    [python, "-I", "-c", "import sys; print([m for m in %r if m in sys.modules])"
                     % (WATCH,)], capture_output=True, text=True, timeout=60).stdout.strip()
                if out != "[]":
                    self.skipTest("%s loads %s at start-up: not watched" % (python, out))

    def test_importing_the_hook_loads_none_of_them(self):
        for python in self.interpreters:
            with self.subTest(python=python):
                self.assertEqual(self._run(python, "import")[1], [])

    def test_unknown_policy_call_loads_none_of_them(self):
        for python in self.interpreters:
            with self.subTest(python=python):
                self.assertEqual(self._run(python, "unknown_policy")[1], [])

    def test_policy_call_without_ancestry_loads_none_of_them(self):
        for python in self.interpreters:
            with self.subTest(python=python):
                out, loaded = self._run(python, "no_ancestry")
                self.assertIn('"permissionDecision": "deny"', "\n".join(out))
                self.assertEqual(loaded, [])

    def test_ancestry_still_works_and_is_what_loads_subprocess(self):
        # Positive control: the probe does see a lazy import when one happens.
        for python in self.interpreters:
            with self.subTest(python=python):
                out, loaded = self._run(python, "ancestry")
                self.assertRegex("\n".join(out), r"pids [1-9]")
                self.assertEqual(loaded, [m for m in ("subprocess", "contextlib")   # subprocess imports contextlib
                                          if m not in self.preloaded])


# Runs one built-in guard through the hook, as governance's launcher does, then reports
# what it loaded and every LazyPattern the guard holds (at module level, in its lists
# and tuples, and on the objects in them) and whether each is compiled.
_GUARD_PROBE = '''
import sys
at_start = set(sys.modules)   # what this interpreter loads by itself is not the core's
import json
sys.path.insert(0, {src!r})
policy, redactor = sys.argv[1], sys.argv[2]
import bulletproof_core.adapters.claude_code_hook as hook
from bulletproof_core.policies.base import LazyPattern
args = [policy] + (["--redactor", redactor] if redactor else [])
import io
stderr, sys.stderr = sys.stderr, io.StringIO()   # the hook's notes, not the launcher's
try:
    hook.main(args)
finally:
    notes, sys.stderr = sys.stderr.getvalue(), stderr
sys.stdout.write("\\n")
module = sys.modules["bulletproof_core.policies." + policy]
names = dict(vars(module))

def walk(label, value, depth=0):
    if isinstance(value, LazyPattern):
        yield label, value
    elif isinstance(value, (list, tuple)) and depth < 2:
        for i, item in enumerate(value):
            for found in walk("%s[%d]" % (label, i), item, depth + 1):
                yield found
    elif type(value).__module__ == module.__name__ and hasattr(value, "__dict__") and depth < 2:
        for key, item in sorted(vars(value).items()):
            if isinstance(item, LazyPattern):
                yield "%s.%s" % (label, key), item

found = [(label, p) for name, value in sorted(names.items()) for label, p in walk(name, value)]
state = {{
    "loaded": [m for m in {watch!r} if m in sys.modules and m not in at_start],
    "preloaded": [m for m in {watch!r} if m in at_start],
    "lazy": [label for label, _ in found],
    "compiled": [label for label, p in found if p._compiled is not None],
    "notes": notes,
}}
sys.stdout.write("STATE " + json.dumps(state) + "\\n")
'''

_BENIGN_WRITE = {"tool_name": "Write", "tool_input": {"file_path": "/w/a.py", "content": "x = 1\n"}}
# A path: looks_secret() runs the placeholder, indirection (the words, then the plain
# $VAR shape; the ${VAR:?...} one only for a value ending in `}`) and shell-fragment
# checks on it, then the path check passes it.
_CANDIDATE_WRITE = {"tool_name": "Write",
                    "tool_input": {"file_path": "/w/a.py", "content": 'password = "/usr/local/share/app"\n'}}

# Every LazyPattern each guard holds, as the probe names them. A pattern turned back
# into an eager re.compile drops out of this list, so the test notices.
_LAZY = {
    "self_kill_guard": [],
    "secret_output_guard": [
        "EMITTERS[8]._head", "EMITTERS[8]._tail", "EMITTERS[10]._head", "EMITTERS[10]._tail",
        "RISKY[12]._head", "RISKY[12]._tail", "SAFE_SHAPES[2]._head", "SAFE_SHAPES[2]._tail",
        "SAFE_SHAPES[6]._head", "SAFE_SHAPES[6]._tail", "_SEGMENT_SPLIT", "_TRAILING_COMMENT"],
    "credential_write_guard": [
        "_B64_LINE", "_INDIRECTION_EXPANSION", "_INDIRECTION_PLAIN", "_INDIRECTION_WORDS",
        "_LINE_BREAK", "_NON_SPACE", "_NOT_B64"],
}


def _hook_payload(call):
    return json.dumps(dict(call, session_id="sess-1", hook_event_name="PreToolUse",
                           tool_use_id="toolu-1")).encode("utf-8")


class GuardImportCostTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.interpreters = _interpreters()
        cls.probe = _GUARD_PROBE.format(src=_SRC, watch=WATCH + ("shlex", "bisect", "math"))

    def _state(self, python, policy, call, redactor=""):
        proc = subprocess.run([python, "-I", "-c", self.probe, policy, redactor],
                              input=_hook_payload(call), capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        hook_out, sep, trailer = proc.stdout.rpartition(b"\nSTATE ")
        self.assertTrue(sep, proc.stdout)
        state = json.loads(trailer.decode("utf-8"))
        # The hook notes on stderr any policy that raised (and passes): none may. The
        # process's own stderr is not checked: an interpreter's site set-up or a
        # launcher may write there before the probe starts.
        self.assertEqual(state["notes"], "")
        return hook_out.decode("utf-8"), state

    def _assert_loaded(self, state, expected):
        """``expected`` was loaded by the call, apart from what the interpreter had loaded itself."""
        self.assertEqual(state["loaded"], [m for m in expected if m not in state["preloaded"]])

    def test_ordinary_calls_load_and_compile_nothing_lazy(self):
        cases = (("self_kill_guard", {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}),
                 ("secret_output_guard", {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}),
                 ("credential_write_guard", _BENIGN_WRITE))
        for python in self.interpreters:
            for policy, call in cases:
                with self.subTest(python=python, policy=policy):
                    out, state = self._state(python, policy, call)
                    self.assertEqual(out, "")   # allowed: no output
                    self.assertEqual(state["loaded"], [])
                    self.assertEqual(state["lazy"], _LAZY[policy])
                    self.assertEqual(state["compiled"], [])

    def test_a_rewritten_command_loads_shlex(self):
        # Positive control for secret_output_guard: the same probe sees the lazy parts load.
        call = {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}
        for python in self.interpreters:
            with self.subTest(python=python):
                # Any absolute file that exists stands in for the redactor: it is only quoted.
                out, state = self._state(python, "secret_output_guard", call, redactor=python)
                self.assertIn('"updatedInput"', out)
                self._assert_loaded(state, ["shlex"])

    def test_a_candidate_value_compiles_the_lazy_checks(self):
        # Positive control for credential_write_guard.
        for python in self.interpreters:
            with self.subTest(python=python):
                out, state = self._state(python, "credential_write_guard", _CANDIDATE_WRITE)
                self.assertEqual(out, "")   # a path: allowed
                self.assertEqual(state["compiled"], ["_INDIRECTION_PLAIN", "_INDIRECTION_WORDS"])
                self.assertEqual(state["loaded"], [])

    def test_a_finding_loads_bisect_and_math(self):
        # Positive control: the entropy test needs math, the finding's line number bisect.
        key = "AKIA" + "Q7RJ2MPLXV4NW8ZK"   # the AWS key-id shape, split so no scanner reads it
        call = {"tool_name": "Write", "tool_input": {"file_path": "/w/c.py", "content": 'ID = "%s"\n' % key}}
        for python in self.interpreters:
            with self.subTest(python=python):
                out, state = self._state(python, "credential_write_guard", call)
                self.assertIn('"permissionDecision": "deny"', out)
                self._assert_loaded(state, ["bisect", "math"])


class PublicNamesTest(unittest.TestCase):
    """The guards' public patterns and lists stay plain module attributes that the
    guard itself uses, so a caller that rebinds or changes one changes its decisions;
    only private patterns are ``LazyPattern``."""

    def setUp(self):
        from bulletproof_core.policies import credential_write_guard, secret_output_guard   # src/: tests/__init__

        self.cwg, self.sog = credential_write_guard, secret_output_guard

    def test_public_names_are_compiled_patterns_and_lists(self):
        import re

        for module, name, kind in ((self.cwg, "PLACEHOLDER_RE", re.Pattern),
                                   (self.cwg, "INDIRECTION_RE", re.Pattern),
                                   (self.cwg, "SHELL_FRAGMENT_RE", re.Pattern),
                                   (self.cwg, "PATH_LIKE_RE", re.Pattern),
                                   (self.cwg, "ASSIGNMENT_PATS", list),
                                   (self.sog, "EMITTERS", list),
                                   (self.sog, "UNSAFE_TO_WRAP", list),
                                   (self.sog, "RISKY", list),
                                   (self.sog, "SAFE_SHAPES", list)):
            with self.subTest(name=name):
                self.assertIsInstance(vars(module)[name], kind)
        for _, pattern, group in self.cwg.ASSIGNMENT_PATS:
            self.assertIsInstance(pattern, re.Pattern)
            self.assertEqual(group, 1)
        self.assertEqual(len(self.sog.EMITTERS), 18)
        tracing = (self.sog.RISKY[0].pattern, self.sog.RISKY[0].flags)
        self.assertEqual((self.sog.EMITTERS[17].pattern, self.sog.EMITTERS[17].flags), tracing)

    def test_every_lazy_pattern_compiles(self):
        # A typo in a rarely reached pattern would otherwise surface only at its first use.
        from bulletproof_core.policies.base import LazyPattern

        seen = 0
        for module in (self.cwg, self.sog):
            for name, value in list(vars(module).items()):
                items = value if isinstance(value, list) else [value]
                for item in items:
                    for p in [item] + [getattr(item, a, None) for a in ("_head", "_tail")] + list(
                            item if isinstance(item, tuple) else ()):
                        if isinstance(p, LazyPattern):
                            seen += 1
                            with self.subTest(module=module.__name__, name=name, pattern=p.pattern[:40]):
                                p.compiled()
        self.assertEqual(seen, sum(len(v) for v in _LAZY.values()))

    def test_a_rebound_placeholder_pattern_is_the_one_the_guard_uses(self):
        import re
        from unittest import mock

        value = "0123456789abcdef" * 2
        self.assertTrue(self.cwg.looks_secret(value))
        with mock.patch.object(self.cwg, "PLACEHOLDER_RE", re.compile(".*")):
            self.assertFalse(self.cwg.looks_secret(value))
        self.assertTrue(self.cwg.looks_secret(value))

    def test_an_added_assignment_rule_is_scanned(self):
        import re
        from unittest import mock

        value = "aB3dE5fG7hJ9" + "kL1mN3pQ5rS7tU9vW1xY3zA5"
        text = "fixture=%s\n" % value
        self.assertEqual(self.cwg.findings(text), [])
        rule = ("fixture-rule", re.compile(r"fixture=(\S{20,})"), 1)
        with mock.patch.object(self.cwg, "ASSIGNMENT_PATS", self.cwg.ASSIGNMENT_PATS + [rule]):
            self.assertEqual(self.cwg.findings(text), [("fixture-rule", 1)])
        self.assertEqual(self.cwg.findings(text), [])

    def test_emptied_emitters_are_the_ones_the_guard_uses(self):
        from unittest import mock

        from bulletproof_core.events import CoreEvent, EventKind, ToolCategory, ToolRef
        from bulletproof_core.policies import PolicyContext
        from bulletproof_core.verdict import Decision

        event = CoreEvent(kind=EventKind.PRE_TOOL, session_id="s", framework="claude_code",
                          adapter_version="0", tool=ToolRef("Bash", ToolCategory.SHELL, {"command": "cat .env"}))
        ctx = PolicyContext(ancestry=lambda: [], redactor_path=os.path.abspath(__file__),
                            python_path=sys.executable)
        self.assertEqual(self.sog.POLICY.evaluate(event, ctx).decision, Decision.MODIFY)
        with mock.patch.object(self.sog, "EMITTERS", []):
            self.assertEqual(self.sog.POLICY.evaluate(event, ctx).decision, Decision.ALLOW)
        self.assertEqual(self.sog.POLICY.evaluate(event, ctx).decision, Decision.MODIFY)


if __name__ == "__main__":
    unittest.main()
