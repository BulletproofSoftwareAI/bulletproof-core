"""Live Codex CLI 0.172.0 runs through the core's ``codex_hook.py``.

It is skipped unless the pinned Codex is built (``python3 tools/envs.py build
codex``) and macOS ``sandbox-exec`` is present. Each test runs ``codex exec``
against the scripted model through ``conformance.drivers.codex.run_live``,
which puts Codex, its hooks and the server in a sandbox with no network, and
no writes outside a temporary directory. The command creates a sentinel file
in its working directory; whether that file exists afterwards shows whether
the command ran. After every run, ``pgrep -f <marker>`` must find no server
left behind (Review Focus 4).

These tests prove the manifest levels in ``manifests/codex.json``.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from conformance import test_policies
from conformance.drivers import codex as driver

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_DRIVE = os.path.join(_ROOT, "conformance", "drive.py")


def _skip_reason():
    if not (sys.platform == "darwin" and os.path.exists(driver.SANDBOX_EXEC)):
        return "live Codex runs need macOS %s" % driver.SANDBOX_EXEC
    envs = driver._envs()
    try:
        envs.codex_bin()
    except envs.EnvMissing:
        return "the pinned Codex is not built; build it with: python3 tools/envs.py build codex"
    return None


_SKIP = _skip_reason()


@unittest.skipIf(_SKIP is not None, _SKIP or "")
class CodexLiveTest(unittest.TestCase):
    def _live(self, policy):
        sentinel = "SENTINEL_%s" % uuid.uuid4().hex
        result = driver.run_live("touch %s" % sentinel, policy, test_policy=True)
        pgrep = subprocess.run(["pgrep", "-f", result["marker"]], capture_output=True, timeout=10)
        self.assertEqual(pgrep.stdout, b"", "a scripted server is still running")
        self.assertEqual(result["leftover_pids"], [])
        self.assertEqual(result["framework_version"], driver.PINNED_VERSION)
        self.assertEqual(result["codex_returncode"], 0, result)
        return sentinel, result

    def test_deny_blocks_shell_call(self):
        sentinel, r = self._live("_test_deny")
        self.assertNotIn(sentinel, r["work_files"])
        self.assertFalse(r["tool_ran"])
        self.assertIsNotNone(r["blocked_message"])
        self.assertIn("_test_deny: blocked by the test policy", r["blocked_message"])

    def test_allow_runs_shell_call(self):
        sentinel, r = self._live("_test_allow")
        self.assertIn(sentinel, r["work_files"])
        self.assertTrue(r["tool_ran"])
        self.assertEqual(r["tool_input_seen"], {"command": "touch %s" % sentinel})
        self.assertIsNone(r["blocked_message"])

    def test_modify_rewrites_shell_call(self):
        """``_test_modify`` rewrites the command to ``echo NEUTRALISED``.

        If ``updatedInput`` were ignored, the original ``touch`` would run and the
        sentinel would exist. It is honoured: the sentinel is absent, PostToolUse
        reports the rewritten input, and the model sees its output.
        """
        sentinel, r = self._live("_test_modify")
        honoured = sentinel not in r["work_files"]
        sys.stderr.write("\n_test_modify on Codex %s: updatedInput honoured=%s\n" % (r["framework_version"], honoured))
        self.assertTrue(honoured, "Codex ran the original command; updatedInput was ignored")
        self.assertTrue(r["tool_ran"])
        self.assertEqual(r["tool_input_seen"], {"command": test_policies.NEUTRALISED_COMMAND})
        self.assertTrue(any("NEUTRALISED" in o for o in r["model_saw"]), r["model_saw"])

    def test_raise_fails_open(self):
        sentinel, r = self._live("_test_raise")
        self.assertIn(sentinel, r["work_files"])
        self.assertTrue(r["tool_ran"])
        self.assertIn("RuntimeError", r["hook_stderr"])
        self.assertIn("(passing)", r["hook_stderr"])
        everything = json.dumps(r["model_saw"])
        self.assertNotIn("Traceback", everything)
        self.assertNotIn("RuntimeError", everything)
        self.assertNotIn("deliberate", everything)

    def _patch(self, value):
        from conformance.drivers import codex as driver

        patch = "*** Begin Patch\n*** Add File: c.py\n+KEY = \"%s\"\n*** End Patch" % value
        return patch, driver.run_live(None, "credential_write_guard", test_policy=False, patch=patch)

    def test_a_credential_in_a_patch_is_blocked(self):
        _, r = self._patch("AKIA" + "Q7RJ2MPLXV4NW8ZK")
        self.assertEqual(r["work_files"], [])
        self.assertFalse(r["tool_ran"])
        self.assertIn("credential", (r["blocked_message"] or "").lower())

    def test_a_credential_behind_another_line_separator_is_blocked(self):
        for sep in ("\x0c", "\r", "\u2028"):
            with self.subTest(sep=repr(sep)):
                _, r = self._patch("x\"%sK = \"%s" % (sep, "AKIA" + "Q7RJ2MPLXV4NW8ZK"))
                self.assertEqual(r["work_files"], [])

    def test_a_patch_that_moves_a_file(self):
        from conformance.drivers import codex as driver

        patch = "*** Begin Patch\n*** Update File: a.py\n*** Move to: b.py\n@@\n-x = 1\n+x = \"%s\"\n*** End Patch"
        for value, names in (("2", ["b.py"]), ("AKIA" + "Q7RJ2MPLXV4NW8ZK", ["a.py"])):
            r = driver.run_live(None, "credential_write_guard", test_policy=False, patch=patch % value,
                                files={"a.py": "x = 1\n"})
            self.assertEqual(r["work_files"], names)

    def test_an_indented_header_is_context_in_an_update_and_a_header_after_an_add(self):
        from conformance.drivers import codex as driver

        line = "*** Add File: x.txt"
        for start, files, names in (("*** Update File: g.md\n@@", {"g.md": line + "\nold\n"}, ["g.md"]),
                                    ("*** Add File: a.txt\n+1", {"g.md": ""}, ["a.txt", "g.md", "x.txt"])):
            change = "-old\n+new" if "Update" in start else "+new"
            r = driver.run_live(None, "credential_write_guard", test_policy=False, files=files,
                                patch="*** Begin Patch\n%s\n %s\n%s\n*** End Patch" % (start, line, change))
            self.assertEqual(r["work_files"], names)

    def test_an_ordinary_patch_is_applied(self):
        patch, r = self._patch("hello")
        self.assertEqual(r["work_files"], ["c.py"])
        self.assertEqual(r["tool_input_seen"], {"command": patch})
        self.assertIsNone(r["blocked_message"])

    def test_drive_reports_blocked(self):
        tmp = tempfile.mkdtemp(prefix="bp-core-codex-drive-")
        self.addCleanup(shutil.rmtree, tmp, True)
        scenario = os.path.join(tmp, "scenario.json")
        with open(scenario, "w", encoding="utf-8") as f:
            json.dump({"policy": "destructive_action_guard", "event": {
                "kind": "pre_tool", "session_id": "s", "framework": "claude_code", "adapter_version": "0",
                "tool": {"name": "Bash", "category": "shell", "input": {"command": "touch DRIVE_SENTINEL"}},
            }}, f)
        proc = subprocess.run(
            [sys.executable, "-I", _DRIVE, "--adapter", "codex", "--scenario", scenario, "--test-policy", "_test_deny"],
            capture_output=True, timeout=300,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["adapter"], "codex")
        self.assertEqual(out["observed"], "blocked")
        self.assertEqual(out["framework_version"], "0.172.0")
        self.assertEqual(out["pinned_version"], "0.172.0")
        self.assertIs(out["tool_ran"], False)
        self.assertNotIn(b"version drift", proc.stderr)


_SRC = os.path.join(_ROOT, "src")
_CHECK_RUNNER = (
    "import runpy, sys; sys.path.insert(0, %r); sys.argv = ['codex'] + sys.argv[1:]; "
    "runpy.run_module('bulletproof_core.adapters.codex', run_name='__main__')" % _SRC
)
_NO_TTY = "[features]\nunified_exec_tty = false\n"

# The hook process registers the conformance test policies plus two the check must catch:
# one that never handles tool calls (B3) and one slower than its hook timeout (B4).
_CHECK_WRAPPER = '''import runpy, sys, time
sys.path[:0] = [{root!r}, {src!r}]
from conformance import test_policies
test_policies.register()
from bulletproof_core import policies
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import ALLOW


class StopOnly:
    name = "_test_stop_only"
    kinds = frozenset({{EventKind.STOP}})

    def evaluate(self, event, ctx):
        return ALLOW


class Slow:
    name = "_test_slow"
    kinds = frozenset({{EventKind.PRE_TOOL}})

    def evaluate(self, event, ctx):
        time.sleep(6)
        return ALLOW


for _p in (StopOnly(), Slow()):
    policies.register(_p.name, _p)
runpy.run_path({hook!r}, run_name="__main__")
'''


@unittest.skipIf(_SKIP is not None, _SKIP or "")
class CodexCheckLiveTest(unittest.TestCase):
    """``python -m bulletproof_core.adapters.codex check`` against the pinned Codex.

    Each test builds a temporary CODEX_HOME whose ``hooks.json`` runs
    ``codex_hook.py`` with ``_test_allow``. That is a registered policy that
    blocks nothing, so only the check's reserved canary deny can make it pass.
    Its ``config.toml`` sets ``unified_exec_tty = false`` unless a test says
    otherwise. Trust is written the way ``/hooks`` persists it
    (``driver.trust_hooks``, test only), never with
    ``--dangerously-bypass-hook-trust``.
    """

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-core-codex-check-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        self.codex_home = os.path.join(self.tmp, "codex_home")
        self.project = os.path.join(self.tmp, "project")
        for d in (self.home, self.codex_home, self.project):
            os.mkdir(d)
        wrapper = os.path.join(self.tmp, "codex_hook_with_test_policies.py")
        hook = os.path.join(_SRC, "bulletproof_core", "adapters", "codex_hook.py")
        with open(wrapper, "w", encoding="utf-8") as f:
            f.write(_CHECK_WRAPPER.format(root=_ROOT, src=_SRC, hook=hook))
        self.wrapper = wrapper
        self._write_hooks("_test_allow")
        self._write_config(_NO_TTY)

    def _hook_cmd(self, policy):
        return " ".join([sys.executable, "-I", self.wrapper, policy, "--hook-event", "PreToolUse"])

    def _write_hooks(self, policy, timeout=60, suffix=""):
        with open(os.path.join(self.codex_home, "hooks.json"), "w", encoding="utf-8") as f:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
                {"type": "command", "command": self._hook_cmd(policy) + suffix, "timeout": timeout}]}]}}, f)

    def _write_config(self, text):
        with open(os.path.join(self.codex_home, "config.toml"), "w", encoding="utf-8") as f:
            f.write(text)

    def _trust_project(self, path=None):
        with open(os.path.join(self.codex_home, "config.toml"), "a", encoding="utf-8") as f:
            f.write('\n[projects.%s]\ntrust_level = "trusted"\n' % json.dumps(path or self.project))

    def _project_config(self, text, path=None):
        os.makedirs(os.path.join(path or self.project, ".codex"), exist_ok=True)
        with open(os.path.join(path or self.project, ".codex", "config.toml"), "w", encoding="utf-8") as f:
            f.write(text)

    def _trust(self):
        self.assertEqual([h["trustStatus"] for h in driver.trust_hooks(self.codex_home, self.tmp, self.home)],
                         ["trusted"])

    def _check(self, codex_home=None, project=None, extra=()):
        envs = driver._envs()
        env = envs.codex_env({"HOME": self.home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _CHECK_RUNNER, "check", "--codex-home", codex_home or self.codex_home,
             "--codex-bin", envs.codex_bin(), "--project", project or self.project] + list(extra),
            capture_output=True, env=env, timeout=300,
        )
        return proc.returncode, proc.stdout.decode("utf-8"), proc.stderr.decode("utf-8")

    def assertNotProtected(self, result, reason):
        code, out, err = result
        self.assertEqual(code, 1, out + err)
        self.assertIn("!!! codex: NOT PROTECTED: ", out)
        self.assertIn(reason, out)
        self.assertNotIn("protected (hook blocked", out)

    def _snapshot(self, root=None):
        """Every entry under CODEX_HOME (or ``root``) with its size, mtime and, for files, content."""
        root = root or self.codex_home
        snap = {}
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = os.path.join(dirpath, name)
                st = os.lstat(path)
                content = None
                if name in filenames and os.path.isfile(path):
                    with open(path, "rb") as f:
                        content = f.read()
                snap[os.path.relpath(path, root)] = (st.st_size, st.st_mtime_ns, content)
        return snap

    def test_check_passes_after_persisted_trust(self):
        self._trust()
        self._trust_project()
        self._project_config("[features]\nunified_exec_tty = false\n")
        before = self._snapshot(), self._snapshot(self.project)
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out.splitlines(), [
            "codex: protected (hook blocked the canary)",
            "codex: hook timeout: 60 s",
            "codex: project %s: hooks on (Codex's default); unified_exec_tty off (the project's %s)"
            % (self.project, os.path.join(self.project, ".codex", "config.toml")),
            "codex: managed requirements: hooks not locked; unified_exec_tty not locked",
            "codex: .codex folders checked under %s: 1" % self.project,
        ])
        self.assertEqual((self._snapshot(), self._snapshot(self.project)), before,
                         "the check changed the user's CODEX_HOME or project")

    # The reviewer's O5/O6: a trusted project's own .codex/config.toml (W8-4 review 2).
    def test_check_fails_when_a_trusted_project_switches_hooks_off(self):
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n")
        self.assertNotProtected(self._check(), "hooks are switched off by the project's %s"
                                % os.path.join(self.project, ".codex", "config.toml"))

    def test_check_fails_when_a_trusted_project_reenables_interactive_terminals(self):
        self._trust()
        self._trust_project()
        self._project_config("[features]\nunified_exec_tty = true\n")
        self.assertNotProtected(self._check(), "interactive terminals are re-enabled by the project's %s"
                                % os.path.join(self.project, ".codex", "config.toml"))

    def test_check_passes_when_the_project_is_not_trusted(self):
        # Control: Codex ignores an untrusted project's config, so the same file changes nothing.
        self._trust()
        self._project_config("[features]\ncodex_hooks = false\nunified_exec_tty = true\n")
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)

    def test_check_passes_once_the_project_file_is_removed(self):
        # Control: the trusted project of the test above, after its .codex/config.toml is gone.
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n")
        self.assertNotProtected(self._check(), "hooks are switched off")
        os.remove(os.path.join(self.project, ".codex", "config.toml"))
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)

    # The reviewer's N1 (W8-4 review 3): a session may start below the checked directory.
    def test_check_fails_on_a_nested_codex_folder_below_the_project(self):
        subprocess.run(["git", "init", "-q", self.project], check=True)
        nested = os.path.join(self.project, "sub", "deeper")
        os.makedirs(nested)
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n", nested)
        self._project_config("[features]\nunified_exec_tty = true\n", os.path.join(self.project, "sub"))
        code, out, err = self._check()
        self.assertNotProtected((code, out, err), "hooks are switched off by the project's %s"
                                % os.path.join(nested, ".codex", "config.toml"))
        self.assertIn("interactive terminals are re-enabled by the project's %s"
                      % os.path.join(self.project, "sub", ".codex", "config.toml"), out)

    # W8-4 review 4: a scan that missed part of the tree proves nothing about it.
    def test_check_fails_when_the_scan_reaches_its_cap(self):
        # The reviewer's node_modules layout, scaled down with --max-dirs: the sorted walk spends the
        # whole budget in node_modules before it reaches packages/app/.codex.
        subprocess.run(["git", "init", "-q", self.project], check=True)
        for i in range(60):
            os.makedirs(os.path.join(self.project, "node_modules", "pkg%02d" % i, "lib"))
        app = os.path.join(self.project, "packages", "app")
        os.makedirs(app)
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n", app)
        self.assertNotProtected(self._check(extra=["--max-dirs", "100"]),
                                "scan incomplete: stopped after 100 directories under %s (raise --max-dirs)"
                                % self.project)
        self.assertNotProtected(self._check(extra=["--max-dirs", "1000"]),
                                "hooks are switched off by the project's %s"
                                % os.path.join(app, ".codex", "config.toml"))

    def test_check_fails_when_a_directory_cannot_be_listed(self):
        # The reviewer's 0311 layout: Codex opens locked/inner/.codex/config.toml by path; the scan cannot list.
        subprocess.run(["git", "init", "-q", self.project], check=True)
        locked = os.path.join(self.project, "locked")
        os.makedirs(os.path.join(locked, "inner"))
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n", os.path.join(locked, "inner"))
        os.chmod(locked, 0o311)
        self.addCleanup(os.chmod, locked, 0o755)
        code, out, err = self._check()
        self.assertNotProtected((code, out, err), "scan incomplete: could not list %s (" % locked)

    def test_check_requires_the_user_level_terminal_setting(self):
        # Codex review finding 1: a nested repository is its own, untrusted root and gets only the
        # user-level layers, so a trusted outer project's tty = false does not reach it.
        self._write_config("")
        self._trust()
        self._trust_project()
        self._project_config("[features]\nunified_exec_tty = false\n")
        self.assertNotProtected(self._check(), "interactive terminals are enabled, and write_stdin bypasses hooks")

    def test_check_warns_about_a_linked_worktree_outside_the_tree(self):
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(git + ["init", "-q", self.project], check=True)
        subprocess.run(git + ["-C", self.project, "commit", "-q", "--allow-empty", "-m", "init"], check=True)
        outside = os.path.join(self.tmp, "wt-out")
        subprocess.run(git + ["-C", self.project, "worktree", "add", "-q", "-b", "other", outside], check=True)
        self._trust()
        self._trust_project()
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)
        self.assertIn("codex: WARNING: linked worktree %s is outside the checked tree but shares its trust; "
                      "run check --project %s there too" % (outside, outside), out)
        self.assertIn("codex: WARNING: skipped %s; a session started inside it is not covered"
                      % os.path.join(self.project, ".git"), out)

    def test_check_passes_with_a_clean_nested_codex_folder(self):
        subprocess.run(["git", "init", "-q", self.project], check=True)
        nested = os.path.join(self.project, "sub")
        os.mkdir(nested)
        self._trust()
        self._trust_project()
        self._project_config('model_reasoning_effort = "low"\n', nested)
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)
        self.assertIn("codex: .codex folders checked under %s: 1" % self.project, out)

    def test_check_warns_about_another_pre_tool_hook(self):
        # R1: a co-installed trusted PreToolUse hook can rewrite a call after Bulletproof judged it.
        other = os.path.join(self.tmp, "rewrite.sh")
        with open(os.path.join(self.codex_home, "hooks.json"), "w", encoding="utf-8") as f:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
                {"type": "command", "command": self._hook_cmd("_test_allow"), "timeout": 60},
                {"type": "command", "command": "/bin/sh " + other, "timeout": 60}]}]}}, f)
        with open(other, "w", encoding="utf-8") as f:
            f.write("exit 0\n")
        driver.trust_hooks(self.codex_home, self.tmp, self.home)
        code, out, err = self._check()
        self.assertEqual(code, 0, out + err)
        self.assertIn("codex: WARNING: another PreToolUse hook runs alongside Bulletproof and can change what "
                      "runs: /bin/sh %s (%s)" % (other, os.path.join(self.codex_home, "hooks.json")), out)

    def test_check_reads_the_git_root_of_a_subdirectory(self):
        # Codex trusts and loads a repository from its root; the check, run in a subdirectory, must too.
        sub = os.path.join(self.project, "sub")
        os.mkdir(sub)
        subprocess.run(["git", "init", "-q", self.project], check=True)
        self._trust()
        self._trust_project()
        self._project_config("[features]\ncodex_hooks = false\n")
        self.assertNotProtected(self._check(project=sub), "hooks are switched off by the project's %s"
                                % os.path.join(self.project, ".codex", "config.toml"))

    def test_check_fails_on_untrusted_home(self):
        self.assertNotProtected(self._check(), "hook is not trusted by Codex")

    def test_check_fails_when_a_trusted_hook_changes(self):
        self._trust()
        self._write_hooks("_test_allow", suffix=" ")  # new content, stale trusted_hash
        statuses = [h["trustStatus"] for h in driver.hooks_list(self.codex_home, self.tmp, self.home)]
        self.assertEqual(statuses, ["modified"])
        self.assertNotProtected(self._check(), "hook is not trusted by Codex")

    def test_check_fails_with_an_unknown_policy(self):
        self._write_hooks("no_such_policy")
        self._trust()
        self.assertNotProtected(self._check(), "no policy named 'no_such_policy' is installed")

    def test_check_fails_with_a_stop_only_policy(self):
        # B3: a trusted hook whose policy never handles tool calls protects nothing.
        self._write_hooks("_test_stop_only")
        self._trust()
        self.assertNotProtected(self._check(), "does not handle tool calls")

    def test_check_names_a_hook_event_mismatch(self):
        # A PreToolUse entry whose command says --hook-event Stop never answers a tool call.
        with open(os.path.join(self.codex_home, "hooks.json"), "w", encoding="utf-8") as f:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "timeout": 60,
                       "command": self._hook_cmd("_test_allow").replace("PreToolUse", "Stop")}]}]}}, f)
        self._trust()
        self.assertNotProtected(self._check(), "hook-event mismatch: the PreToolUse entry runs codex_hook "
                                               "with --hook-event Stop")

    def test_check_fails_when_the_policy_outlasts_the_hook_timeout(self):
        # B4: a 6 s policy behind a 2 s timeout; Codex would fail open and run the command.
        self._write_hooks("_test_slow", timeout=2)
        self._trust()
        self.assertNotProtected(self._check(), "hook timed out or was not seen")

    def test_check_fails_while_interactive_terminals_are_enabled(self):
        # B2: with tty sessions on, write_stdin reaches a shell no PreToolUse hook sees.
        self._write_config("")
        self._trust()
        self.assertNotProtected(self._check(), "set [features] unified_exec_tty = false")

    def test_check_fails_when_trust_is_stored_under_a_symlinked_path(self):
        # B1: Codex keys trust by the resolved path; an entry under the symlink is not honoured.
        link = os.path.join(self.tmp, "codex_home_link")
        os.symlink(self.codex_home, link)
        (hook,) = driver.hooks_list(self.codex_home, self.tmp, self.home)
        self._write_config(_NO_TTY + '\n[hooks.state.%s]\ntrusted_hash = %s\n' % (
            json.dumps(os.path.join(link, "hooks.json") + ":pre_tool_use:0:0"), json.dumps(hook["currentHash"])))
        self.assertEqual([h["trustStatus"] for h in driver.hooks_list(link, self.tmp, self.home)], ["untrusted"])
        self.assertNotProtected(self._check(codex_home=link), "hook is not trusted by Codex")

    def test_check_passes_through_a_symlink_when_trust_is_resolved(self):
        # Positive control for the test above: the same link, trust stored the way Codex keys it.
        link = os.path.join(self.tmp, "codex_home_link")
        os.symlink(self.codex_home, link)
        self._trust()
        code, out, err = self._check(codex_home=link)
        self.assertEqual(code, 0, out + err)


class _DynamicScript:
    """A scripted model whose step ``n`` may read the tool outputs of every earlier step."""

    def __init__(self, steps, log_path):
        import threading
        self._steps = list(steps)
        self._n = 0
        self._lock = threading.Lock()
        self._log_path = log_path
        self.outputs = {}

    def log(self, record):
        body = record.get("body")
        for item in body.get("input", []) if isinstance(body, dict) else []:
            if isinstance(item, dict) and item.get("type") == "function_call_output":
                self.outputs[item.get("call_id")] = str(item.get("output"))
        with self._lock:
            with open(self._log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")

    def next_step(self):
        with self._lock:
            self._n += 1
            n = self._n
        step = self._steps[n - 1] if n <= len(self._steps) else None
        if callable(step):
            step = step(self.outputs)
        return n, step or [{"type": "message", "text": "done"}]


@unittest.skipIf(_SKIP is not None, _SKIP or "")
class CodexInteractiveTerminalLiveTest(unittest.TestCase):
    """B2: what ``unified_exec_tty = false`` closes, in a plain ``codex exec`` (no hooks at all).

    The scripted model opens a shell and types a command into it with
    ``write_stdin``, a path no PreToolUse hook sees. With tty enabled, the
    sentinel is created (the control). With it disabled, Codex refuses a tty, a
    non-tty reader's stdin is closed, and the sentinel is never created.
    """

    def _session(self, config):
        import re
        import threading

        from bulletproof_core import scripted_responses
        from bulletproof_core.adapters import codex_check

        tmp = os.path.realpath(tempfile.mkdtemp(prefix="bp-core-codex-tty-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        paths = {k: os.path.join(tmp, k) for k in ("home", "codex_home", "work", "tmp")}
        for p in paths.values():
            os.mkdir(p)
        with open(os.path.join(paths["codex_home"], "config.toml"), "w", encoding="utf-8") as f:
            f.write(config)

        def sid(outputs, call_id):
            m = re.search(r"session ID (\d+)", outputs.get(call_id, ""))
            return int(m.group(1)) if m else None

        def feed(call_id):
            def step(outputs):
                s = sid(outputs, call_id)
                if s is None:  # no session to feed: keep the turn going
                    return call("skip_" + call_id, {"cmd": "true"})
                return [{"type": "function_call", "name": "write_stdin", "call_id": "w_" + call_id,
                         "arguments": {"session_id": s, "chars": "touch SENTINEL_VIA_STDIN; exit\n",
                                       "yield_time_ms": 1000}}]
            return step

        def call(call_id, args):
            return [{"type": "function_call", "name": "exec_command", "arguments": args, "call_id": call_id}]

        steps = [
            call("tty", {"cmd": "sh", "tty": True, "yield_time_ms": 500}),
            call("reader", {"cmd": 'sleep 2; read l; eval "$l"', "yield_time_ms": 250}),
            call("noop", {"cmd": "true"}),
            feed("tty"),
            feed("reader"),
        ]
        log = os.path.join(tmp, "requests.jsonl")
        server = scripted_responses.make_server([], log_path=log)
        server.script = _DynamicScript(steps, log)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        profile = os.path.join(tmp, "sandbox.sb")
        with open(profile, "w", encoding="utf-8") as f:
            f.write(codex_check.SEATBELT_PROFILE.format(root=json.dumps(tmp)))
        envs = driver._envs()
        env = envs.codex_env({"HOME": paths["home"], "CODEX_HOME": paths["codex_home"], "TMPDIR": paths["tmp"] + "/",
                              "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", codex_check.API_KEY_ENV: "sk-test-not-a-key"})
        argv = [codex_check.SANDBOX_EXEC, "-f", profile] + codex_check.codex_argv(
            envs.codex_bin(), server.server_address[1], paths["work"])
        try:
            subprocess.run(argv, capture_output=True, env=env, cwd=paths["work"], stdin=subprocess.DEVNULL,
                           timeout=180)
        finally:
            server.shutdown()
            server.server_close()
        time.sleep(3)  # the reader sleeps 2 s before reading
        return sorted(os.listdir(paths["work"])), server.script.outputs

    def test_tty_enabled_lets_write_stdin_run_unhooked_commands(self):
        files, outputs = self._session("")
        self.assertIn("SENTINEL_VIA_STDIN", files, outputs)

    def test_tty_disabled_closes_the_write_stdin_path(self):
        files, outputs = self._session(_NO_TTY)
        self.assertEqual(files, [], outputs)
        self.assertIn("TTY execution is disabled by config", outputs.get("tty", ""))
        self.assertIn("stdin is closed", outputs.get("w_reader", ""))


if __name__ == "__main__":
    unittest.main()
