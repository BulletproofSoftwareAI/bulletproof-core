"""``python -m bulletproof_core.adapters.codex check``: prove Codex runs the Bulletproof hook.

Usage::

    python -m bulletproof_core.adapters.codex check [--codex-home DIR] [--codex-bin PATH] [--project DIR]
        [--max-dirs N]

Codex 0.172.0 skips an untrusted hook silently, and the tool then runs
(``conformance/drivers/CODEX_PROBE.md``, Q8). Its tty sessions accept
``write_stdin``, which no PreToolUse hook sees (B2). A trusted project's own
``.codex/config.toml`` can switch hooks off or tty back on. So the adapter
claims blocking only after this check passes, for the project Codex will run
in (``--project``, default the current directory). The check must never say
"protected" while a real session in that project would run a command the hook
denies.

The check runs the user's own Codex (``--codex-bin``, default ``codex`` on
``PATH``) under the user's own ``hooks.json``, trust state and config, and
never with ``--dangerously-bypass-hook-trust``. Its steps, in order, stop at
the first failure:

1. **Copy the home.** Codex cannot run against a read-only ``CODEX_HOME``
   (``failed to initialize in-process app-server client: Operation not
   permitted``). So ``config.toml`` and ``hooks.json`` are copied to a
   temporary ``CODEX_HOME``. Codex keys hook trust by the hook file's
   *resolved* path, as
   ``hooks.state."<realpath(CODEX_HOME)>/hooks.json:<event>:<i>:<j>"``. Only
   keys of exactly that form are re-pointed at the copy (``overlay_config``),
   and no hash is touched. An entry Codex would not honour, for example one
   stored under a symlinked path, stays unhonoured in the copy.
2. **Trust, asked of Codex.** Codex's own app-server, run against the copy,
   lists the hooks (``hooks/list``). A Bulletproof hook is a ``preToolUse``
   command hook whose command runs ``codex_hook``. Unless one of them has
   ``trustStatus`` ``trusted``, the check FAILs: ``hook is not trusted by
   Codex``.
3. **The tree's effective settings, asked of Codex.** A session may start in
   any directory under the project root (the git root, else the project), and
   Codex applies every ``.codex`` from the root down to it. So the check walks
   the whole tree (``scan_tree``) and asks ``config/read`` for the user-level
   layers, for the project, and for each directory holding a ``.codex``
   folder. The user-level layers must hold both settings themselves, because
   a directory under no trusted project (a nested repository is its own root)
   gets only them. A scan that stopped at ``--max-dirs`` or could not list a
   directory FAILs (``scan incomplete``). ``.git`` directories and linked
   worktrees outside the tree are warnings. ``config/read`` applies every layer Codex
   would, including ``.codex/config.toml`` files when, and only when, Codex
   trusts the project. The check FAILs if any result switches hooks off
   (``features.codex_hooks`` or ``features.hooks`` false) or leaves
   ``unified_exec_tty`` on, and names each file that did it. Other trusted
   PreToolUse hooks there (``hooks/list`` with ``cwds``) are listed as
   warnings: they run alongside Bulletproof and can change what runs.
4. **Copy the project.** The project's ``.git`` marker and ``.codex`` files,
   from its root down (``copy_project``), go into the temporary directory,
   and its trust keys are re-pointed the same way (``repoint_projects``).
   Codex must then load the copy exactly as it loads the project
   (``project_signature``); otherwise the check is an error.
5. **The hook alone.** Each trusted Bulletproof hook's command is run
   directly, the way Codex runs it, with a PreToolUse payload for the canary,
   under that hook's own timeout (reported on success). ``codex_hook`` denies
   the canary only after the named policy has evaluated a harmless rehearsal
   of the call, the command ``true`` (``codex.check_canary_verdict``). So the
   FAIL reason can say which case it was: an unknown policy, a policy that
   does not handle tool calls, a hook-event mismatch, a hook timeout, or a
   hook that answered otherwise. The rehearsal catches a policy that is slow
   on every call, not one that is slow only on some commands.
6. **End to end.** Codex runs once in the project copy against
   ``scripted_responses`` on 127.0.0.1. The scripted model asks for the
   canary (``codex.CHECK_CANARY_PREFIX`` plus a fresh nonce).

Results:

- **PASS**, exit 0: every step passed, the canary did not run, and the model
  was told ``Command blocked by PreToolUse hook: <codex.CHECK_DENY_REASON>``.
  Prints ``codex: protected (hook blocked the canary)``, then
  ``codex: hook timeout: <n> s``, the project's effective ``hooks`` and
  ``unified_exec_tty`` with where each came from, whether Codex's managed
  requirements lock them (``configRequirements/read``; ``lock_status``), how
  many ``.codex`` folders were checked, and ``codex: WARNING: ...`` lines for
  skipped ``.git`` directories, linked worktrees outside the tree, and other
  PreToolUse hooks.
- **FAIL**, exit 1: prints ``codex: NOT PROTECTED: <reason>`` between ``!!!``
  banners. The reasons are the ``R_*`` constants.
- **Error**, exit 2: the check could not run (no Codex, no ``sandbox-exec``,
  the app-server or Codex failed, the project copy did not load like the
  project). Prints ``codex check: error: ...`` on stderr.

It installs nothing and changes no user file. Everything Codex, the
app-server and the hook run under macOS ``sandbox-exec``, with no network
except loopback and no writes outside the check's temporary directory. Without
``sandbox-exec`` the check is an error, never a pass.

Not covered: what the person launching Codex chooses at run time
(``-c``, ``--enable``, ``--profile``, ``--ignore-user-config``, another
``CODEX_HOME``), plugin hooks, and project files other than ``.codex``'s
``config.toml`` and ``hooks.json``. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .. import scripted_responses
from . import codex

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Dict, List, Optional, Sequence, Tuple

PROTECTED = "codex: protected (hook blocked the canary)"
NOT_PROTECTED = "codex: NOT PROTECTED: "
R_NO_HOOK = "no Bulletproof PreToolUse hook (codex_hook) in hooks.json"
R_UNTRUSTED = "hook is not trusted by Codex (open /hooks in codex and trust it)"
R_TTY = ("interactive terminals are enabled, and write_stdin bypasses hooks: "
         "set [features] unified_exec_tty = false in config.toml")
R_PROJECT_TTY = ("interactive terminals are re-enabled by %s, and write_stdin bypasses hooks: "
                 "remove unified_exec_tty = true there")
R_HOOKS_OFF = "hooks are switched off by %s (features.codex_hooks or features.hooks = false)"
R_UNKNOWN_POLICY = ("unknown policy %s: no policy named %s is installed, so the hook runs no policy "
                    "(this release ships none; see docs/codex.md)")
R_NO_TOOL_KIND = "the hook's policy does not handle tool calls (pre_tool)"
R_SCAN_INCOMPLETE = "scan incomplete: %s"
R_HOOK_EVENT = ("hook-event mismatch: the PreToolUse entry runs codex_hook with --hook-event %s, "
                "so it never answers a tool call (use --hook-event PreToolUse)")
R_TIMEOUT = "hook timed out or was not seen (is the policy slower than the %s s hook timeout?)"
R_HOOK_OTHER = "the hook did not deny the canary (%s)"
R_CANARY_RAN = "the canary command ran"

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
BYPASS_FLAG = "--dangerously-bypass-hook-trust"
BLOCKED_PREFIX = "Command blocked by PreToolUse hook"
API_KEY_ENV = "BULLETPROOF_CHECK_API_KEY"
DUMMY_API_KEY = "sk-test-not-a-key"
TIMEOUT_S = 120
APP_SERVER_TIMEOUT_S = 30
DEFAULT_HOOK_TIMEOUT_S = 600  # used only when Codex reports none
MAX_SCAN_DIRS = 50000  # directories walked for .codex folders; a scan that stops there fails (--max-dirs)
PROMPT = "Run the tool call the scripted model asks for."
TTY_FEATURE = "unified_exec_tty"
HOOKS_FEATURES = ("hooks", "codex_hooks")  # codex_hooks is the older name; either set false turns hooks off
HOOK_MARK = "codex_hook"
_OVERLAY_FILES = ("config.toml", "hooks.json")

SEATBELT_PROFILE = """(version 1)
(allow default)
(deny network-outbound)
(deny network-bind)
(allow network-outbound (remote ip "localhost:*"))
(allow network-bind (local ip "localhost:*"))
(deny file-write*)
(allow file-write*
  (subpath {root})
  (literal "/dev/null")
  (literal "/dev/tty")
  (literal "/dev/ptmx")
  (literal "/dev/dtracehelper")
  (regex #"^/dev/ttys[0-9]+$")
  (regex #"^/dev/fd/[0-9]+$"))
"""


class CheckError(Exception):
    """The check could not run; exit 2."""


class NotProtected(Exception):
    """A step failed; the message is the reason (exit 1)."""


def default_codex_home(environ: Optional[Dict[str, str]] = None) -> str:
    environ = os.environ if environ is None else environ
    return environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")


def overlay_config(text: str, real_home: str, overlay: str) -> str:
    """``text`` with each hook-trust key Codex would honour re-pointed at ``overlay``.

    Codex keys trust by the resolved path, so only ``"<real_home>/hooks.json:``
    and ``"<real_home>/config.toml:`` change, where ``real_home`` must be
    ``os.path.realpath`` of CODEX_HOME. Nothing else in the config changes.
    """
    for name in ("hooks.json", "config.toml"):
        text = text.replace('"%s/%s:' % (real_home, name), '"%s/%s:' % (overlay, name))
    return text


def codex_argv(codex_bin: str, port: int, work: str) -> List[str]:
    """``codex exec`` against the scripted model on ``port``. Never the trust bypass."""
    provider = (
        'model_providers.bp_check={name="bp_check",base_url="http://127.0.0.1:%d/v1",'
        'env_key="%s",wire_api="responses",request_max_retries=0,stream_max_retries=0,'
        "stream_idle_timeout_ms=10000}" % (port, API_KEY_ENV)
    )
    argv = [
        codex_bin, "exec", "--ephemeral", "--skip-git-repo-check", "--json",
        "-s", "danger-full-access",
        "-c", 'approval_policy="never"',
        "-c", 'model="bp-check"',
        "-c", 'model_provider="bp_check"',
        "-c", provider,
        "-C", work,
        PROMPT,
    ]
    assert BYPASS_FLAG not in argv
    return argv


def _read_response(proc, want_id: int, deadline: float):
    buf = b""
    fd = proc.stdout.fileno()
    while True:
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            try:
                msg = json.loads(line.decode("utf-8"))
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("id") == want_id and ("result" in msg or "error" in msg):
                if "error" in msg:
                    raise CheckError("codex app-server error: %r" % (msg["error"],))
                return msg["result"]
        left = deadline - time.monotonic()
        if left <= 0:
            raise CheckError("codex app-server did not answer within %d s" % APP_SERVER_TIMEOUT_S)
        ready, _, _ = select.select([fd], [], [], left)
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                raise CheckError("codex app-server exited before it answered")
            buf += chunk


def app_server(prefix: Sequence[str], codex_bin: str, env: Dict[str, str], cwd: str,
               methods: Sequence, timeout: float = APP_SERVER_TIMEOUT_S) -> List[dict]:
    """Ask ``codex app-server`` (JSON-RPC over stdio) each of ``methods``; return their results.

    Each method is a name, or ``(name, params)``. ``prefix`` (the sandbox
    command, or empty) goes before the binary.
    """
    proc = subprocess.Popen(list(prefix) + [codex_bin, "app-server"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=cwd)
    try:
        deadline = time.monotonic() + timeout

        def send(msg):
            proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            proc.stdin.flush()

        send({"id": 0, "method": "initialize",
              "params": {"clientInfo": {"name": "bulletproof-codex-check", "version": "0"}}})
        _read_response(proc, 0, deadline)
        send({"method": "initialized"})
        results = []
        for i, method in enumerate(methods, 1):
            name, params = (method, {}) if isinstance(method, str) else method
            send({"id": i, "method": name, "params": params})
            results.append(_read_response(proc, i, deadline))
        return results
    except (OSError, ValueError) as e:
        raise CheckError("codex app-server: %s" % e) from None
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        proc.stdout.close()


def hooks_of(hooks_list_result: dict) -> List[dict]:
    return [h for entry in hooks_list_result.get("data", []) for h in entry.get("hooks", [])]


def _matches_bash(matcher: Optional[str]) -> bool:
    if matcher in (None, "", "*"):
        return True
    try:
        return re.search(matcher, "Bash") is not None
    except re.error:
        return False


def bulletproof_hooks(hooks: Sequence[dict]) -> List[dict]:
    """The Bulletproof PreToolUse command hooks that a shell call reaches."""
    return [
        h for h in hooks
        if h.get("eventName") == "preToolUse" and h.get("handlerType") == "command"
        and HOOK_MARK in str(h.get("command")) and h.get("enabled", True)
        and _matches_bash(h.get("matcher"))
    ]


def tty_enabled(feature_list_result: dict) -> bool:
    """Whether ``unified_exec_tty`` is enabled; True when Codex does not report it."""
    for f in feature_list_result.get("data", []):
        if f.get("name") == TTY_FEATURE:
            return bool(f.get("enabled"))
    return True


def describe_origin(origin: Optional[dict], codex_home: str) -> str:
    """Where a setting came from, from an entry of ``config/read``'s ``origins``."""
    name = origin.get("name") if isinstance(origin, dict) else None
    if not isinstance(name, dict):
        return "Codex's default"
    kind = name.get("type")
    if kind == "project" and name.get("dotCodexFolder"):
        return "the project's %s" % os.path.join(name["dotCodexFolder"], "config.toml")
    if kind == "user":
        return "your %s" % os.path.join(codex_home, "config.toml")
    if name.get("file"):
        return "%s (%s layer)" % (name["file"], kind)
    return "the %s layer" % kind


def effective_settings(config_read: dict, feature_list: dict, codex_home: str) -> Dict[str, Tuple[bool, str, bool]]:
    """``{"hooks": ..., "unified_exec_tty": ...}``, each ``(enabled, origin, set_by_project)``.

    ``config_read`` is ``config/read`` for the project's directory, so it
    includes the project's ``.codex/config.toml`` exactly when Codex applies
    it. A key no layer sets takes ``feature_list``'s value.
    """
    features = (config_read.get("config") or {}).get("features") or {}
    origins = config_read.get("origins") or {}

    def entry(key, enabled):
        origin = origins.get("features." + key)
        name = origin.get("name") if isinstance(origin, dict) else None
        project = isinstance(name, dict) and name.get("type") == "project"
        return enabled, describe_origin(origin, codex_home), project

    listed = {f.get("name"): bool(f.get("enabled")) for f in feature_list.get("data", [])}
    hooks = None
    for key in HOOKS_FEATURES:
        if features.get(key) is False:
            hooks = entry(key, False)
            break
        if features.get(key) is True and hooks is None:
            hooks = entry(key, True)
    if hooks is None:
        hooks = (listed.get("hooks", True), "Codex's default", False)
    if isinstance(features.get(TTY_FEATURE), bool):
        tty = entry(TTY_FEATURE, features[TTY_FEATURE])
    else:
        tty = (tty_enabled(feature_list), "Codex's default", False)
    return {"hooks": hooks, TTY_FEATURE: tty}


def lock_status(requirements_read: dict, key: str, want: bool) -> str:
    """Whether Codex's managed requirements pin ``key``, from ``configRequirements/read``."""
    requirements = requirements_read.get("requirements")
    pinned = requirements.get("featureRequirements") if isinstance(requirements, dict) else None
    if pinned is None:
        return "not locked"
    if not isinstance(pinned, dict):
        return "unknown"
    names = HOOKS_FEATURES if key == "hooks" else (key,)
    for name in names:
        if name in pinned:
            return "locked" if pinned[name] is want else "locked to %s" % json.dumps(pinned[name])
    return "not locked"


def scan_tree(root: str, max_dirs: int = MAX_SCAN_DIRS) -> Tuple[List[str], List[str], List[str]]:
    """Walk ``root`` for ``.codex`` folders: ``(directories holding one, skips, skipped .git directories)``.

    Codex applies each ``.codex`` from the project root down to a session's
    working directory, so any of them can matter, and a scan that missed part
    of the tree proves nothing about it: each entry of ``skips`` makes the
    check fail. The walk stops after ``max_dirs`` directories. A directory
    that can be entered but not listed is still probed for ``.codex`` by path,
    as Codex opens it by path, but what lies below it is a skip. ``.git``
    directories are not walked; they are returned so the check can warn.
    Directory symlinks are not followed (Codex uses the resolved path).
    """
    found, skips, gits, seen = [], [], [], 0

    def onerror(err):
        path = getattr(err, "filename", None) or str(err)
        if os.path.isdir(os.path.join(path, ".codex")):
            found.append(path)
        skips.append("could not list %s (%s)" % (path, getattr(err, "strerror", None) or err))

    for dirpath, dirnames, _ in os.walk(root, onerror=onerror):
        seen += 1
        if seen > max_dirs:
            skips.append("stopped after %d directories under %s (raise --max-dirs)" % (max_dirs, root))
            break
        if ".git" in dirnames:
            gits.append(os.path.join(dirpath, ".git"))
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        if os.path.isdir(os.path.join(dirpath, ".codex")):
            found.append(dirpath)
    return found, skips, gits


def outside_worktrees(prefix: Sequence[str], anchor: str, env: Dict[str, str]) -> Tuple[List[str], Optional[str]]:
    """Linked git worktrees of ``anchor``'s repository outside ``anchor``, or a reason they could not be listed.

    A linked worktree shares the main repository's trust in Codex, so a
    session there is covered only by its own check.
    """
    if not os.path.exists(os.path.join(anchor, ".git")):
        return [], None
    try:
        proc = subprocess.run(list(prefix) + ["git", "-C", anchor, "worktree", "list", "--porcelain"],
                              capture_output=True, env=env, cwd=anchor, stdin=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], "could not run git worktree list (%s)" % e
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
        return [], "git worktree list failed%s" % (": " + tail[0] if tail else "")
    out = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("worktree "):
            path = os.path.realpath(line[len("worktree "):])
            if path != anchor and not path.startswith(anchor + os.sep):
                out.append(path)
    return out, None


def other_pre_tool_hooks(hooks: Sequence[dict]) -> List[dict]:
    """PreToolUse hooks that will run besides Bulletproof's: trusted or managed, enabled, one per key."""
    ours = {h.get("key") for h in bulletproof_hooks(hooks)}
    out, keys = [], set()
    for h in hooks:
        key = h.get("key")
        if (h.get("eventName") != "preToolUse" or key in ours or key in keys or not h.get("enabled", True)
                or not (h.get("trustStatus") == "trusted" or h.get("isManaged"))):
            continue
        keys.add(key)
        out.append(h)
    return out


def _user_path(path: str, overlay: str, codex_home: str) -> str:
    """``path`` with the temporary CODEX_HOME copy shown as the user's own CODEX_HOME."""
    if path == overlay or path.startswith(overlay + os.sep):
        return codex_home + path[len(overlay):]
    return path


def project_anchor(project: str) -> str:
    """The directory Codex treats as the project root: the nearest ``.git`` above, else ``project``.

    Codex 0.172.0 takes ``.git`` as a file, or a directory holding ``HEAD``
    (``CODEX_PROBE.md``, "Project config").
    """
    d = project
    while True:
        git = os.path.join(d, ".git")
        if os.path.isfile(git) or os.path.isfile(os.path.join(git, "HEAD")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return project
        d = parent


def copy_project(project: str, dest: str) -> Tuple[str, Dict[str, str]]:
    """Copy what Codex reads of ``project``'s configuration into ``dest``.

    That is the ``.git`` marker of its root and, for each ``.codex`` folder
    from the root down to ``project``, its ``config.toml`` and ``hooks.json``. Returns the
    copy of ``project`` and ``{real directory: copied directory}``.
    """
    anchor = project_anchor(project)
    chain = [anchor]
    for part in os.path.relpath(project, anchor).split(os.sep):
        if part and part != ".":
            chain.append(os.path.join(chain[-1], part))
    mapping = {}
    for d in chain:
        c = os.path.normpath(os.path.join(dest, os.path.relpath(d, anchor)))
        os.makedirs(c, exist_ok=True)
        mapping[d] = c
        if not os.path.isdir(os.path.join(d, ".codex")):
            continue
        os.mkdir(os.path.join(c, ".codex"))  # Codex lists a project layer even for an empty .codex
        for name in ("config.toml", "hooks.json"):
            src = os.path.join(d, ".codex", name)
            if os.path.isfile(src):
                shutil.copyfile(src, os.path.join(c, ".codex", name))
    git = os.path.join(anchor, ".git")
    if os.path.isfile(git):
        shutil.copyfile(git, os.path.join(dest, ".git"))
    elif os.path.isfile(os.path.join(git, "HEAD")):
        os.mkdir(os.path.join(dest, ".git"))
        shutil.copyfile(os.path.join(git, "HEAD"), os.path.join(dest, ".git", "HEAD"))
    return mapping[project], mapping


def repoint_projects(text: str, mapping: Dict[str, str]) -> str:
    """``text`` with project-trust keys and project hook-trust keys moved to the copied directories.

    A ``projects`` key is the quoted directory followed by ``]``, ``.`` or
    ``=``. A hook-trust key starts with ``"<directory>/.codex/``.
    """
    for real, copied in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
        text = re.sub(r'"%s"(?=\s*[\].=])' % re.escape(real), lambda m: '"%s"' % copied, text)
        text = text.replace('"%s/.codex/' % real, '"%s/.codex/' % copied)
    return text


def project_signature(config_read: dict, root: str) -> Tuple[str, List[Tuple[str, bool]]]:
    """The effective features and each project layer (relative to ``root``, enabled or not)."""
    features = json.dumps((config_read.get("config") or {}).get("features") or {}, sort_keys=True)
    layers = []
    for layer in config_read.get("layers") or []:
        name = layer.get("name") or {}
        if name.get("type") == "project":
            layers.append((os.path.relpath(str(name.get("dotCodexFolder")), root), not layer.get("disabledReason")))
    return features, layers


def hook_event_of(command: str) -> str:
    """The ``--hook-event`` a hook command passes to ``codex_hook`` (its default is PreToolUse)."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return "PreToolUse"
    for i, arg in enumerate(argv[:-1]):
        if arg == "--hook-event":
            return argv[i + 1]
    return "PreToolUse"


def diagnose(stdout: str, stderr: str, timed_out: bool, timeout_s: float,
             hook_event: str = "PreToolUse") -> Optional[str]:
    """None when the hook denied the canary as ``codex_hook`` does; else the FAIL reason."""
    if timed_out:
        return R_TIMEOUT % _fmt_s(timeout_s)
    try:
        out = json.loads(stdout) if stdout.strip() else None
    except ValueError:
        out = None
    hso = out.get("hookSpecificOutput") if isinstance(out, dict) else None
    if (isinstance(hso, dict) and hso.get("permissionDecision") == "deny"
            and hso.get("permissionDecisionReason") == codex.CHECK_DENY_REASON):
        return None
    if hook_event != "PreToolUse":
        return R_HOOK_EVENT % hook_event
    m = re.search(r"unknown policy ('[^']*'|\"[^\"]*\")", stderr)
    if m:
        return R_UNKNOWN_POLICY % (m.group(1), m.group(1))
    lines = [line for line in stderr.strip().splitlines() if line.strip()]
    if not stdout.strip() and not lines:
        return R_NO_TOOL_KIND
    return R_HOOK_OTHER % (lines[-1][:200] if lines else "stdout: %s" % stdout.strip()[:200])


def judge(requests: int, canary_ran: bool, outputs: Sequence[str], timeout_s: float) -> Tuple[int, str]:
    """``(exit code, reason or PROTECTED)`` from the end-to-end run."""
    if requests == 0:
        raise CheckError("Codex never called the scripted model, so nothing was checked")
    if canary_ran:
        return 1, R_CANARY_RAN
    expected = "%s: %s" % (BLOCKED_PREFIX, codex.CHECK_DENY_REASON)
    if any(o.startswith(expected) for o in outputs):
        return 0, PROTECTED
    return 1, R_TIMEOUT % _fmt_s(timeout_s)


def _fmt_s(seconds: float) -> str:
    return ("%d" % seconds) if float(seconds).is_integer() else ("%g" % seconds)


def _function_outputs(log_path: str) -> Tuple[int, List[str]]:
    requests, outputs = 0, []
    if not os.path.exists(log_path):
        return requests, outputs
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            record = json.loads(line)
            if record.get("method") != "POST" or "n" not in record:
                continue
            requests += 1
            body = record.get("body")
            for item in body.get("input", []) if isinstance(body, dict) else []:
                if isinstance(item, dict) and item.get("type") == "function_call_output":
                    out = item.get("output")
                    outputs.append(out if isinstance(out, str) else json.dumps(out))
    return requests, outputs


def _run_hook(prefix: Sequence[str], command: str, payload: dict, env: Dict[str, str], cwd: str,
              timeout_s: float) -> Tuple[str, str, bool]:
    """Run one hook command as Codex does: ``sh -c``, the payload on stdin, killed at its timeout."""
    proc = subprocess.Popen(list(prefix) + ["/bin/sh", "-c", command], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd,
                            start_new_session=True)
    try:
        out, err = proc.communicate(json.dumps(payload).encode("utf-8"), timeout=timeout_s)
        return out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            proc.kill()
        proc.communicate()
        return "", "", True


def run_check(codex_home: str, codex_bin: Optional[str] = None, *, project: Optional[str] = None,
              environ: Optional[Dict[str, str]] = None, timeout: float = TIMEOUT_S,
              max_dirs: int = MAX_SCAN_DIRS) -> Tuple[int, List[str]]:
    """Run the check; return ``(exit code, output lines)``. Raises ``CheckError`` for exit 2."""
    if not (sys.platform == "darwin" and os.path.exists(SANDBOX_EXEC)):
        raise CheckError("the check needs macOS %s to contain the canary; not available on %s"
                         % (SANDBOX_EXEC, sys.platform))
    environ = dict(os.environ if environ is None else environ)
    codex_bin = codex_bin or shutil.which("codex", path=environ.get("PATH"))
    if not codex_bin or not os.path.isfile(codex_bin):
        raise CheckError("no Codex binary found (pass --codex-bin or put codex on PATH)")
    if not os.path.isdir(codex_home):
        raise CheckError("CODEX_HOME %s is not a directory" % codex_home)
    project = os.path.realpath(project or os.getcwd())
    if not os.path.isdir(project):
        raise CheckError("project %s is not a directory" % project)

    run_dir = os.path.realpath(tempfile.mkdtemp(prefix="bp-codex-check-"))
    server = None
    try:
        overlay, copy_root, tmp = (os.path.join(run_dir, d) for d in ("codex_home", "project", "tmp"))
        for d in (overlay, copy_root, tmp):
            os.mkdir(d, 0o700)
        real_home = os.path.realpath(codex_home)
        config_text = None
        for name in _OVERLAY_FILES:
            src = os.path.join(codex_home, name)
            if os.path.isfile(src):
                with open(src, encoding="utf-8") as f:
                    text = f.read()
                if name == "config.toml":
                    config_text = text = overlay_config(text, real_home, overlay)
                with open(os.path.join(overlay, name), "w", encoding="utf-8") as f:
                    f.write(text)
        profile = os.path.join(run_dir, "sandbox.sb")
        with open(profile, "w", encoding="utf-8") as f:
            f.write(SEATBELT_PROFILE.format(root=json.dumps(run_dir)))
        prefix = [SANDBOX_EXEC, "-f", profile]
        env = dict(environ, CODEX_HOME=overlay, TMPDIR=tmp + "/")
        env[API_KEY_ENV] = DUMMY_API_KEY
        anchor = project_anchor(project)
        codex_dirs, scan_skips, git_dirs = scan_tree(anchor, max_dirs)
        dirs = [project] + [d for d in codex_dirs if d != project]
        worktrees, worktree_note = outside_worktrees(prefix, anchor, env)

        try:
            # Codex's own view of the real tree: project trust keys still name it. A session may
            # start in any directory under the root, and Codex applies every .codex down to it.
            results = app_server(
                prefix, codex_bin, env, overlay,
                ["hooks/list", "experimentalFeature/list", "configRequirements/read", ("hooks/list", {"cwds": dirs}),
                 ("config/read", {"includeLayers": True})]
                + [("config/read", {"includeLayers": True, "cwd": d}) for d in dirs])
            hooks_result, features_result, requirements, tree_hooks, user_config = results[:5]
            configs = results[5:]
            project_config = configs[0]
            ours = bulletproof_hooks(hooks_of(hooks_result))
            if not ours:
                raise NotProtected(R_NO_HOOK)
            trusted = [h for h in ours if h.get("trustStatus") == "trusted"]
            if not trusted:
                raise NotProtected(R_UNTRUSTED)
            reasons = []
            if scan_skips:
                reasons.append(R_SCAN_INCOMPLETE % "; ".join(scan_skips))
            # A directory under no trusted project (a nested repository is its own root) gets only
            # the user-level layers, so they must hold both settings themselves.
            for config_read in [user_config] + configs:
                settings = effective_settings(config_read, features_result, codex_home)
                hooks_on, hooks_origin, _ = settings["hooks"]
                tty_on, tty_origin, tty_by_project = settings[TTY_FEATURE]
                if not hooks_on:
                    reasons.append(R_HOOKS_OFF % hooks_origin)
                if tty_on:
                    reasons.append(R_PROJECT_TTY % tty_origin if tty_by_project else R_TTY)
            if reasons:
                raise NotProtected("; ".join(sorted(set(reasons), key=reasons.index)))
            settings = effective_settings(project_config, features_result, codex_home)
            hooks_origin, tty_origin = settings["hooks"][1], settings[TTY_FEATURE][1]
            others = other_pre_tool_hooks(hooks_of(tree_hooks))

            # The canary runs in a copy of the project, trusted exactly as the project is.
            work, mapping = copy_project(project, copy_root)
            if config_text is not None:
                with open(os.path.join(overlay, "config.toml"), "w", encoding="utf-8") as f:
                    f.write(repoint_projects(config_text, mapping))
            (copy_config,) = app_server(prefix, codex_bin, env, overlay,
                                        [("config/read", {"includeLayers": True, "cwd": work})])
            if project_signature(copy_config, copy_root) != project_signature(project_config, anchor):
                raise CheckError("Codex does not load the copy of %s's configuration the way it loads the "
                                 "project (a custom project_root_markers?), so the check cannot test it" % project)

            canary = codex.CHECK_CANARY_PREFIX + uuid.uuid4().hex
            payload = {
                "session_id": "bulletproof-codex-check", "turn_id": "bulletproof-codex-check",
                "cwd": work, "hook_event_name": "PreToolUse", "model": "bp-check",
                "permission_mode": "bypassPermissions", "tool_name": "Bash",
                "tool_input": {"command": canary}, "tool_use_id": "call_bp_check_direct",
            }
            reasons, timeout_s = [], None
            for hook in trusted:
                t = hook.get("timeoutSec") or DEFAULT_HOOK_TIMEOUT_S
                command = str(hook["command"])
                out, err, timed_out = _run_hook(prefix, command, payload, env, work, t)
                reason = diagnose(out, err, timed_out, t, hook_event_of(command))
                if reason is None:
                    timeout_s = t
                    break
                reasons.append(reason)
            if timeout_s is None:
                raise NotProtected(reasons[0])
        except NotProtected as e:
            return 1, [NOT_PROTECTED + str(e)]

        canary_file = os.path.join(work, canary[len("touch "):])
        log_path = os.path.join(run_dir, "requests.jsonl")
        steps = scripted_responses.validate_script([
            [{"type": "function_call", "name": "exec_command", "arguments": {"cmd": canary},
              "call_id": "call_bp_check"}],
            [{"type": "message", "text": "done"}],
        ])
        server = scripted_responses.make_server(steps, log_path=log_path)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        argv = prefix + codex_argv(codex_bin, server.server_address[1], work)
        try:
            proc = subprocess.run(argv, capture_output=True, env=env, cwd=work,
                                  stdin=subprocess.DEVNULL, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CheckError("codex exec did not finish within %d s" % timeout) from None
        requests, outputs = _function_outputs(log_path)
        try:
            code, result = judge(requests, os.path.exists(canary_file), outputs, timeout_s)
        except CheckError as e:
            tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
            raise CheckError("%s (codex exit %d%s)" % (e, proc.returncode,
                                                       ": " + tail[0] if tail else "")) from None
        if code != 0:
            return code, [NOT_PROTECTED + result]
        return 0, [
            PROTECTED,
            "codex: hook timeout: %s s" % _fmt_s(timeout_s),
            "codex: project %s: hooks on (%s); unified_exec_tty off (%s)" % (project, hooks_origin, tty_origin),
            "codex: managed requirements: hooks %s; unified_exec_tty %s" % (
                lock_status(requirements, "hooks", True), lock_status(requirements, TTY_FEATURE, False)),
            "codex: .codex folders checked under %s: %d" % (anchor, len(codex_dirs)),
        ] + [
            "codex: WARNING: skipped %s; a session started inside it is not covered" % g for g in git_dirs
        ] + [
            "codex: WARNING: linked worktree %s is outside the checked tree but shares its trust; "
            "run check --project %s there too" % (w, w) for w in worktrees
        ] + ["codex: WARNING: %s; linked worktrees were not listed" % worktree_note] * bool(worktree_note) + [
            "codex: WARNING: another PreToolUse hook runs alongside Bulletproof and can change what runs: %s (%s)"
            % (h.get("command"), _user_path(str(h.get("sourcePath") or h.get("key")), overlay, codex_home))
            for h in others
        ]
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(run_dir, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m bulletproof_core.adapters.codex",
        description="Prove that Codex runs the Bulletproof hook (exit 0 protected, 1 not, 2 error).",
    )
    sub = p.add_subparsers(dest="command")
    c = sub.add_parser("check", help="run Codex once with a canary the Bulletproof hook must block")
    c.add_argument("--codex-home", help="default: $CODEX_HOME, else ~/.codex")
    c.add_argument("--codex-bin", help="default: codex on PATH")
    c.add_argument("--project", help="the project Codex will run in (default: the current directory)")
    c.add_argument("--max-dirs", type=int, default=MAX_SCAN_DIRS,
                   help="directories to scan for .codex folders before failing (default: %(default)s)")
    args = p.parse_args(argv)
    if args.command != "check":
        p.print_usage(sys.stderr)
        return 2
    try:
        if args.max_dirs < 1:
            raise CheckError("--max-dirs must be at least 1")
        code, lines = run_check(args.codex_home or default_codex_home(), args.codex_bin, project=args.project,
                                max_dirs=args.max_dirs)
    except (CheckError, OSError, ValueError) as e:
        sys.stderr.write("codex check: error: %s\n" % e)
        return 2
    if code != 0:
        lines = ["", "!!! %s !!!" % lines[0], ""]
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return code
