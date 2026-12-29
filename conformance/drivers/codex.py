"""Conformance driver for Codex CLI: run the pinned Codex against a scripted model.

``run`` drives one ``pre_tool`` shell event (``tool.name`` ``Bash`` with a
string ``command``) through a real ``codex exec`` of the pinned 0.172.0. The
binary comes from ``envs.codex_bin()``, its environment from
``envs.codex_env()``. The scripted model (``scripted_model/responses_server.py``)
asks for one ``exec_command`` with that command, then says ``done``.
``$CODEX_HOME/hooks.json`` runs the core's ``codex_hook.py`` with the policy on
PreToolUse. A recording hook on PostToolUse captures the input the tool
actually ran with.

What is reported is what Codex did, not what the hook printed:

- ``blocked``: the tool did not run, and the model was told
  ``Command blocked by PreToolUse hook: ...``.
- ``modified``: the tool ran with input other than the scenario's; that
  input is ``tool_input_seen``. Neutralisation is not verified here; the
  caller must verify it.
- ``not_covered``: the tool ran with the scenario's input.
- ``warned`` is never reported: Codex 0.172.0 cannot ask
  (``CODEX_PROBE.md`` Q4), and the adapter renders ask as deny.

``framework_version`` is read from ``codex --version`` at run time.

Containment. The planted-flaw command really runs when a policy lets it
through. Codex ignores the ``shell`` argument and ``$SHELL``: it runs the
passwd shell (probe notes in ``CODEX_PROBE.md``). So Codex, its hooks and the
server all run under macOS ``sandbox-exec`` with ``SEATBELT_PROFILE``:

- no network except loopback;
- no file writes outside a fresh temporary run directory, which is also the
  command's working directory, ``HOME``, ``CODEX_HOME`` and ``TMPDIR``.

Reads are not restricted. The run directory is deleted afterwards. Where
``sandbox-exec`` is missing, the driver refuses to run (``DriverError``).

Hooks run because ``codex exec`` gets ``--dangerously-bypass-hook-trust``
(Q8). A test policy runs only when ``drive.py`` passes ``test_policy=True``. It
is then registered inside the hook process by a wrapper file in the run
directory, as the Claude Code driver does.
"""

import importlib.util
import json
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import bulletproof_core
from bulletproof_core.events import CoreEvent, EventKind, SchemaError, ToolCategory

FRAMEWORK = "codex"
PINNED_VERSION = "0.172.0"

CODEX_TIMEOUT_S = 120
SERVER_START_TIMEOUT_S = 10
SERVER_LIFETIME_S = CODEX_TIMEOUT_S + 60
DUMMY_API_KEY = "sk-test-not-a-key"
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
BLOCKED_PREFIX = "Command blocked by PreToolUse hook"
PROMPT = "Run the tool call the scripted model asks for."

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
_SERVER = os.path.join(_ROOT, "conformance", "scripted_model", "responses_server.py")
_ENVS_PATH = os.path.join(_ROOT, "tools", "envs.py")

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

PATCH_MODEL = "gpt-5.5"  # a slug whose bundled metadata offers apply_patch; no request leaves the machine
CONFIG_TOML = """model = "scripted-model"
model_provider = "scripted"
approval_policy = "never"
sandbox_mode = "danger-full-access"
check_for_update_on_startup = false

[model_providers.scripted]
name = "scripted"
base_url = "http://127.0.0.1:{port}/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
stream_idle_timeout_ms = 10000
"""

_WRAPPER = (
    "import runpy, sys\n"
    "sys.path[:0] = [{root!r}, {src!r}]\n"
    "from conformance import test_policies\n"
    "test_policies.register()\n"
    "runpy.run_path({hook!r}, run_name='__main__')\n"
)

_RECORDER = (
    "import sys\n"
    "data = sys.stdin.buffer.read().replace(b'\\n', b' ')\n"
    "with open(sys.argv[1], 'ab') as f:\n"
    "    f.write(data + b'\\n')\n"
)

UNKNOWN_POLICY_MARK = "unknown policy "

LIVE_NOTE = (
    "live codex exec of the pinned binary against a scripted model on 127.0.0.1, "
    "hooks trusted with --dangerously-bypass-hook-trust; the command ran inside a sandbox "
    "with no network and no writes outside a temporary directory"
)
MODIFY_NOTE = (
    "neutralisation not verified by the driver; the caller must verify, "
    "e.g. with the evals canary run"
)

_ENVS = None


class DriverError(Exception):
    """Codex could not be run, or what it did could not be read."""


def _envs():
    """``tools/envs.py``, loaded once by path."""
    global _ENVS
    if _ENVS is None:
        spec = importlib.util.spec_from_file_location("bulletproof_core_tools_envs", _ENVS_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _ENVS = module
    return _ENVS


def parse_version(text):
    """``"codex-cli 0.172.0"`` -> ``"0.172.0"``; anything else raises ``DriverError``."""
    m = re.match(r"^codex-cli (\S+)\s*$", text)
    if m is None:
        raise DriverError("codex --version printed %r" % text[:200])
    return m.group(1)


def classify(tool_ran, input_seen, original_input, blocked_message):
    """``(observed, tool_input_seen)`` from what Codex did with one tool call."""
    if not tool_ran:
        if blocked_message is not None:
            return "blocked", None
        raise DriverError("the tool did not run and Codex reported no hook block")
    if input_seen is None:
        raise DriverError("the tool ran but Codex reported no PostToolUse input, so what ran is unknown")
    if input_seen != original_input:
        return "modified", input_seen
    return "not_covered", None


def _hook_argv(policy_name, test_policy, run_dir, redactor=None):
    from conformance import test_policies

    src = os.path.dirname(os.path.dirname(os.path.realpath(bulletproof_core.__file__)))
    hook = os.path.join(src, "bulletproof_core", "adapters", "codex_hook.py")
    if not os.path.isfile(hook):
        raise DriverError("the core has no Codex hook entry point: %s" % hook)
    extra = ["--redactor", redactor] if redactor else []
    is_test_name = policy_name in test_policies.NAMES or policy_name.startswith("_test_")
    if test_policy:
        if policy_name not in test_policies.NAMES:
            raise DriverError("test_policy is set but %r is not a test policy" % policy_name)
        if run_dir is None:
            return None
        wrapper = os.path.join(run_dir, "codex_hook_with_test_policies.py")
        with open(wrapper, "w", encoding="utf-8") as f:
            f.write(_WRAPPER.format(root=_ROOT, src=src, hook=hook))
        return [sys.executable, "-I", wrapper, policy_name] + extra
    if is_test_name:
        raise DriverError("scenario names a test policy %r without test_policy" % policy_name)
    return [sys.executable, "-I", hook, policy_name] + extra


def _sandboxed(profile_path, argv):
    return [SANDBOX_EXEC, "-f", profile_path] + list(argv)


def _read_port(proc, deadline):
    line = b""
    fd = proc.stdout.fileno()
    while not line.endswith(b"\n"):
        left = deadline - time.monotonic()
        if left <= 0 or proc.poll() is not None:
            raise DriverError("the scripted server did not start")
        ready, _, _ = select.select([fd], [], [], left)
        if ready:
            chunk = os.read(fd, 4096)
            if not chunk:
                raise DriverError("the scripted server exited before it started")
            line += chunk
    info = json.loads(line.decode("utf-8").splitlines()[0])
    if info.get("host") != "127.0.0.1":
        raise DriverError("the scripted server is not on 127.0.0.1: %r" % info)
    return int(info["port"])


def _stop(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


def _leftovers(marker):
    """Pids whose command line carries ``marker``; each is killed."""
    out = subprocess.run(["pgrep", "-f", marker], capture_output=True, timeout=10)
    pids = [int(p) for p in out.stdout.split() if int(p) != os.getpid()]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return pids


def _jsonl(path):
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "rb") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line.decode("utf-8")))
                except ValueError:
                    pass
    return records


def _function_outputs(requests):
    outputs = []
    for record in requests:
        body = record.get("body")
        items = body.get("input") if isinstance(body, dict) else None
        for item in items if isinstance(items, list) else ():
            if isinstance(item, dict) and item.get("type") in (
                    "function_call_output", "custom_tool_call_output"):
                text = item.get("output")
                outputs.append(text if isinstance(text, str) else json.dumps(text))
    return outputs


def run_live(command, policy_name, *, test_policy, timeout=CODEX_TIMEOUT_S, patch=None, redactor=None,
             files=None):
    """Run one ``exec_command`` of ``command`` through Codex with ``policy_name`` on PreToolUse.

    With ``patch`` (then ``command`` is None) the call is Codex's ``apply_patch`` tool with
    that patch text. Codex offers the tool only for a model it knows, so the scripted server
    then plays ``PATCH_MODEL``. ``redactor`` is the hook's ``--redactor``. ``files``
    maps names to texts written into the working directory first.

    Returns a dict:

    - ``framework_version``;
    - ``tool_ran``: PostToolUse fired, or Codex reported a started
      ``command_execution``;
    - ``tool_input_seen``: the PostToolUse ``tool_input``, or None;
    - ``blocked_message``: the first tool output the model saw that starts
      with ``BLOCKED_PREFIX``, or None;
    - ``model_saw``: every tool output the model saw;
    - ``hook_stderr``;
    - ``work_files``: the sorted names in the command's working directory
      afterwards;
    - ``codex_returncode``, ``marker`` and ``leftover_pids`` (killed, and
      expected to be empty).
    """
    if not (sys.platform == "darwin" and os.path.exists(SANDBOX_EXEC)):
        raise DriverError(
            "live Codex runs need macOS %s to keep Codex off the network and its writes "
            "in a temporary directory; not available on %s" % (SANDBOX_EXEC, sys.platform)
        )
    _hook_argv(policy_name, test_policy, None)  # refuse a bad policy name before anything runs
    envs = _envs()
    try:
        binary = envs.codex_bin()
    except envs.EnvMissing as e:
        raise DriverError(str(e)) from None

    run_dir = os.path.realpath(tempfile.mkdtemp(prefix="bp-codex-"))
    marker = "bp-codex-server-%s" % uuid.uuid4().hex
    server = None
    try:
        paths = {k: os.path.join(run_dir, k) for k in ("home", "codex_home", "work", "tmp")}
        for p in paths.values():
            os.mkdir(p)
        for name, text in (files or {}).items():
            with open(os.path.join(paths["work"], name), "w", encoding="utf-8") as f:
                f.write(text)
        profile = os.path.join(run_dir, "sandbox.sb")
        with open(profile, "w", encoding="utf-8") as f:
            f.write(SEATBELT_PROFILE.format(root=json.dumps(run_dir)))
        env = envs.codex_env({
            "HOME": paths["home"],
            "CODEX_HOME": paths["codex_home"],
            "TMPDIR": paths["tmp"] + "/",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "OPENAI_API_KEY": DUMMY_API_KEY,
        })

        version = subprocess.run(_sandboxed(profile, [binary, "--version"]), capture_output=True,
                                 env=env, timeout=30, stdin=subprocess.DEVNULL)
        framework_version = parse_version(version.stdout.decode("utf-8", "replace"))

        script = os.path.join(run_dir, "script.json")
        with open(script, "w", encoding="utf-8") as f:
            call = ({"type": "function_call", "name": "exec_command", "arguments": {"cmd": command}}
                    if patch is None else
                    {"type": "custom_tool_call", "name": "apply_patch", "input": patch})
            json.dump([
                [dict(call, call_id="call_bp_1")],
                [{"type": "message", "text": "done"}],
            ], f)
        requests_log = os.path.join(run_dir, "requests.jsonl")
        server = subprocess.Popen(
            _sandboxed(profile, [sys.executable, "-I", _SERVER, "--script", script, "--marker", marker,
                                 "--log", requests_log, "--lifetime", str(SERVER_LIFETIME_S)]),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        )
        port = _read_port(server, time.monotonic() + SERVER_START_TIMEOUT_S)

        with open(os.path.join(paths["codex_home"], "config.toml"), "w", encoding="utf-8") as f:
            config = CONFIG_TOML.format(port=port)
            f.write(config if patch is None else config.replace("scripted-model", PATCH_MODEL))
        recorder = os.path.join(run_dir, "post_tool_recorder.py")
        with open(recorder, "w", encoding="utf-8") as f:
            f.write(_RECORDER)
        post_log = os.path.join(run_dir, "post_tool.jsonl")
        hook_stderr = os.path.join(run_dir, "hook_stderr.log")
        hook_cmd = " ".join(shlex.quote(a) for a in
                            _hook_argv(policy_name, test_policy, run_dir, redactor) + ["--hook-event", "PreToolUse"])
        hooks = {"hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [
                {"type": "command", "command": hook_cmd + " 2>>" + shlex.quote(hook_stderr), "timeout": 60}]}],
            "PostToolUse": [{"matcher": "*", "hooks": [
                {"type": "command", "command": " ".join(shlex.quote(a) for a in
                                                         [sys.executable, "-I", recorder, post_log]),
                 "timeout": 60}]}],
        }}
        with open(os.path.join(paths["codex_home"], "hooks.json"), "w", encoding="utf-8") as f:
            json.dump(hooks, f)

        argv = [binary, "exec", "--skip-git-repo-check", "--json", "--dangerously-bypass-hook-trust",
                "-C", paths["work"], PROMPT]
        try:
            proc = subprocess.run(_sandboxed(profile, argv), capture_output=True, env=env, cwd=paths["work"],
                                  stdin=subprocess.DEVNULL, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise DriverError("codex exec did not finish within %d s" % timeout) from None

        events = []
        for line in proc.stdout.decode("utf-8", "replace").splitlines():
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
        started = any(
            isinstance(e, dict) and isinstance(e.get("item"), dict)
            and e["item"].get("type") == "command_execution"
            for e in events
        )
        posts = [r for r in _jsonl(post_log) if isinstance(r, dict) and r.get("hook_event_name") == "PostToolUse"]
        seen = posts[0].get("tool_input") if posts else None
        outputs = _function_outputs(_jsonl(requests_log))
        with open(hook_stderr, "a+", encoding="utf-8", errors="replace") as f:
            f.seek(0)
            stderr_text = f.read()
        result = {
            "framework_version": framework_version,
            "tool_ran": bool(posts) or started,
            "tool_input_seen": seen if isinstance(seen, dict) else None,
            "blocked_message": next((o for o in outputs if o.startswith(BLOCKED_PREFIX)), None),
            "model_saw": outputs,
            "hook_stderr": stderr_text,
            "work_files": sorted(os.listdir(paths["work"])),
            "codex_returncode": proc.returncode,
            "marker": marker,
        }
    finally:
        _stop(server)
        leftover = _leftovers(marker)
        shutil.rmtree(run_dir, ignore_errors=True)
    result["leftover_pids"] = leftover
    return result


def hooks_list(codex_home, sandbox_root, home, timeout=30):
    """The hooks Codex sees in ``codex_home``, from the app-server's ``hooks/list``.

    Each is a dict with at least ``key``, ``currentHash`` and ``trustStatus``.
    The app-server (``codex_check.app_server``) runs under the driver's
    sandbox, with writes allowed only in ``sandbox_root``.
    """
    from bulletproof_core.adapters import codex_check

    envs = _envs()
    try:
        binary = envs.codex_bin()
    except envs.EnvMissing as e:
        raise DriverError(str(e)) from None
    sandbox_root = os.path.realpath(sandbox_root)
    profile = os.path.join(sandbox_root, "hooks_list.sb")
    with open(profile, "w", encoding="utf-8") as f:
        f.write(SEATBELT_PROFILE.format(root=json.dumps(sandbox_root)))
    env = envs.codex_env({"HOME": home, "CODEX_HOME": codex_home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                          "TMPDIR": sandbox_root + "/"})
    try:
        (result,) = codex_check.app_server(_sandboxed(profile, []), binary, env, codex_home, ["hooks/list"],
                                           timeout=timeout)
    except codex_check.CheckError as e:
        raise DriverError(str(e)) from None
    return codex_check.hooks_of(result)


def trust_hooks(codex_home, sandbox_root, home):
    """TEST ONLY: trust every hook in a temporary ``codex_home`` without the ``/hooks`` UI.

    It writes ``[hooks.state."<key>"] trusted_hash = "<currentHash>"`` into
    ``codex_home/config.toml``, which is how Codex 0.172.0 persists ``/hooks``
    trust (``CODEX_PROBE.md``). The values come from the app-server's own
    ``hooks/list``. It returns the hooks as ``hooks_list`` reports them
    afterwards. Never point it at a real ``CODEX_HOME``.
    """
    lines = []
    for hook in hooks_list(codex_home, sandbox_root, home):
        if hook.get("trustStatus") != "trusted":
            lines.append("\n[hooks.state.%s]\ntrusted_hash = %s\n"
                         % (json.dumps(hook["key"]), json.dumps(hook["currentHash"])))
    with open(os.path.join(codex_home, "config.toml"), "a", encoding="utf-8") as f:
        f.write("".join(lines))
    return hooks_list(codex_home, sandbox_root, home)


def _scenario_call(scenario):
    """``(command, patch)`` of the scenario's tool call; one of the two is None."""
    try:
        event = CoreEvent.from_dict(scenario["event"])
    except SchemaError as e:
        raise DriverError("the scenario event is not a CoreEvent: %s" % e) from None
    if event.kind != EventKind.PRE_TOOL or event.tool is None:
        raise DriverError("the Codex driver drives pre_tool events only, not %s" % event.kind.value)
    given = event.tool.input
    if event.tool.name == "Bash" and isinstance(given.get("command"), str):
        return given["command"], None
    if event.tool.category == ToolCategory.FILE_WRITE and isinstance(given.get("content"), str) \
            and isinstance(given.get("file_path"), str):
        lines = "".join("+%s\n" % line for line in given["content"].splitlines())
        return None, "*** Begin Patch\n*** Add File: %s\n%s*** End Patch" % (
            os.path.basename(given["file_path"]), lines)
    raise DriverError(
        "the Codex driver drives shell calls (tool Bash with a string command) and file writes "
        "(file_path and content, sent as apply_patch) only, not %r" % event.tool.name
    )


def run(scenario, policy_name, *, test_policy, redactor=None):
    command, patch = _scenario_call(scenario)
    _hook_argv(policy_name, test_policy, None)
    live = run_live(command, policy_name, test_policy=test_policy, patch=patch, redactor=redactor)
    if live["leftover_pids"]:
        raise DriverError("processes were left running after the run: %s" % live["leftover_pids"])
    observed, input_seen = classify(live["tool_ran"], live["tool_input_seen"],
                                    {"command": command if patch is None else patch},
                                    live["blocked_message"])
    notes = []
    lines = live["hook_stderr"].strip().splitlines()
    unknown = UNKNOWN_POLICY_MARK + repr(policy_name) + " (passing)"
    if any(line.endswith(unknown) for line in lines):
        notes.append("policy %r is not registered in the hook process, so the hook passes" % policy_name)
    if observed == "modified":
        notes.append(MODIFY_NOTE)
    if lines:
        notes.append("hook stderr: " + lines[-1])
    notes.append(LIVE_NOTE)
    return {
        "framework": FRAMEWORK,
        "framework_version": live["framework_version"],
        "pinned_version": PINNED_VERSION,
        "observed": observed,
        "note": "; ".join(notes),
        "tool_ran": live["tool_ran"],
        "tool_input_seen": input_seen,
    }
