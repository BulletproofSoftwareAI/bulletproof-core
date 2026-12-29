"""Record golden cases: run a governance guard on each payload and keep what it did.

Usage::

    python tools/record_golden.py --guards-dir <governance checkout>/guards \\
        --guard self_kill_guard --in payloads.jsonl --out cases.jsonl \\
        [--python /usr/bin/python3]

Each payload runs as ``<python> -I <guards-dir>/<guard>.py`` with the payload
on stdin, as raw UTF-8 JSON (as Claude Code sends it); a guard in ``PLUGIN_ARMED``
runs as ``<python> -I tools/plugin_armed.py <guards-dir>/<guard>.py``, the way the
plugin arms it. Each output line is
``{"payload": <payload as given>, "stdout": <str>, "exit": <int>}``; stderr is
dropped. ``--python`` defaults to the interpreter running this tool.

Tokens in ``tool_input.command`` (a string command only) are replaced before
the guard reads its stdin:

- ``{SELF_PID}``: the guard's own pid;
- ``{PARENT_PID}``: this process, the guard's parent;
- ``{FOREIGN_PID}``: ``999999``, a pid outside the ancestry;
- ``{PARENT_NAME}``: the basename of this process's argv[0] as ps(1) reports
  it, for the ``pgrep -x <name>`` cases.

The stored payload keeps the tokens. The written stdout is passed through
``scrub``, so the corpus holds no machine paths, pids or process names; the
replay must scrub its live output the same way before comparing. A pid the
guard names becomes the token it stands for (``{PARENT_PID}``, ``{SELF_PID}``,
``{FOREIGN_PID}``), and the command it quotes for that pid ``{PARENT_COMMAND}``,
``{SELF_COMMAND}`` or ``{PARENT_ARGV0}``, but only when the pid and the command
are that case's own values; any other pid or command stays as written.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

FOREIGN_PID = "999999"
# Guards recorded and replayed as the plugin arms them (tools/plugin_armed.py), because
# PLUGIN_ARMED changes their decision or wording; every other guard runs as a script.
PLUGIN_ARMED = frozenset({"destructive_action_guard"})
PLUGIN_ARMED_LAUNCHER = os.path.join(os.path.dirname(os.path.realpath(__file__)), "plugin_armed.py")
TOKENS = ("SELF_PID", "PARENT_PID", "FOREIGN_PID", "PARENT_NAME")
TIMEOUT_S = 120

_PS = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p)), "/bin/ps")

# self_kill_guard writes these from the live process table. Inside the JSON
# text a line break is the two characters backslash and "n".
_ANCESTRY = re.compile(r"Your own ancestry right now: .*?(?=\\n|\"|$)")
_LABEL = r"(?:this session's own process|an ancestor of this session)"
_HIT_END = r"(?=; |\.\\n)"
GUARD_QUOTE_CHARS = 60  # self_kill_guard quotes at most this much of a command

# The processes a case can name: (pid token, command placeholder, argv[0] placeholder).
PROCESSES = (
    ("{SELF_PID}", "{SELF_COMMAND}", "{SELF_ARGV0}"),
    ("{PARENT_PID}", "{PARENT_COMMAND}", "{PARENT_ARGV0}"),
    ("{FOREIGN_PID}", "", ""),
)
IDENTITY_KEYS = frozenset(k for pid, command, _ in PROCESSES for k in (pid, command) if k)


def guard_entry(guards_dir: str, guard: str) -> Tuple[str, List[str]]:
    """``(entry, args)`` that run ``guard`` from ``guards_dir`` as the baseline: the guard
    itself, or ``tools/plugin_armed.py <guard>`` for a guard in ``PLUGIN_ARMED``."""
    path = os.path.join(guards_dir, guard + ".py")
    if guard in PLUGIN_ARMED:
        return PLUGIN_ARMED_LAUNCHER, [path]
    return path, []


def _parent_name() -> str:
    """Basename of this process's argv[0] as ps reports it (what a guard sees)."""
    try:
        out = subprocess.run(
            [_PS, "-o", "command=", "-p", str(os.getpid())],
            capture_output=True, text=True, timeout=5,
        ).stdout.split()
    except Exception:
        out = []
    return os.path.basename(out[0]) if out else os.path.basename(sys.executable)


def _substitute(payload: dict, values: Dict[str, str]) -> dict:
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        return payload
    command = tool_input["command"]
    for name, value in values.items():
        command = command.replace("{%s}" % name, value)
    return dict(payload, tool_input=dict(tool_input, command=command))


def _ps_command(pid: int) -> str:
    """``pid``'s command line as ps reports it, or ``""``."""
    try:
        return subprocess.run(
            [_PS, "-ww", "-o", "command=", "-p", str(pid)],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
    except Exception:
        return ""


# Prints the command line ps reports for the probe itself.
_PROBE = ("import os,subprocess,sys;sys.stdout.write(subprocess.run([%r,'-ww','-o','command=','-p',"
          "str(os.getpid())],capture_output=True,text=True).stdout.strip())" % _PS)


def process_commands(python: str, entry: str, args: Sequence[str] = ()) -> Dict[str, str]:
    """``{SELF_COMMAND}`` and ``{PARENT_COMMAND}``: the command lines ps will report.

    ``{SELF_COMMAND}`` is ``python -I entry *args`` as ps shows it. An
    interpreter may re-execute itself (Apple's ``/usr/bin/python3``, a
    framework build), so argv[0] is taken from a probe run the same way
    rather than from ``python``. ``{PARENT_COMMAND}`` is this process. Raises
    ``RuntimeError`` when the probe's own command line is not what it ran.
    """
    suffix = " " + " ".join(["-I", "-c", _PROBE])
    shown = subprocess.run([python, "-I", "-c", _PROBE], capture_output=True, text=True,
                           timeout=30, check=True).stdout
    if not shown.endswith(suffix) or len(shown) == len(suffix):
        raise RuntimeError("ps does not show how %s was run" % python)
    return {"{SELF_COMMAND}": " ".join([shown[:-len(suffix)], "-I", entry] + list(args)),
            "{PARENT_COMMAND}": _ps_command(os.getpid())}


def _run(guard_path: str, payloads: Iterable[dict], python: str, subst: Dict[str, str],
         args: Sequence[str]) -> Iterator[Tuple[dict, Dict[str, str]]]:
    defaults = {"PARENT_PID": str(os.getpid()), "FOREIGN_PID": FOREIGN_PID,
                "PARENT_NAME": _parent_name()}
    for payload in payloads:
        proc = subprocess.Popen(
            [python, "-I", guard_path] + list(args),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        values = dict(defaults, SELF_PID=str(proc.pid))
        values.update(subst)
        stdin = json.dumps(_substitute(payload, values), ensure_ascii=False).encode("utf-8")
        try:
            out, _ = proc.communicate(stdin, timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        yield {"payload": payload, "stdout": out.decode("utf-8"), "exit": proc.returncode}, values


def record(guard_path: str, payloads: Iterable[dict], python: str,
           subst: Dict[str, str], args: Sequence[str] = ()) -> Iterator[dict]:
    """Run ``python -I guard_path *args`` once per payload; yield payload, stdout, exit.

    ``subst`` overrides the default token values; ``{SELF_PID}`` defaults to
    the pid of the guard process, known once it has started and before it
    is given its stdin.
    """
    for case, _ in _run(guard_path, payloads, python, subst, args):
        yield case


def record_with_identity(guard_path: str, payloads: Iterable[dict], python: str,
                         subst: Dict[str, str], args: Sequence[str] = ()
                         ) -> Iterator[Tuple[dict, Dict[str, str]]]:
    """``record``, yielding each case with its identity literals for ``scrub``.

    The identity is the case's ``{SELF_PID}``, ``{PARENT_PID}`` and
    ``{FOREIGN_PID}`` values and the ``process_commands``. The commands
    describe the real guard and this process, so they hold only while
    ``subst`` leaves the two pids alone.
    """
    commands = process_commands(python, guard_path, args)
    for case, values in _run(guard_path, payloads, python, subst, args):
        identity = {"{%s}" % name: values[name] for name in ("SELF_PID", "PARENT_PID", "FOREIGN_PID")}
        identity.update(commands)
        yield case, identity


def _json_text(text: str) -> str:
    """``text`` as it appears inside a JSON string written with ``ensure_ascii``."""
    return json.dumps(text)[1:-1]


def _scrub_process(out: str, pid_key: str, command_key: str, argv0_key: str,
                   literals: Dict[str, str]) -> str:
    """Replace one process's pid, then the command quoted for that pid, with placeholders.

    The pid is replaced only in the guard's pid positions and only when it is
    ``literals[pid_key]``; the command only when it is the guard's quote of
    ``literals[command_key]`` and follows that same pid.
    """
    pid = literals.get(pid_key, "")
    if not pid:
        return out
    value, key = re.escape(pid), lambda _m: pid_key
    out = re.sub(r"(?<=PID )%s(?= is %s \()" % (value, _LABEL), key, out)
    out = re.sub(r"(?<=process group )%s(?= is in this session's own ancestry)" % value, key, out)
    out = re.sub(r"(?<=matches PID )%s(?= in this session's own ancestry \()" % value, key, out)
    command = literals.get(command_key, "") if command_key else ""
    if command:
        argv0 = command.split()[0] if command.split() else ""
        for prefix, quoted, placeholder in (
                (r"PID %s is %s \(" % (re.escape(pid_key), _LABEL), command, command_key),
                (r"matches PID %s in this session's own ancestry \(" % re.escape(pid_key), argv0,
                 argv0_key)):
            if quoted:
                out = re.sub(r"(%s)%s(?=\)%s)" % (
                    prefix, re.escape(_json_text(quoted[:GUARD_QUOTE_CHARS])), _HIT_END),
                    lambda m, p=placeholder: m.group(1) + p, out)
    return out


def scrub(stdout: str, literals: Dict[str, str]) -> str:
    """Replace machine-specific text in a guard's stdout with placeholders.

    self_kill_guard's ancestry line becomes ``<ANCESTRY>``. A pid it names
    becomes ``{SELF_PID}``, ``{PARENT_PID}`` or ``{FOREIGN_PID}`` when it is
    that ``literals`` value, and the command or argv[0] it quotes for that
    pid ``{SELF_COMMAND}``, ``{PARENT_COMMAND}``, ``{SELF_ARGV0}`` or
    ``{PARENT_ARGV0}`` when it is that process's ``literals`` command. Any
    other pid or command is left as written, so a deny naming the wrong
    process cannot compare equal. Then each other ``literals`` value (a path
    or a name), where it stands as a whole word, becomes its key. Text
    matching none of these is unchanged.
    """
    out = _ANCESTRY.sub("Your own ancestry right now: <ANCESTRY>", stdout)
    for pid_key, command_key, argv0_key in PROCESSES:
        out = _scrub_process(out, pid_key, command_key, argv0_key, literals)
    for placeholder, text in sorted(literals.items(), key=lambda kv: -len(kv[1])):
        if text and placeholder not in IDENTITY_KEYS:
            out = re.sub(r"(?<![\w.-])%s(?![\w.-])" % re.escape(text),
                         lambda _m, p=placeholder: p, out)
    return out


def case_literals(payload: dict, machine: Dict[str, str], parent_name: str,
                  identity: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The ``scrub`` literals for one case.

    ``machine`` (the redactor and interpreter paths), plus ``{PARENT_NAME}``
    for ``parent_name`` when the payload's string command uses that token,
    plus the case's ``identity`` from ``record_with_identity``.
    """
    literals = dict(machine)
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if isinstance(command, str) and "{PARENT_NAME}" in command:
        literals["{PARENT_NAME}"] = parent_name
    literals.update(identity or {})
    return literals


def _executable(python: str) -> str:
    """``sys.executable`` as the guard will see it under ``python``."""
    return subprocess.run(
        [python, "-I", "-c", "import sys; sys.stdout.write(sys.executable)"],
        capture_output=True, text=True, timeout=30, check=True,
    ).stdout


def read_jsonl(path: str) -> List[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# Guards recorded only by their fixture harness (``tools/replay.py``'s ``FIXTURE_HARNESS``).
FIXTURE_RECORDERS = {"install_gate_guard": "tools/install_gate_fixture.py"}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Record golden cases for one guard.")
    parser.add_argument("--guards-dir", required=True)
    parser.add_argument("--guard", required=True)
    parser.add_argument("--in", dest="inp", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args(argv)

    if not re.fullmatch(r"[a-z0-9_]+", args.guard):
        parser.error("--guard is a guard's name, not a path: %r" % args.guard)
    if args.guard in FIXTURE_RECORDERS:
        # Run directly, the guard would read this account's own policy and write its log.
        parser.error("%s is recorded inside its fixture world: use %s record"
                     % (args.guard, FIXTURE_RECORDERS[args.guard]))
    guards_dir = os.path.abspath(args.guards_dir)
    guard_path = os.path.join(guards_dir, args.guard + ".py")
    if not os.path.isfile(guard_path):
        parser.error("no guard at %s" % guard_path)
    payloads = read_jsonl(args.inp)
    parent_name = _parent_name()
    machine = {"<REDACTOR>": os.path.join(guards_dir, "redact-secrets.py"),
               "<PYTHON>": _executable(args.python)}
    entry, entry_args = guard_entry(guards_dir, args.guard)

    count = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for case, identity in record_with_identity(entry, payloads, args.python,
                                                   {"PARENT_NAME": parent_name}, entry_args):
            literals = case_literals(case["payload"], machine, parent_name, identity)
            case["stdout"] = scrub(case["stdout"], literals)
            out.write(json.dumps(case, ensure_ascii=False) + "\n")
            count += 1
    sys.stdout.write("%d cases written\n" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
