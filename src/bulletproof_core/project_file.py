"""The project file: what a team expects of every adapter on one repository (docs/project-file.md).

``bulletproof-project.json`` at the root of a repository names the policies, the settings,
the core version and the plan a team works with. Each adapter compares itself with it and
reports what differs.

The file comes from the repository, so it is untrusted. All it can lead to is a report:
nothing here returns a verdict, runs a policy or hands the file's text to one. The report is
made of fixed sentences, this core's own names, and a version that must look like one. The
file is read up to ``MAX_BYTES`` without following a link, and so is the plan it names,
below the repository's root only. No problem with the file or its content leaves this
module as an exception.

The hook loads this module only when there is a file of that name at or above the working
directory, so a repository without one costs it a few file lookups. It imports little.
"""

from __future__ import annotations

import os
import stat
import sys

from . import __version__

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

FILE_NAME = "bulletproof-project.json"
FORMAT = "bulletproof-project/v1"
MAX_BYTES = 64 * 1024
MAX_PLAN_BYTES = 1024 * 1024
MAX_SETTINGS_BYTES = 1024 * 1024
MAX_ITEMS = 64
MAX_PATH = 4096         # a longer working directory is no real one, and walking up it takes time
REPEAT_S = 12 * 3600    # a hook repeats an unchanged difference after this long

# As in schemas/project-file.v1.schema.json. Compiled only once there is a file to check.
VERSION = r"^[0-9][0-9A-Za-z.+-]{0,31}$"
POLICY = r"^[A-Za-z0-9_.-]{1,64}$"
SETTING = r"^[A-Z][A-Z0-9_]{0,63}$"
VALUE = r"^[ -~]{0,64}$"
PLAN_PATH = r"^(?!\.{0,2}(/|$))(?!.*/\.{0,2}(/|$))[^\\\u0000-\u001f\u007f]{1,512}$"
SHA256 = r"^[0-9a-f]{64}$"


class Unusable(Exception):
    """A file that cannot be used; the message says why, without any of its text."""


# ------------------------------------------------------------------------------ settings
def _window(value: str) -> Any:
    from .policies.session_collision_guard import _window_s

    return _window_s(value)


# The settings a team can record: the policy that reads each, and what a value means to it
# ("" for one that is not set), so that two spellings of one meaning are no difference.
SETTINGS = {
    "CLAUDE_DATA_CLASSIFICATION_GATE": ("approval_gate", lambda v: v.lower() in ("1", "true", "yes")),
    "SESSION_COLLISION_ENFORCE": ("session_collision_guard", lambda v: v == "1"),
    "SESSION_COLLISION_WINDOW_S": ("session_collision_guard", _window),
}


def _effective(name: str, value: str) -> str:
    """What ``value`` means for the setting ``name``, as text: ``1`` or ``0``, or the seconds."""
    return str(int(SETTINGS[name][1](value)))


# ------------------------------------------------------------------------------ reading
def find_root(start: Any) -> str:
    """The nearest directory at or above ``start`` that holds ``.git``, else ``start``;
    ``""`` when ``start`` is not an absolute path of at most ``MAX_PATH`` characters."""
    if not isinstance(start, str) or len(start) > MAX_PATH or not os.path.isabs(start):
        return ""
    here = start = os.path.abspath(start)
    while True:
        if os.path.lexists(os.path.join(here, ".git")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            return start
        here = parent


def _supported() -> bool:
    """Whether this system can open a file without following a link."""
    return hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd


def _read(folder: str, path: str, limit: int, links: bool = False) -> bytes:
    """The regular file at ``path`` (``/``-separated) below ``folder``, at most ``limit`` bytes.

    No part of ``path`` may be a link unless ``links``. ``FileNotFoundError`` when it is not
    there; ``Unusable`` for anything else that is wrong."""
    if not _supported():
        raise FileNotFoundError(path)   # as if there were no file
    nofollow = 0 if links else os.O_NOFOLLOW
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        raise FileNotFoundError(path) from None     # nothing is known to be there
    try:
        try:
            parts = path.split("/")
            for part in parts[:-1]:
                below = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=fd)
                os.close(fd)
                fd = below
            # O_NONBLOCK: a named pipe must not hold the call up.
            file = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | nofollow, dir_fd=fd)
        finally:
            os.close(fd)
        try:
            if not stat.S_ISREG(os.fstat(file).st_mode):
                raise Unusable("not a plain file")
            chunks, left = [], limit + 1
            while left:
                chunk = os.read(file, left)
                if not chunk:
                    break
                chunks.append(chunk)
                left -= len(chunk)
        finally:
            os.close(file)
    except FileNotFoundError:
        raise
    except (OSError, ValueError):   # ValueError: a name this system cannot encode
        raise Unusable("a link, or not readable") from None
    if not left:
        raise Unusable("too large")
    return b"".join(chunks)


def _check(data: Any) -> dict:
    """``data`` when it is a project file as the schema describes it; else raise ``Unusable``."""
    import re

    def fits(pattern: str, value: Any) -> bool:
        # \Z rather than $, which also matches before a last line break.
        return isinstance(value, str) and re.match(pattern[:-1] + r"\Z", value) is not None

    if not isinstance(data, dict) or not isinstance(data.get("format"), str):
        raise Unusable("not a project file")
    if data["format"] != FORMAT:
        raise Unusable("not in format %s, the one this core reads" % FORMAT)
    rules, plan = data.get("rules"), data.get("plan")
    if set(data) - {"plan"} != {"format", "core_version", "rules"} or not fits(VERSION, data["core_version"]):
        raise Unusable("not as the format describes")
    if not isinstance(rules, dict) or set(rules) != {"policies", "settings"}:
        raise Unusable("its rules are not as the format describes")
    policies, settings = rules["policies"], rules["settings"]
    if (not isinstance(policies, list) or len(policies) > MAX_ITEMS
            or not all(fits(POLICY, name) for name in policies)
            or not isinstance(settings, dict) or len(settings) > MAX_ITEMS
            or not all(fits(SETTING, k) and fits(VALUE, v) for k, v in settings.items())):
        raise Unusable("its rules are not as the format describes")
    if "plan" in data and not (isinstance(plan, dict) and set(plan) == {"path", "sha256"}
                               and fits(PLAN_PATH, plan["path"]) and fits(SHA256, plan["sha256"])):
        raise Unusable("its plan is not as the format describes")
    return data


def load(root: str) -> Optional[dict]:
    """The project file of the repository at ``root``; None when there is none."""
    import json

    try:
        raw = _read(root, FILE_NAME, MAX_BYTES)
    except FileNotFoundError:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Unusable("not JSON") from None
    return _check(data)


def _digest(root: str, path: str) -> str:
    import hashlib

    return hashlib.sha256(_read(root, path, MAX_PLAN_BYTES)).hexdigest()


# ------------------------------------------------------------------------------ comparing
def differences(root: str, project: dict, policies: Optional[Sequence[str]],
                env: Optional[Mapping[str, str]], in_use: Optional[Set[str]]) -> List[str]:
    """What differs from ``project`` here, one line each.

    ``policies`` are the ones whose settings ``env`` holds (either may be None: settings are
    not compared). ``in_use`` is every policy this setup runs, None when that is not known.
    A policy the project does not name is no difference: a person may run more."""
    from .policies import policy_names

    lines = []
    if project["core_version"] != __version__:
        lines.append("core version %s here, %s in the project file" % (__version__, project["core_version"]))
    known = policy_names()
    wanted, settings = project["rules"]["policies"], project["rules"]["settings"]
    unknown = len(set(wanted).difference(known)) + len(set(settings).difference(SETTINGS))
    if unknown:
        lines.append("%d rules this core does not know" % unknown)
    if in_use is not None:
        missing = [name for name in known if name in wanted and name not in in_use]
        if missing:
            lines.append("policies not in use here: %s" % ", ".join(missing))
    if policies is not None and env is not None:
        for name, (policy, meaning) in SETTINGS.items():
            # A project that names the policy and not the setting expects the default.
            if policy in policies and (name in settings or policy in wanted) \
                    and meaning(settings.get(name, "")) != meaning(str(env.get(name) or "")):
                lines.append("setting %s differs" % name)
    if "plan" in project:
        try:
            if _digest(root, project["plan"]["path"]) != project["plan"]["sha256"]:
                lines.append("the plan here is not the one in the project file")
        except (FileNotFoundError, Unusable):
            lines.append("the plan cannot be read here")
    return lines


def _compare(root: str, policies: Sequence[str], env: Optional[Mapping[str, str]],
             in_use: Any) -> List[str]:
    """``differences`` for an adapter; ``in_use`` is called only when there is a file."""
    try:
        project = load(root) if root else None
        return [] if project is None else differences(root, project, policies, env, in_use())
    except Unusable as exc:
        return ["the file cannot be used (%s)" % exc]


def _message(adapter: str, lines: Sequence[str]) -> str:
    return "Bulletproof: this set-up (%s) does not match %s: %s. No decision changes." % (
        adapter, FILE_NAME, "; ".join(lines))


# ------------------------------------------------------------------------------ adapters in a process
_told: Set[tuple] = set()


def report(adapter: str, policies: Sequence[str], env: Optional[Mapping[str, str]]) -> List[str]:
    """For an adapter that lives in the agent's process and knows all its ``policies``: the
    lines to note, the same ones once per process. The project is the working directory's."""
    try:
        root = find_root(os.getcwd())
        lines = _compare(root, policies, env, lambda: set(policies))
        key = (adapter, root, tuple(lines))
        if not lines or key in _told:
            return []
        _told.add(key)
        return [_message(adapter, lines)]
    except Exception:  # noqa: BLE001 - a report must not stop an adapter
        return []


# ------------------------------------------------------------------------------ hooks
def _hook_files(label: str, root: str) -> List[tuple]:
    """``(folder, path, links allowed)`` of the settings files that arm ``label``'s hooks: fixed
    places, never one the project file names. The person's own may be links, as in a dotfiles
    set-up; the repository's may not."""
    home = os.path.expanduser("~")
    if label == "claude_code_hook":
        own = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude")
        return [(own, "settings.json", True), (root, ".claude/settings.json", False),
                (root, ".claude/settings.local.json", False)]
    if label == "codex_hook":
        own = os.environ.get("CODEX_HOME") or os.path.join(home, ".codex")
        return [(own, "hooks.json", True), (root, ".codex/hooks.json", False)]
    return []


def _armed(label: str, root: str) -> Set[str]:
    """The words of every hook command in those files: a hook line names its policy in one."""
    import json

    words: Set[str] = set()
    for folder, path, links in _hook_files(label, root):
        try:
            hooks = json.loads(_read(folder, path, MAX_SETTINGS_BYTES, links).decode("utf-8"))["hooks"]
            for groups in hooks.values():
                for group in groups:
                    for hook in group["hooks"]:
                        words.update(word.strip("'\"") for word in str(hook.get("command")).split())
        except Exception:  # noqa: BLE001 - not there, or not as expected: it arms nothing we can see
            continue
    return words


def hook_notice(label: str, cwd: Any, policy: str, env: Mapping[str, str]) -> str:
    """For a hook process, which runs one policy on one call: the message to show, or ``""``.

    It finds the other policies in the hook settings. When ``policy`` itself is not named
    there, hooks are armed some other way (a plugin, a launcher) and it says nothing about
    policies that are missing."""
    try:
        root = find_root(cwd)

        def in_use() -> Optional[Set[str]]:
            words = _armed(label, root)
            return words if policy in words else None

        lines = [line for line in _compare(root, (policy,), env, in_use) if _due(label, root, line)]
        return _message(label, lines) if lines else ""
    except Exception:  # noqa: BLE001 - a report must not stop a hook
        return ""


def _due(label: str, root: str, line: str) -> bool:
    """True when ``line`` was not reported in the last ``REPEAT_S`` seconds, and note that it is now.

    The note is an empty file in the user's cache folder, named by a hash. When it cannot be
    written the line is reported again."""
    import hashlib
    import time

    folder = os.path.join(os.path.expanduser("~"), ".cache", "bulletproof-core", "project-file")
    path = os.path.join(folder, hashlib.sha256(os.fsencode("\0".join((label, root, line)))).hexdigest())
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            return True
        except FileExistsError:
            pass
        if 0 <= time.time() - os.lstat(path).st_mtime < REPEAT_S:
            return False
        os.utime(path, follow_symlinks=False)
    except OSError:
        pass
    return True


# ------------------------------------------------------------------------------ commands
HOOKS = ("claude_code_hook", "codex_hook")


def _write(args: Any, root: str) -> int:
    """Write the file. What is not given stays as the present file has it; the version and the
    plan's digest are always taken from here."""
    import json

    from .policies import policy_names

    old: Dict[str, Any] = load(root) or {}
    rules = old.get("rules")
    policies = args.policy or (rules["policies"] if rules else None)
    if policies is None:
        armed = set().union(*(_armed(label, root) for label in HOOKS))
        policies = [name for name in policy_names() if name in armed]
        if not policies:
            raise Unusable("no policies found in the hook settings; name them with --policy")
    strange = sorted(set(args.policy or ()).difference(policy_names()))
    if strange:
        raise Unusable("this core has no policy %s" % ", ".join(map(repr, strange)))
    settings = dict(rules["settings"]) if rules else {}
    for name, (policy, _) in SETTINGS.items():
        if policy in policies and name not in settings:
            # A file that names the policy already and not the setting expects the default.
            here = "" if rules and policy in rules["policies"] else os.environ.get(name, "")
            settings[name] = _effective(name, here)
    for item in args.setting or ():
        name, given, value = item.partition("=")
        if not given or name not in SETTINGS:
            raise Unusable("--setting takes NAME=VALUE, with a name from: %s" % ", ".join(SETTINGS))
        settings[name] = _effective(name, value)
    data: Dict[str, Any] = {"format": FORMAT, "core_version": __version__,
                            "rules": {"policies": sorted(set(policies)), "settings": settings}}
    target = os.path.join(root, FILE_NAME)
    path = args.plan or old.get("plan", {}).get("path")
    if path:
        data["plan"] = {"path": path, "sha256": "0" * 64}
        _check(data)    # the path, before it is read
        try:
            data["plan"]["sha256"] = _digest(root, path)
        except FileNotFoundError:
            raise Unusable("there is no plan at %r" % path) from None
        except Unusable as exc:
            raise Unusable("the plan is %s" % exc) from None
        if os.path.lexists(target) and os.path.samefile(os.path.join(root, path), target):
            raise Unusable("the project file cannot be its own plan")
    _check(data)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    part = "%s.%d.tmp" % (target, os.getpid())
    with open(part, "x", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(part, target)
    print(text, end="")
    return 0


def _check_command(args: Any, root: str) -> int:
    """Compare the version, the plan and the rules of each hook set-up found, or of the
    policies named; 1 when something differs."""
    from .policies import policy_names

    project = load(root)
    if project is None:
        raise Unusable("there is no %s in %s" % (FILE_NAME, root))
    if args.policy:
        setups = [("this setup", set(args.policy))]
    else:
        setups = []
        for label in HOOKS:
            words = _armed(label, root)
            if words.intersection(policy_names()):
                setups.append((label, words))
            elif words:
                print("%s: no policy of this core found here, not compared" % label)
    if not setups:
        raise Unusable("no hook settings name a policy; name yours with --policy")
    found = 0
    for label, words in setups:
        lines = differences(root, project, sorted(words), os.environ, words)
        found += len(lines)
        print("%s: %s" % (label, "; ".join(lines) or "no difference"))
    return 1 if found else 0


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m bulletproof_core.project_file",
                                     description="What a team expects of every adapter on one repository.")
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("write", help="write or refresh %s" % FILE_NAME)
    write.add_argument("--setting", action="append", metavar="NAME=VALUE", help="record a setting; repeatable")
    write.add_argument("--plan", help="the plan file, relative to the repository")
    write.set_defaults(run=_write)
    check = commands.add_parser("check", help="compare this set-up with it; exit 1 when it differs")
    check.set_defaults(run=_check_command)
    for command in (write, check):
        command.add_argument("--policy", action="append",
                             help="a policy in use; repeatable (default: from the file or the hook settings)")
        command.add_argument("--root", help="the repository (default: the one of the working directory)")
    args = parser.parse_args(argv)
    try:
        if not _supported():
            raise Unusable("this system cannot open a file without following links, so nothing is read or written")
        root = os.path.abspath(args.root) if args.root else find_root(os.getcwd())
        if not root:
            raise Unusable("the working directory's path is too long to find the repository; nothing is read or written")
        return args.run(args, root)
    except (Unusable, OSError) as exc:
        sys.stderr.write("bulletproof-core project_file: %s\n" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
