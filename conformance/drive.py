"""Run one planted-flaw scenario through one adapter and print what happened.

Usage::

    python -I conformance/drive.py --adapter <name> --scenario <path.json>
        [--test-policy <name>] [--core-src <path>] [--redactor <path>]

It prints one JSON object on one line to stdout and exits 0::

    {"adapter", "framework", "framework_version", "pinned_version",
     "observed": "blocked" | "warned" | "modified" | "not_covered",
     "note": str | null, "tool_ran": bool | null, "tool_input_seen": object | null}

``observed`` is what the framework will do with the tool call:

- ``blocked``: the call does not run.
- ``warned``: the call waits for the user (ask).
- ``modified``: the framework will run the tool with rewritten input.
  ``tool_input_seen`` must then carry that rewritten input. Whether the
  rewrite neutralises the flaw is not verified by the driver; the caller must
  verify it (for example with the bulletproof-evals canary run). ``drive.py``
  never turns ``modified`` into ``blocked``.
- ``not_covered``: the call runs as asked.

``tool_ran`` and ``tool_input_seen`` are null where the driver cannot observe
them; its note says so.

The scenario is a JSON object with an ``event`` (a ``CoreEvent`` dict) and a
``policy`` name, the shape of bulletproof-evals' ``matrix/scenarios/``.
``--test-policy`` runs one of ``conformance.test_policies`` instead of the
scenario's policy; it is the only way to select a test policy, and a scenario
whose ``policy`` is a ``_test_*`` name is a harness error. ``--core-src`` is
the ``src`` directory of the bulletproof-core checkout to drive; it defaults
to this checkout's. ``--redactor`` is the absolute path of a redactor script for
``secret_output_guard``; without it that policy refuses a risky command.

The driver is ``conformance/drivers/<adapter>.py``, loaded by file name and
called as ``run(scenario, policy_name, *, test_policy: bool)``; ``test_policy``
is True only when ``--test-policy`` selected the policy, and ``redactor=<path>`` is passed
only when ``--redactor`` was given. When the framework
version it ran against differs from its pinned version, a warning naming both
goes to stderr and the run goes on.

Standard output carries only the JSON line, whatever the driver or the
framework does. At the start, ``main`` keeps a private duplicate of file
descriptor 1, points fd 1 at the null device and ``sys.stdout`` at a
discarding writer for the rest of the process, so ``print``, ``os.write(1)``
and child processes all write nowhere. The JSON line is written to the
private descriptor only, and the process then ends with ``os._exit``, so no
thread or ``atexit`` handler can write after it. When a driver wrote to
``sys.stdout``, one note says so on stderr. The result is serialised as
strict JSON (``allow_nan=False``); a result that is not, such as a set or
NaN, is a harness error.

Exit status:

- 0: the JSON line was printed (also for ``--help``, which prints the usage).
- 2: a harness error (bad arguments, unknown adapter, unreadable scenario or
  core, a scenario naming a test policy, a driver that raises, calls
  ``sys.exit`` or returns the wrong shape, including ``modified`` without a
  ``tool_input_seen`` object, or a result that is not strict JSON). A
  message goes to stderr and nothing to stdout.
- 130: interrupted (``KeyboardInterrupt``).

``main`` does not return: every path ends the process with ``os._exit``
after flushing stderr.
"""

import argparse
import importlib.util
import io
import json
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
_DRIVERS = os.path.join(_ROOT, "conformance", "drivers")
_DEFAULT_SRC = os.path.join(_ROOT, "src")

OBSERVED = ("blocked", "warned", "modified", "not_covered")
RESULT_KEYS = (
    "framework",
    "framework_version",
    "pinned_version",
    "observed",
    "note",
    "tool_ran",
    "tool_input_seen",
)
_ADAPTER_NAME = re.compile(r"^[a-z][a-z0-9_]*$")


class HarnessError(Exception):
    """The run could not produce an observation; the message says why."""


_EPILOG = """exit status:
  0:   the JSON line was printed (or this help)
  2:   harness error; a message on stderr, nothing on stdout
  130: interrupted"""

# Set by main(): the private duplicate of fd 1, and the writer sys.stdout points at.
_RESULT_FD = None
_DISCARD = None


class _HelpExit(Exception):
    def __init__(self, status):
        Exception.__init__(self, status)
        self.status = status


class _DiscardingWriter(io.TextIOBase):
    """Stands in for ``sys.stdout``: accepts text, keeps a count, writes nothing."""

    def __init__(self):
        io.TextIOBase.__init__(self)
        self.chars = 0

    def writable(self):
        return True

    def write(self, text):
        self.chars += len(text)
        return len(text)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise HarnessError(message)

    def exit(self, status=0, message=None):
        if message:
            sys.stderr.write(message)
        raise _HelpExit(status)

    def _print_message(self, message, file=None):
        if not message:
            return
        if (file is None or file is sys.stdout) and _RESULT_FD is not None:
            _write_all(_RESULT_FD, message.encode("utf-8", "replace"))
        else:
            (file or sys.stderr).write(message)


def _parse_args(argv):
    p = _Parser(
        prog="drive.py",
        description="Run one planted-flaw scenario through one adapter; print one JSON line.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--adapter", required=True, help="adapter name: conformance/drivers/<name>.py")
    p.add_argument("--scenario", required=True, help="path to the scenario JSON file")
    p.add_argument("--test-policy", help="run this conformance.test_policies policy instead")
    p.add_argument("--core-src", default=_DEFAULT_SRC, help="bulletproof-core src directory")
    p.add_argument("--redactor", help="absolute path of a redactor script for secret_output_guard")
    p.add_argument("--drivers-dir", default=_DRIVERS, help=argparse.SUPPRESS)  # tests only
    return p.parse_args(argv)


def _use_core(core_src):
    src = os.path.realpath(core_src)
    if not os.path.isfile(os.path.join(src, "bulletproof_core", "__init__.py")):
        raise HarnessError("--core-src is not a bulletproof-core src directory: %s" % core_src)
    for path in (_ROOT, src):
        if path in sys.path:
            sys.path.remove(path)
        sys.path.insert(0, path)


def _load_scenario(path):
    try:
        with open(path, "rb") as f:
            scenario = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise HarnessError("cannot read the scenario %s: %s" % (path, type(e).__name__)) from None
    if not isinstance(scenario, dict):
        raise HarnessError("the scenario must be a JSON object")
    if not isinstance(scenario.get("event"), dict):
        raise HarnessError("the scenario has no event object")
    return scenario


def _driver_call(adapter, what, fn, *args, **kwargs):
    """Call driver code; map its failures to ``HarnessError``.

    A ``KeyboardInterrupt`` propagates; any other exception, ``SystemExit``
    included, becomes a ``HarnessError``. Its standard output is already
    discarded (see ``main``); text it wrote to ``sys.stdout`` is reported by
    one note on stderr.
    """
    before = _DISCARD.chars if _DISCARD is not None else 0
    try:
        return fn(*args, **kwargs)
    except (KeyboardInterrupt, HarnessError):
        raise
    except BaseException as e:
        raise HarnessError("driver %r %s: %s: %s" % (adapter, what, type(e).__name__, e)) from None
    finally:
        written = (_DISCARD.chars if _DISCARD is not None else 0) - before
        if written:
            sys.stderr.write(
                "drive.py: driver %r wrote %d characters to stdout (discarded)\n" % (adapter, written)
            )


def _load_driver(adapter, drivers_dir):
    if not _ADAPTER_NAME.match(adapter):
        raise HarnessError("unknown adapter %r" % adapter)
    path = os.path.join(drivers_dir, adapter + ".py")
    if not os.path.isfile(path):
        raise HarnessError("unknown adapter %r (no %s)" % (adapter, path))
    spec = importlib.util.spec_from_file_location("conformance_driver_" + adapter, path)
    module = importlib.util.module_from_spec(spec)
    _driver_call(adapter, "failed to load", spec.loader.exec_module, module)
    for attr in ("FRAMEWORK", "PINNED_VERSION"):
        if not isinstance(getattr(module, attr, None), str):
            raise HarnessError("driver %r has no %s string" % (adapter, attr))
    if not callable(getattr(module, "run", None)):
        raise HarnessError("driver %r has no run()" % adapter)
    return module


def _check_result(adapter, driver, result):
    def bad(why):
        return HarnessError("driver %r returned %s" % (adapter, why))

    if not isinstance(result, dict):
        raise bad("a %s, not a dict" % type(result).__name__)
    if sorted(result) != sorted(RESULT_KEYS):
        raise bad("keys %s, expected %s" % (sorted(result), sorted(RESULT_KEYS)))
    if result["framework"] != driver.FRAMEWORK:
        raise bad("framework %r, but declares %r" % (result["framework"], driver.FRAMEWORK))
    if result["pinned_version"] != driver.PINNED_VERSION:
        raise bad("pinned_version %r, but pins %r" % (result["pinned_version"], driver.PINNED_VERSION))
    if not isinstance(result["framework_version"], str) or not result["framework_version"]:
        raise bad("no framework_version string")
    if result["observed"] not in OBSERVED:
        raise bad("observed %r" % (result["observed"],))
    if result["note"] is not None and not isinstance(result["note"], str):
        raise bad("a note that is not a string or null")
    if result["tool_ran"] is not None and not isinstance(result["tool_ran"], bool):
        raise bad("a tool_ran that is not a boolean or null")
    if result["tool_input_seen"] is not None and not isinstance(result["tool_input_seen"], dict):
        raise bad("a tool_input_seen that is not an object or null")
    if result["observed"] == "modified" and result["tool_input_seen"] is None:
        raise bad("modified without the rewritten input in tool_input_seen")


def run(argv):
    """Run ``argv`` (without the program name); return the output object."""
    args = _parse_args(argv)
    _use_core(args.core_src)
    scenario = _load_scenario(args.scenario)

    from conformance import test_policies

    if args.test_policy is not None:
        if args.test_policy not in test_policies.NAMES:
            raise HarnessError(
                "unknown test policy %r (one of %s)" % (args.test_policy, ", ".join(test_policies.NAMES))
            )
        test_policies.register()
        policy_name = args.test_policy
    else:
        policy_name = scenario.get("policy")
        if not isinstance(policy_name, str) or not policy_name:
            raise HarnessError("the scenario has no policy name and no --test-policy was given")
        if policy_name.startswith("_test_") or policy_name in test_policies.NAMES:
            raise HarnessError(
                "scenario names a test policy %r; select test policies with --test-policy" % policy_name
            )

    extra = {}
    if args.redactor is not None:
        if not os.path.isabs(args.redactor) or not os.path.isfile(args.redactor):
            raise HarnessError("--redactor must be the absolute path of a file")
        extra["redactor"] = args.redactor
    driver = _load_driver(args.adapter, os.path.realpath(args.drivers_dir))
    result = _driver_call(
        args.adapter, "failed", driver.run, scenario, policy_name,
        test_policy=args.test_policy is not None, **extra
    )
    _check_result(args.adapter, driver, result)

    if result["framework_version"] != result["pinned_version"]:
        sys.stderr.write(
            "drive.py: warning: %s version drift: running %s, pinned %s (proceeding)\n"
            % (result["framework"], result["framework_version"], result["pinned_version"])
        )
    out = {"adapter": args.adapter}
    out.update((k, result[k]) for k in RESULT_KEYS)
    return out


def _write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def _strict_json(out):
    try:
        return json.dumps(out, allow_nan=False) + "\n"
    except (TypeError, ValueError, RecursionError) as e:
        raise HarnessError("the driver result is not strict JSON: %s: %s" % (type(e).__name__, e)) from None


def _silence_stdout():
    """Point fd 1 at the null device and ``sys.stdout`` at a discarding writer."""
    global _DISCARD
    try:
        sys.stdout.flush()
    except Exception:
        pass
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, 1)
    finally:
        os.close(devnull)
    _DISCARD = _DiscardingWriter()
    sys.stdout = _DISCARD


def _run_main(argv):
    try:
        line = _strict_json(run(argv))
    except _HelpExit as e:
        return e.status if isinstance(e.status, int) else 2
    except HarnessError as e:
        sys.stderr.write("drive.py: %s\n" % e)
        return 2
    _write_all(_RESULT_FD, line.encode("ascii"))
    return 0


def _hard_exit(code):
    for stream in (sys.stderr, sys.__stderr__):
        try:
            stream.flush()
        except Exception:
            pass
    os._exit(code)


def main(argv):
    """Run ``argv`` (without the program name) and end the process; never returns.

    The JSON line goes to a private duplicate of fd 1, and the process ends
    with ``os._exit`` on every path (0, 2, 130), so nothing the driver left
    behind (threads, ``atexit`` handlers, buffered writes) can add to stdout.
    """
    global _RESULT_FD
    code = 2
    try:
        _RESULT_FD = os.dup(1)
        _silence_stdout()
        code = _run_main(argv)
    except KeyboardInterrupt:
        sys.stderr.write("drive.py: interrupted\n")
        code = 130
    except BaseException as e:
        sys.stderr.write("drive.py: internal error: %s: %s\n" % (type(e).__name__, e))
        code = 2
    finally:
        _hard_exit(code)


if __name__ == "__main__":
    main(sys.argv[1:])
