"""Run a governance guard the way the plugin arms it.

Usage::

    python -I tools/plugin_armed.py <governance checkout>/guards/<guard>.py

bulletproof-governance-plugin's ``guards/plugin_guard.py`` does not run an armed guard
as a script. ``hooks/guard_run.sh`` starts it as ``python -I -X utf8 plugin_guard.py
<guard>`` (UTF-8 mode, so hook input is decoded as UTF-8 whatever the locale), and it
runs the guard in that same process with ``runpy.run_path(path,
init_globals={"PLUGIN_ARMED": True}, run_name="__main__")``, ``sys.argv`` set to the
guard's path and the guard's directory first on ``sys.path``, and passes on any
exception the guard raises (exit 0). ``PLUGIN_ARMED`` changes what some guards do (the
destructive-action guard then ignores its session-wide environment override and words
its refusal for that). This launcher makes exactly that call, in the same interpreter
mode (it re-runs itself with ``-I -X utf8`` when started without UTF-8 mode), so the
recorder and the replay can use the plugin-armed copy as the baseline
(``record_golden.PLUGIN_ARMED``).

It leaves out the two things plugin_guard.py does around the call, neither of which is
the guard's own decision: the off switches read from guards.json (a guard is always
on here) and the guards.json switch-file refusal it runs before the destructive-action
guard.

It also drops ``CLAUDE_REMEMBER_CHILD`` from the environment before the guard runs. The
destructive-action guard reads it only to append a review record of an allowed
``memory_forget`` delete to a file in the user's home; no decision depends on it, and a
recording or replay must never write there.

Bad usage or a guard path that is not a file exits 2, so a misinvoked baseline can never
pass for a silent allow (exit 0, no output).
"""

import os
import runpy
import sys


def main(argv):
    if len(argv) != 2 or not os.path.isfile(argv[1]):
        sys.stderr.write("usage: plugin_armed.py <guard.py> (an existing file)\n")
        return 2
    if not (sys.flags.utf8_mode and sys.flags.isolated):
        # guard_run.sh runs plugin_guard.py as `python -I -X utf8`. Without UTF-8 mode a
        # non-ASCII command is decoded with the locale's codec, and the guard quotes it
        # differently from the plugin as installed.
        os.execv(sys.executable, [sys.executable, "-I", "-X", "utf8",
                                  os.path.abspath(__file__), argv[1]])
    path = os.path.abspath(argv[1])
    os.environ.pop("CLAUDE_REMEMBER_CHILD", None)
    sys.argv = [path]
    sys.path.insert(0, os.path.dirname(path))
    try:
        runpy.run_path(path, init_globals={"PLUGIN_ARMED": True}, run_name="__main__")
    except Exception as exc:  # noqa: BLE001 - plugin_guard.py passes on a guard's error
        sys.stderr.write("plugin_armed: guard raised %s (passing)\n" % type(exc).__name__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
