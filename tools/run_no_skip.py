"""Run named tests; a test that is skipped is a failure.

    python tools/run_no_skip.py tests.test_golden_parity.BaselineSelfCheckTest ...

For a CI job that provides what the tests need (a checkout, an environment). In the
normal suite those tests skip when it is missing; in the job that exists to provide it,
a skip would turn the job green without checking anything. Exit 0: every named test ran
and passed. Exit 1: a failure (an expected one too), an error, a skip, no test at all, or a
``BULLETPROOF_GOVERNANCE_*`` or ``BULLETPROOF_VALIDATION_GATE`` variable that names a path that
does not exist.
"""

import os
import sys
import unittest

_CHECKOUTS = ("BULLETPROOF_GOVERNANCE_", "BULLETPROOF_VALIDATION_GATE")
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def main(names):
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    absent = [k for k, v in sorted(os.environ.items()) if k.startswith(_CHECKOUTS) and not os.path.exists(v)]
    for name in absent:
        print("REFUSED: %s names a path that does not exist" % name)
    if absent:
        return 1
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    for test, reason in result.skipped:
        print("REFUSED: %s was skipped: %s" % (test.id(), reason))
    for test, _ in result.expectedFailures:
        print("REFUSED: %s failed as expected" % test.id())
    if not result.testsRun and not result.skipped:
        print("REFUSED: no test ran")
        return 1
    return 0 if result.wasSuccessful() and not result.skipped and not result.expectedFailures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
