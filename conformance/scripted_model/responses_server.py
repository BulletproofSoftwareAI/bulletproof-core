"""The scripted Responses-API server, as a process, for live adapter tests.

Usage::

    python -I conformance/scripted_model/responses_server.py --script <steps.json>
        --marker <text> [--log <requests.jsonl>] [--lifetime <seconds>]

The server is ``bulletproof_core.scripted_responses``, which the shipped
``codex check`` also uses; this file only puts this checkout's ``src`` on
``sys.path`` and runs it. The protocol, the script format and the safety
limits (127.0.0.1 only, ``REQUEST_TIMEOUT_S`` per request, ``--lifetime``,
``--marker`` for ``pgrep``) are documented there.
"""

import os
import sys

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from bulletproof_core.scripted_responses import (  # noqa: E402,F401
    DEFAULT_LIFETIME_S,
    EXHAUSTED_TEXT,
    HOST,
    MAX_BODY_BYTES,
    REQUEST_TIMEOUT_S,
    main,
    make_server,
    validate_script,
)

if __name__ == "__main__":
    sys.exit(main())
