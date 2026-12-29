"""Harvest PreToolUse payloads from Claude Code transcripts, for local use only.

Usage::

    python tools/harvest_payloads.py --transcripts '<glob>' --out NAME.jsonl

Every ``tool_use`` block named ``Bash`` or ``Monitor`` in the transcript JSONL
files matching the glob becomes one PreToolUse payload. The output goes only
to ``tests/golden/local/NAME.jsonl``, which is gitignored: harvested commands
can contain secrets and are never committed. ``NAME`` is a bare file name.
Only the count is printed, never a command.
"""

import argparse
import errno
import glob
import json
import os
import sys
from typing import Iterable, Iterator, List, Optional

TOOL_NAMES = ("Bash", "Monitor")
LOCAL_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "golden", "local"
)


def _entries(path: str) -> Iterator[dict]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                yield entry


def harvest(transcripts_glob: str) -> Iterator[dict]:
    """Yield a PreToolUse payload per Bash or Monitor ``tool_use`` block, in file order."""
    for path in sorted(glob.glob(transcripts_glob, recursive=True)):
        if not os.path.isfile(path):
            continue
        for entry in _entries(path):
            message = entry.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, list):
                continue
            session_id = entry.get("sessionId")
            for block in content:
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    continue
                if block.get("name") not in TOOL_NAMES or not isinstance(block.get("input"), dict):
                    continue
                yield {
                    "session_id": session_id if isinstance(session_id, str) else "",
                    "hook_event_name": "PreToolUse",
                    "tool_name": block["name"],
                    "tool_input": block["input"],
                    "tool_use_id": block.get("id") if isinstance(block.get("id"), str) else "",
                }


def write_local(payloads: Iterable[dict], name: str, local_dir: str = LOCAL_DIR) -> str:
    """Write ``payloads`` as JSONL to ``local_dir/name``; return the path.

    Raises ``ValueError`` unless ``name`` is a bare file name, so nothing is
    written outside ``local_dir``. A symlink at ``local_dir`` itself or
    already at ``local_dir/name`` is refused (``OSError``), never followed.
    """
    if not name or name in (".", "..") or os.path.basename(name) != name or os.sep in name \
            or (os.altsep and os.altsep in name):
        raise ValueError("--out must be a bare file name")
    if os.path.islink(local_dir):
        raise OSError(errno.ELOOP, "refusing a symlinked output directory", local_dir)
    os.makedirs(local_dir, mode=0o700, exist_ok=True)
    path = os.path.join(local_dir, name)
    dir_fd = os.open(local_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600,
                     dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        for payload in payloads:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Harvest payloads into tests/golden/local/.")
    parser.add_argument("--transcripts", required=True, help="glob of transcript .jsonl files")
    parser.add_argument("--out", required=True, help="bare file name under tests/golden/local/")
    args = parser.parse_args(argv)
    payloads = list(harvest(args.transcripts))
    try:
        write_local(payloads, args.out)
    except ValueError as exc:
        parser.error(str(exc))
    sys.stdout.write("%d payloads written to tests/golden/local/%s\n" % (len(payloads), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
