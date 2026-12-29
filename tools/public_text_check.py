"""Find text that should not be public: in the tracked files, and in every commit.

Usage, from anywhere::

    python3 tools/public_text_check.py [--history [REV]] [--terms FILE]

Without ``--history`` it reads the tracked files as they are on disk. With it, it reads
the files of every commit reachable from REV (default ``HEAD``), each content once, and
the commit messages, authors and committers.

It looks for home directories, e-mail addresses, IP addresses and local model tags.
``--terms`` names a file with more words to look for, one per line, matched as whole words
whatever their case; keep that file outside the repository. Values meant for examples
(``ALLOWED``) are left out. It does not look for secrets: use gitleaks for those.

It prints one line per finding: the commit, the file and line, and the kind. The text
found is not printed, only the number of the term. Exit status: 0 nothing found, 1
something found, 2 the check could not run. It finds only what these patterns match.
"""

import argparse
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

PATTERNS = (
    ("home directory", re.compile(r"/(?:Users|home)/([A-Za-z][A-Za-z0-9._-]*)")),
    ("e-mail address", re.compile(r"\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")),
    ("IP address", re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")),
    ("model tag", re.compile(r"\b([a-z][a-z0-9.-]*:\d+(?:\.\d+)?b)(?![a-z0-9])")),
)

# What group 1 of each pattern may be. Example names and the ranges reserved for documentation.
ALLOWED = {
    "home directory": re.compile(r"(?:me|you|user|dev|alice|ben|bob|runner|root|sessions|a|x|u|someone|name)$"),
    "e-mail address": re.compile(r"(?:.*\.)?(?:example(?:\.(?:com|org|net))?|test|invalid|localhost)$"
                                 r"|(?:users\.noreply\.)?github\.com$|anthropic\.com$"),
    "IP address": re.compile(r"127\.|1\.1\.1\.1$|0\.0\.0\.0$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\."),
    "model tag": re.compile(r"$^"),
}


def git(*args):
    return subprocess.run(("git", "-C", REPO) + args, check=True, stdout=subprocess.PIPE).stdout


def load_terms(path):
    with open(path, encoding="utf-8") as f:
        words = [line.strip() for line in f]
    return [re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(w), re.I) for w in words if w]


def findings(data, terms):
    """``(line number, kind)`` for each finding in ``data``, each kind once per line."""
    if b"\0" in data:
        return []
    found = []
    for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        for kind, pattern in PATTERNS:
            if any(not ALLOWED[kind].match(m.group(1)) for m in pattern.finditer(line)):
                found.append((number, kind))
        for n, term in enumerate(terms, 1):
            if term.search(line):
                found.append((number, "term %d" % n))
    return found


def tree_sources():
    for raw in git("ls-files", "-z").split(b"\0"):
        name = os.fsdecode(raw)
        path = os.path.join(REPO, name)
        if name and os.path.isfile(path):
            with open(path, "rb") as f:
                yield name, f.read()


def history_sources(rev):
    seen = set()
    for commit in git("rev-list", "--reverse", rev).decode("ascii").split():
        short = commit[:9]
        yield short + " (message, author)", git("log", "-1", "--format=%an <%ae>%n%cn <%ce>%n%B", commit)
        for entry in git("ls-tree", "-r", "-z", commit).split(b"\0"):
            if not entry:
                continue
            meta, name = entry.split(b"\t", 1)
            _, kind, blob = meta.decode("ascii").split()
            # The name counts too: the same content under a new name is read again.
            if kind == "blob" and (blob, name) not in seen:
                seen.add((blob, name))
                yield "%s %s" % (short, os.fsdecode(name)), git("cat-file", "blob", blob)


def main(argv):
    parser = argparse.ArgumentParser(prog="public_text_check.py", description=__doc__.split("\n")[0])
    parser.add_argument("--history", nargs="?", const="HEAD", metavar="REV")
    parser.add_argument("--terms", metavar="FILE")
    args = parser.parse_args(argv)
    count = 0
    try:
        terms = load_terms(args.terms) if args.terms else []
        for where, data in history_sources(args.history) if args.history else tree_sources():
            for number, kind in findings(data, terms):
                count += 1
                sys.stdout.write("%s:%d: %s\n" % (where, number, kind))
    except (OSError, UnicodeError, subprocess.CalledProcessError) as e:
        sys.stderr.write("public_text_check: %s\n" % e)
        return 2
    sys.stdout.write("%d findings\n" % count)
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
