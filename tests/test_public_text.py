"""tools/public_text_check.py finds what it says it finds, in the files and in the history."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(_ROOT, "tools"))
import public_text_check as check  # noqa: E402

# Put together here, so that this file is not a finding itself.
_HOME = "/Users/" + "jdoe/code"
_MAIL = "j.doe" + "@" + "corp-mail.io"
_IP = "8.8" + ".4.4"
_TAG = "somemodel" + ":7b"


class Check(unittest.TestCase):
    def kinds(self, text, terms=()):
        return [kind for _, kind in check.findings(text.encode("utf-8"), list(terms))]

    def test_each_kind_is_found_and_examples_are_not(self):
        for text, kind in ((_HOME, "home directory"), (_MAIL, "e-mail address"), (_IP, "IP address"),
                           (_TAG, "model tag")):
            self.assertEqual(self.kinds("see %s here" % text), [kind])
        self.assertEqual(self.kinds("/home/alice a@example.com 127.0.0.1 192.0.2.7 12:30"), [])

    def test_the_tracked_files_are_clean(self):
        if not os.path.exists(os.path.join(_ROOT, ".git")):
            self.skipTest("needs a git checkout")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = check.main([])
        self.assertEqual(status, 0, out.getvalue())

    def test_the_history_keeps_what_the_tree_no_longer_has(self):
        with tempfile.TemporaryDirectory() as repo:
            def git(*args):
                subprocess.run(["git", "-C", repo, "-c", "user.name=x", "-c", "user.email=x@example.com",
                                "-c", "commit.gpgsign=false"] + list(args), check=True, stdout=subprocess.DEVNULL)

            path, terms = os.path.join(repo, "a.txt"), os.path.join(repo, "terms")
            git("init", "-q")
            for text in ("by Quillon, %s\n" % _HOME, "clean\n"):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                git("add", "a.txt")
                git("commit", "-q", "-m", "one")
            with open(terms, "w", encoding="utf-8") as f:
                f.write("quillon\n")
            for args, status, lines in ((["--terms", terms], 0, 1), (["--history", "--terms", terms], 1, 3)):
                out = io.StringIO()
                with mock.patch.object(check, "REPO", repo), contextlib.redirect_stdout(out):
                    self.assertEqual(check.main(args), status, out.getvalue())
                self.assertEqual(len(out.getvalue().splitlines()), lines)
                self.assertNotIn("uillon", out.getvalue())
                self.assertNotIn("jdoe", out.getvalue())


if __name__ == "__main__":
    unittest.main()
