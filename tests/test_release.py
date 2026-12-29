"""The release: one version everywhere, a changelog section for it, and a quick start that works."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import bulletproof_core

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_VAR = "BULLETPROOF_INSTALLED_PYTHON"


def read(*path):
    with open(os.path.join(_ROOT, *path), encoding="utf-8") as f:
        return f.read()


class Version(unittest.TestCase):
    def test_one_version_everywhere(self):
        version = bulletproof_core.__version__
        self.assertIn('\nversion = "%s"\n' % version, read("pyproject.toml"))
        self.assertIn("bulletproof_core-%s-py3-none-any.whl" % version, read("README.md"))
        self.assertIn('"core_version": "%s"' % version, read("docs", "project-file.md"))
        self.assertIn("refs/tags/v%s " % version, read("SECURITY.md"))

    def test_the_newest_changelog_section_is_this_version_dated_and_not_empty(self):
        title, body = re.search(r"(?ms)^## (.+?)$(.*?)(?=^## |\Z)", read("CHANGELOG.md")).groups()
        self.assertRegex(title, r"\A%s \u2014 \d{4}-\d\d-\d\d\Z" % re.escape(bulletproof_core.__version__))
        self.assertTrue(body.strip())


class QuickStart(unittest.TestCase):
    """The command line in README.md, run by a shell as it is written there."""

    def check(self, python, env):
        line = next(b for b in re.findall(r"(?s)```sh\n(.*?)```", read("README.md")) if b.startswith("echo "))
        self.assertIn("| bulletproof/bin/python ", line)
        with tempfile.TemporaryDirectory() as home:
            env = dict(env, HOME=home, PATH="/usr/bin:/bin", QUICK_START_PYTHON=python)
            line = line.replace("bulletproof/bin/python", '"$QUICK_START_PYTHON"')

            def run(text):
                done = subprocess.run(["/bin/sh", "-c", text], cwd=home, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, universal_newlines=True)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                return done.stdout

            self.assertEqual(json.loads(run(line))["hookSpecificOutput"]["permissionDecision"], "deny")
            harmless = line.replace("pip install requests", "ls")
            self.assertNotEqual(harmless, line)
            self.assertEqual(run(harmless), "")

    def test_from_the_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:  # -I ignores PYTHONPATH, so a small launcher sets the path
            launcher = os.path.join(tmp, "python")
            with open(launcher, "w", encoding="utf-8") as f:
                f.write("#!%s -I\nimport runpy, sys\nsys.path.insert(0, %r)\n"
                        "assert sys.argv[1:3] == ['-I', '-m'], sys.argv\n"
                        "del sys.argv[:3]\nrunpy.run_module(sys.argv[0], run_name='__main__', alter_sys=True)\n"
                        % (sys.executable, os.path.join(_ROOT, "src")))
            os.chmod(launcher, 0o700)
            self.check(launcher, {})

    @unittest.skipUnless(os.environ.get(_VAR), "set %s to the python of an environment with the wheel" % _VAR)
    def test_installed(self):
        python = os.path.abspath(os.environ[_VAR])
        where = subprocess.run([python, "-I", "-c", "import bulletproof_core as b; print(b.__version__, b.__file__)"],
                               check=True, stdout=subprocess.PIPE, universal_newlines=True).stdout
        self.assertTrue(where.startswith(bulletproof_core.__version__ + " "), where)
        self.assertIn("site-packages", where)
        self.check(python, {})


if __name__ == "__main__":
    unittest.main()
