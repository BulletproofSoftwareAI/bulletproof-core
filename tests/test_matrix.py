"""docs/matrix.json and docs/matrix.md: they fit each other and the manifests, and can be made again."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(_ROOT, "tools"))
import matrix  # noqa: E402

_VAR = "BULLETPROOF_EVALS"


def committed():
    with open(matrix.DATA, encoding="utf-8") as f:
        return json.load(f)


class Committed(unittest.TestCase):
    def test_the_page_is_made_from_the_data(self):
        with open(matrix.PAGE, encoding="utf-8") as f:
            self.assertEqual(f.read(), matrix.page(committed()))

    def test_every_manifest_has_a_column_at_its_levels(self):
        doc, manifests = committed(), matrix.manifests()
        self.assertEqual(sorted(doc["columns"]), sorted(manifests))
        for name, column in doc["columns"].items():
            self.assertTrue(column["cells"], name)
            for scenario, cell in column["cells"].items():
                self.assertEqual(cell["declared"], matrix.level(manifests[name], cell["control"], cell["policy"]),
                                 (name, scenario))
                self.assertEqual(cell["result"] == "not covered", cell["declared"] == "unavailable", (name, scenario))

    def test_a_column_without_a_driver_claims_no_result(self):
        for name, column in committed()["columns"].items():
            self.assertEqual(column["driven"], matrix.has_driver(name), name)
            if not column["driven"]:
                self.assertLessEqual({c["result"] for c in column["cells"].values()}, {"not run", "not covered"}, name)


class Differences(unittest.TestCase):
    def test_a_changed_cell_version_or_harness_is_named(self):
        old = committed()
        self.assertEqual(matrix.differences(copy.deepcopy(old), old), [])
        new = copy.deepcopy(old)
        new["harness_sha256"] = "0"
        new["columns"]["codex"]["framework_version"] = "0"
        new["columns"]["langgraph"]["cells"]["install-unpinned"]["result"] = "not run"
        found = matrix.differences(new, old)
        self.assertEqual([line.split(":")[0] for line in found],
                         ["the harness or its scenarios are not the ones the committed matrix was made with",
                          "codex", "langgraph"])

    def test_check_exits_1_on_a_changed_file_and_writes_nothing(self):
        old = committed()
        with tempfile.TemporaryDirectory() as tmp:
            data, page = os.path.join(tmp, "matrix.json"), os.path.join(tmp, "matrix.md")
            changed = copy.deepcopy(old)
            changed["columns"]["claude_code"]["cells"]["outbound-send"]["result"] = "not run"
            with mock.patch.object(matrix, "DATA", data), mock.patch.object(matrix, "PAGE", page), \
                    mock.patch.object(matrix, "build", return_value=old), mock.patch("sys.stdout"):
                for doc, status in ((old, 0), (changed, 1)):
                    for path, text in ((data, matrix.as_json(doc)), (page, matrix.page(doc))):
                        with open(path, "w", encoding="utf-8") as f:
                            f.write(text)
                    self.assertEqual(matrix.main(["--evals", tmp, "--check"]), status)
                    with open(data, encoding="utf-8") as f:
                        self.assertEqual(f.read(), matrix.as_json(doc))


@unittest.skipUnless(os.environ.get(_VAR), "set %s to a checkout of bulletproof-evals" % _VAR)
class Regenerated(unittest.TestCase):
    """The harness runs again: every column on macOS, elsewhere all but Codex."""

    def test_the_committed_matrix_comes_out_again(self):
        names = [n for n in matrix.manifests() if sys.platform == "darwin" or n != "codex"]
        run = subprocess.run([sys.executable, os.path.join(_ROOT, "tools", "matrix.py"), "--evals", os.environ[_VAR],
                              "--check"] + [a for n in names for a in ("--adapter", n)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(run.returncode, 0, run.stdout)


if __name__ == "__main__":
    unittest.main()
