import copy
import json
import os
import shutil
import tempfile
import unittest

from bulletproof_core.events import SchemaError
from bulletproof_core.manifest import CapabilityManifest, Control, load_manifest
from bulletproof_core.verdict import Enforcement

_ROOT = os.path.join(os.path.dirname(__file__), "..")
_CLAUDE_CODE = os.path.join(_ROOT, "manifests", "claude_code.json")
_SCHEMA = os.path.join(_ROOT, "schemas", "capability-manifest.v1.schema.json")


def _valid():
    return {
        "adapter": "example",
        "framework": "example",
        "framework_versions": ">=1.0",
        "levels": {c.value: "blocking" for c in Control},
        "notes": {c.value: "Example note." for c in Control},
    }


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _write(self, text):
        path = os.path.join(self.tmp, "m.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_manifest_requires_every_control(self):
        d = _valid()
        del d["levels"]["trust_check"]
        with self.assertRaises(SchemaError):
            load_manifest(self._write(json.dumps(d)))
        with self.assertRaises(SchemaError):
            CapabilityManifest.from_dict(d)

    def test_claude_code_manifest_levels(self):
        m = load_manifest(_CLAUDE_CODE)
        expected = {
            Control.TOOL_GUARD: Enforcement.BLOCKING,
            Control.INPUT_MODIFY: Enforcement.BLOCKING,
            Control.DONE_CHECK: Enforcement.BLOCKING,
            Control.CONTEXT_INJECT: Enforcement.BLOCKING,
            Control.SUBAGENT_CHECK: Enforcement.BLOCKING,  # SubagentStop renders a block for every verdict but allow
            Control.MEMORY: Enforcement.BLOCKING,
            Control.TRUST_CHECK: Enforcement.BLOCKING,
        }
        for control, level in expected.items():
            self.assertIs(m.level(control), level, control)
        self.assertEqual(m.adapter, "claude_code")
        self.assertEqual(m.framework, "claude_code")
        self.assertEqual(set(m.notes), set(Control))
        for control, note in m.notes.items():
            self.assertTrue(note.strip(), control)
            self.assertNotIn("\n", note, control)

    def test_load_manifest_valid(self):
        m = load_manifest(self._write(json.dumps(_valid())))
        self.assertEqual(m.levels, {c: Enforcement.BLOCKING for c in Control})
        self.assertEqual(m.notes[Control.MEMORY], "Example note.")

    def test_malformed_manifest_raises_schema_error(self):
        def mutate(fn):
            d = copy.deepcopy(_valid())
            fn(d)
            return d

        bad = [
            None,
            [],
            "manifest",
            mutate(lambda d: d.pop("adapter")),
            mutate(lambda d: d.pop("notes")),
            mutate(lambda d: d.update(extra=1)),
            mutate(lambda d: d.update(adapter=1)),
            mutate(lambda d: d.update(framework=None)),
            mutate(lambda d: d.update(framework_versions=[">=1"])),
            mutate(lambda d: d.update(levels=[])),
            mutate(lambda d: d.update(notes="x")),
            mutate(lambda d: d["levels"].update(tool_guard="strict")),
            mutate(lambda d: d["levels"].update(tool_guard=1)),
            mutate(lambda d: d["levels"].update(bogus_control="blocking")),
            mutate(lambda d: d["notes"].pop("memory")),
            mutate(lambda d: d["notes"].update(memory=None)),
            mutate(lambda d: d["notes"].update(bogus_control="x")),
        ]
        for d in bad:
            with self.assertRaises(SchemaError, msg=repr(d)):
                CapabilityManifest.from_dict(d)
            with self.assertRaises(SchemaError, msg=repr(d)):
                load_manifest(self._write(json.dumps(d)))

    def test_load_manifest_invalid_json_raises_schema_error(self):
        for text in ("", "{", "not json", '{"adapter": }', "[" * 100000):
            with self.assertRaises(SchemaError, msg=text[:20]):
                load_manifest(self._write(text))
        path = os.path.join(self.tmp, "bad-utf8.json")
        with open(path, "wb") as f:
            f.write(b'{"adapter": "\xff"}')
        with self.assertRaises(SchemaError):
            load_manifest(path)

    def test_schema_matches_enums(self):
        with open(_SCHEMA, encoding="utf-8") as f:
            schema = json.load(f)
        self.assertEqual(schema["$id"], "urn:bulletproof:manifest:capability:v1")
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        controls = [c.value for c in Control]
        for obj in (schema, schema["properties"]["levels"], schema["properties"]["notes"]):
            self.assertIs(obj["additionalProperties"], False)
        self.assertEqual(schema["properties"]["levels"]["required"], controls)
        self.assertEqual(schema["properties"]["notes"]["required"], controls)
        self.assertEqual(
            schema["$defs"]["enforcement"]["enum"], [e.value for e in Enforcement]
        )


if __name__ == "__main__":
    unittest.main()
