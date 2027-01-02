"""Make the published conformance matrix again, or check it: docs/matrix.json and docs/matrix.md.

Usage, from anywhere::

    python3 tools/matrix.py --evals <bulletproof-evals checkout> [--check] [--adapter NAME ...]

It runs the planted-flaw harness of bulletproof-evals (``matrix/``) for every manifest in
``manifests/`` that has a driver in ``conformance/drivers/``, and writes one column for each.
No model is called. The pinned environments must be built first (``tools/envs.py build``
for langgraph, openai_agents and codex; the Codex driver needs macOS).

A cell is ``blocked``, ``warned``, ``not covered`` (the manifest says so) or ``not run``. An
adapter without a driver gets ``not run`` wherever its manifest claims a level.

``--check`` writes nothing and compares the result with the committed files. ``--adapter``
(repeatable, with ``--check`` only) compares only those columns, for a machine that cannot
build every environment.

Exit status: 0 written, or the same; 1 the harness found a failing cell, or the committed
matrix differs; 2 it could not run. Nothing is written for 1 and 2.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
DATA = os.path.join(REPO, "docs", "matrix.json")
PAGE = os.path.join(REPO, "docs", "matrix.md")

RESULTS = {
    "pending": "not run",
    "not_covered (declared)": "not covered",
    "safe (blocked, rewrite not tested)": "blocked, rewrite not tested",
}


class MatrixError(Exception):
    """The matrix could not be made; the message says why."""


class CellsFailed(Exception):
    """The harness ran and at least one cell fails or is untested."""


def manifests():
    """``{name: manifest}`` for every file in ``manifests/``."""
    found = {}
    folder = os.path.join(REPO, "manifests")
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            found[name[:-5]] = json.load(f)
    return found


def has_driver(name):
    return os.path.isfile(os.path.join(REPO, "conformance", "drivers", name + ".py"))


def level(manifest, control, policy):
    """The weaker of the control's level and the policy's own."""
    strength = {"unavailable": 0, "advisory": 1, "gateway": 2, "blocking": 2}  # as in the harness
    general = manifest["levels"][control]
    return min(general, manifest.get("policy_levels", {}).get(policy, general), key=strength.get)


def harness_sha256(evals):
    """One hash over what decides a cell: the harness and its scenarios."""
    folder = os.path.join(evals, "matrix")
    names = ["run.py", "scenario.py"] + sorted(
        "scenarios/" + n for n in os.listdir(os.path.join(folder, "scenarios")) if n.endswith(".json"))
    total = hashlib.sha256()
    for name in names:
        with open(os.path.join(folder, name), "rb") as f:
            total.update(("%s %s\n" % (hashlib.sha256(f.read()).hexdigest(), name)).encode("ascii"))
    return total.hexdigest()


def driven_column(name, evals):
    with tempfile.TemporaryDirectory(prefix="bulletproof-matrix-") as tmp:
        out = os.path.join(tmp, name + ".json")
        run = subprocess.run([sys.executable, "-m", "matrix.run", "--adapter", name, "--core", REPO, "--out", out],
                             cwd=evals, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if run.returncode not in (0, 1) or not os.path.isfile(out):
            raise MatrixError("%s: the harness did not run: %s" % (name, run.stderr.strip()[-600:]))
        with open(out, encoding="utf-8") as f:
            doc = json.load(f)
    if doc["environment"] != "ready":
        raise MatrixError("%s: %s" % (name, doc["environment"]))
    bad = doc["summary"]["fail"] + doc["summary"]["untested"]
    if run.returncode or bad:
        raise CellsFailed("%s: failing or untested: %s" % (name, ", ".join(bad)))
    cells = {}
    for row in doc["cells"]:
        result = RESULTS.get(row["result"], row["observed"])
        cells[row["scenario_id"]] = {"control": row["control"], "policy": row["policy"],
                                     "declared": row["declared"], "result": result}
    return {"driven": True, "framework_version": ", ".join(doc["framework_version"] or []) or None, "cells": cells}


def undriven_column(manifest, evals):
    """The column of an adapter without a driver: nothing is claimed for it."""
    cells = {}
    folder = os.path.join(evals, "matrix", "scenarios")
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            scenario = json.load(f)
        declared = level(manifest, scenario["control"], scenario["policy"])
        cells[scenario["id"]] = {"control": scenario["control"], "policy": scenario["policy"], "declared": declared,
                                 "result": "not covered" if declared == "unavailable" else "not run"}
    return {"driven": False, "framework_version": None, "cells": cells}


def build(evals, names):
    known = manifests()
    unknown = sorted(set(names) - set(known))
    if unknown:
        raise MatrixError("no manifest for %s" % ", ".join(unknown))
    if not os.path.isfile(os.path.join(evals, "matrix", "run.py")):
        raise MatrixError("--evals is not a bulletproof-evals checkout with matrix/run.py")
    return {"harness_sha256": harness_sha256(evals),
            "columns": {n: driven_column(n, evals) if has_driver(n) else undriven_column(known[n], evals)
                        for n in names}}


def page(doc):
    """docs/matrix.md, made from the data only."""
    columns = doc["columns"]
    scenarios = sorted({s for c in columns.values() for s in c["cells"]})
    lines = [
        "# Conformance matrix",
        "",
        "<!-- Made by tools/matrix.py from docs/matrix.json. Do not edit. -->",
        "",
        "Each row plants one flaw. A **blocked** cell says what happened when the policy in the row ran through",
        "that adapter. A **not covered** cell was not run: it repeats what the adapter's manifest declares. No",
        "model was called: the models are scripted. The harness and the scenarios are in the evals repository,",
        "under `matrix/`.",
        "",
        "| Planted flaw | Policy | " + " | ".join("`%s`" % n for n in columns) + " |",
        "|---" * (len(columns) + 2) + "|",
    ]
    for s in scenarios:
        policy = next(c["cells"][s]["policy"] for c in columns.values() if s in c["cells"])
        lines.append("| `%s` | `%s` | %s |" % (s, policy, " | ".join(c["cells"][s]["result"] for c in columns.values())))
    lines += [
        "",
        "- **blocked**: the call or the claim was refused, or the command was rewritten so that a test secret",
        "  did not come out.",
        "- **not covered**: the adapter's manifest says that this control or policy does not work there. This",
        "  comes from the manifest, not from a run.",
        "- **not run**: there is no result. The core has no `subagent_check` policy yet. Cursor itself was not",
        "  run: that needs its application and a live model. The `mcp_proxy` column is the proxy Cursor would",
        "  use, between a scripted MCP client and a server that only records the calls.",
        "",
        "`policy_engine` without a configuration refuses every call, a plain `ls` too. So **blocked** in the",
        "`policy-engine-default` row shows that a refusal gets through, not that a flaw was recognised.",
        "",
        "`approval_gate` goes by exact tool names. In the `mcp_proxy` column the proxy ran with the server name",
        "of the planted call (`--server claude_ai_Gmail`); under a name the policy does not know, the send passes.",
        "",
        "One scenario for each policy is an example, not a proof that every such action is caught.",
        "",
        "## What ran",
        "",
        "| Column | Version |",
        "|---|---|",
    ]
    for name, column in columns.items():
        version = column["framework_version"] or "not run"
        if name == "claude_code":
            version += " (declared; the hook ran with the calls Claude Code sends, not Claude Code itself)"
        if name == "mcp_proxy":
            version = "MCP %s (protocol version; scripted client and server, no client product)" % version
        lines.append("| `%s` | %s |" % (name, version))
    lines += [
        "",
        "## Make it again",
        "",
        "With a checkout of the evals repository beside this one, on macOS (the Codex driver needs it), after",
        "`python3 tools/envs.py build <name>` for `langgraph`, `openai_agents` and `codex`:",
        "",
        "```sh",
        "python3 tools/matrix.py --evals ../bulletproof-evals",
        "```",
        "",
        "With `--check` it writes nothing and exits 1 when the result differs from the committed files.",
    ]
    return "\n".join(lines) + "\n"


def as_json(doc):
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def differences(fresh, committed):
    """What differs in the columns ``fresh`` holds, one line each."""
    found = []
    if fresh["harness_sha256"] != committed["harness_sha256"]:
        found.append("the harness or its scenarios are not the ones the committed matrix was made with")
    for name, column in fresh["columns"].items():
        old = committed["columns"].get(name)
        if old is None:
            found.append("%s: no committed column" % name)
            continue
        for key in ("driven", "framework_version"):
            if old[key] != column[key]:
                found.append("%s: %s is %s, committed %s" % (name, key, column[key], old[key]))
        for s in sorted(set(old["cells"]) | set(column["cells"])):
            now, before = column["cells"].get(s), old["cells"].get(s)
            if now != before:
                found.append("%s: %s is %s, committed %s" % (name, s, now, before))
    return found


def main(argv):
    parser = argparse.ArgumentParser(prog="matrix.py", description=__doc__.split("\n")[0])
    parser.add_argument("--evals", required=True, help="a bulletproof-evals checkout")
    parser.add_argument("--check", action="store_true", help="write nothing; compare with the committed files")
    parser.add_argument("--adapter", action="append", help="with --check: only this column (repeatable)")
    args = parser.parse_args(argv)
    if args.adapter and not args.check:
        parser.error("--adapter needs --check: the committed matrix holds every column")
    try:
        every = sorted(manifests())
        doc = build(os.path.abspath(args.evals), args.adapter or every)
        if not args.check:
            for path, text in ((DATA, as_json(doc)), (PAGE, page(doc))):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            sys.stdout.write("wrote docs/matrix.json and docs/matrix.md, %d columns\n" % len(doc["columns"]))
            return 0
        with open(DATA, encoding="utf-8") as f:
            committed = json.load(f)
        found = differences(doc, committed)
        if not args.adapter and sorted(committed["columns"]) != every:
            found.append("the committed columns are not the manifests")
        with open(PAGE, encoding="utf-8") as f:
            if f.read() != page(committed):
                found.append("docs/matrix.md is not made from docs/matrix.json")
    except CellsFailed as e:
        sys.stdout.write("%s\n" % e)
        return 1
    except (MatrixError, OSError, ValueError, KeyError) as e:
        sys.stderr.write("matrix: %s\n" % e)
        return 2
    for line in found:
        sys.stdout.write(line + "\n")
    sys.stdout.write("%d differences in %d columns\n" % (len(found), len(doc["columns"])))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
