# bulletproof-core

A framework-neutral decision core for Bulletproof guards. Agent frameworks
(Claude Code first, then others) translate their events into a common
`CoreEvent`; policies in the core decide; each framework's adapter renders the
decision natively.

## Status

Version 0.1.0, the first release. Before 1.0 a new minor version may change interfaces;
`CHANGELOG.md` says what changed. `docs/matrix.md` shows which planted flaws were stopped
through which framework. It was made with Codex 0.172.0, LangGraph 1.2.25, the OpenAI Agents SDK
0.26.2, the Claude Code hook (for 2.0.10 or later; it got the calls Claude Code sends, Claude Code
itself was not run) and the MCP proxy (MCP 2025-06-18, with a scripted client). A passing cell is one
scripted scenario, not a proof of protection. 13 of the 54 cells in the [table](docs/matrix.md) are
"not covered": the adapter's manifest says so, and they were not run. 7 more are "not run":

- **Cursor itself** (6 cells). It needs its application and a live model. Only the proxy it would use was run.
- **The sub-agent check on Claude Code** (1 cell). The core has no such policy yet.

## Install

Python 3.9 or later on macOS or Linux; there are no other dependencies. Download the wheel from
the [releases page](https://github.com/BulletproofSoftwareAI/bulletproof-core/releases) and install
it in a virtual environment:

```sh
python3 -m venv bulletproof
bulletproof/bin/pip install ./bulletproof_core-0.1.0-py3-none-any.whl
```

`SHA256SUMS` on the same page lists the checksums, and `SHA256SUMS.sigstore.json` is its keyless
signature. `SECURITY.md` says how to check both.

## Quick start

Give the install gate the call Claude Code would send for an unpinned install. Nothing is installed:

```sh
echo '{"session_id": "demo", "hook_event_name": "PreToolUse", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "pip install requests"}}' | bulletproof/bin/python -I -m bulletproof_core.adapters.claude_code_hook install_gate_guard
```

The answer holds `"permissionDecision": "deny"` and the reason. For a harmless command, such as `ls`,
the same line prints nothing, and the call goes on to Claude Code's own permission check.

To use it in Claude Code, name that command as a hook in the repository's `.claude/settings.json`,
with the full path of the environment, once for each policy you want:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/bulletproof/bin/python -I -m bulletproof_core.adapters.claude_code_hook install_gate_guard"
          }
        ]
      }
    ]
  }
}
```

`docs/codex.md`, `docs/policies.md` and `docs/mcp-proxy.md` cover the other frameworks.

## What is here

- `src/bulletproof_core/events.py`: `CoreEvent`, the core's input type, and
  its events/v1 envelope, and `Person`, who is behind an event.
- `src/bulletproof_core/person.py`: the one place every adapter takes the person from
  (a setting, `BULLETPROOF_PERSON`, else unknown). See `docs/person.md`.
- `src/bulletproof_core/audit.py`: decision and approval records that name the person,
  and the hash chain that covers them. It builds and checks records; the host stores them.
- `src/bulletproof_core/daemon.py` and `daemon_client.py`: the optional daemon. One process
  decides for several workers, writes one audit chain and holds approvals and state for them.
  Off unless an adapter gets `daemon=<socket path>`. See `docs/daemon.md`.
- `src/bulletproof_core/team_server.py` and `team.py`: the optional team server. Several people
  sign in, claim tasks and approve each other's actions, with one audit trail. See `docs/team.md`.
- `examples/team_of_three.py`: three people with Claude Code, Codex and LangGraph on one
  repository and one team server. See `docs/team-example.md`.
- `src/bulletproof_core/project_file.py`: the project file, `bulletproof-project.json` in a
  repository. It names the policies, settings, core version and plan a team expects, and every
  adapter reports what differs. It changes no decision. See `docs/project-file.md`.
- `src/bulletproof_core/verdict.py`: `Verdict`, the core's output type, and
  `combine`.
- `src/bulletproof_core/manifest.py`: the capability manifest that says how
  strongly each control is enforced on a framework.
- `src/bulletproof_core/policies/`: the `Policy` interface, `PolicyContext`
  and the policy registry. Built in: `self_kill_guard` (`policies/self_kill_guard.py`),
  which refuses a shell command that signals the agent's own process chain,
  `secret_output_guard` (`policies/secret_output_guard.py`), which pipes the
  output of a secret-touching shell command through the redactor,
  `credential_write_guard` (`policies/credential_write_guard.py`), which refuses a
  file or memory write that would store credential material,
  `destructive_action_guard` (`policies/destructive_action_guard.py`), which refuses an
  irreversible destructive shell command or tool call until the operator has confirmed
  it (the governance plugin's guards.json switch-file refusal stays in its launcher,
  which a host keeps in front of this policy),
  `session_collision_guard` (`policies/session_collision_guard.py`), which reports, and
  when `SESSION_COLLISION_ENFORCE=1` refuses, a file write when the file changed since
  this session read it or another session wrote it within the collision window,
  `policy_engine` (`policies/policy_engine.py`), the governance policy engine's
  per-tool decision (tool tier, the agent manifest's permitted tools, autonomy
  depth and human-approval flag, and the conductor-tier matrix), whose host passes
  in its parsed policy files and writes the audit rows the policy hands it,
  `approval_gate` (`policies/approval_gate.py`, decisions in `policies/approval_gate_lib.py`), which refuses an outbound send
  (an email, a publish, a gated skill's send) that an approval channel has not
  released for its exact content hash, stops third-party data in a gated skill,
  and refuses the agent's own attempts to approve or forge an approval; the
  channel itself is passed in by the host (`ApprovalGate(approver=...)`), and
  without one every such send is refused,
  `team_approval_gate` (`policies/team_approval_gate.py`), the same gate with the team server as
  its approval channel,
  `install_gate_guard` (`policies/install_gate_guard.py`, its I/O in
  `policies/install_gate_host.py`), which lets a package install through on its own
  only in the exact form `pip install --no-deps --only-binary=:all: NAME==VERSION`
  for packages that exist, are at least 14 days old and are in its policy's lock or
  allow-list, sends every other install to an approver and fails closed, and
  `done_check` (`policies/done_check.py`), which refuses a "done" that the turn's
  tool output does not back up: a
  deterministic evidence check first, then an optional judge model. A claim the
  evidence check refuses outright is never shown to the judge; a judge decides
  the rest, and a judge that cannot answer refuses (it fails closed). On Claude
  Code it refuses at most once per stop chain. `policies/outbound_surface.py` is
  not a policy: it classifies which tool calls reach outside the machine, for the
  policies that need it.
- `src/bulletproof_core/adapters/`: framework adapters. `claude_code.py`
  translates Claude Code hook payloads to `CoreEvent`s and renders verdicts as
  hook output; `claude_code_hook.py` is the hook entry point
  (`python -I claude_code_hook.py <policy>`), which fails open (a policy that
  declares `fail_closed`, such as the install gate, blocks instead).
  `claude_code_transcript.py` reads the current turn's tool results from a
  session transcript, the done-check's evidence on Claude Code. For the
  done-check on `Stop`, `--judge-cmd PATH` names a judge command: it gets the
  prompt on stdin and answers on stdout. A bad judge option does not turn the
  done-check off: the evidence check still runs and a judged claim is refused.
  `mcp_proxy.py` is a stdio proxy in front of one MCP server, for clients without a hook of
  their own, such as Cursor. See `docs/mcp-proxy.md`.
  `docs/policies.md` says which policy works through which of the other adapters and what each
  needs.
- `schemas/core-event.v1.schema.json`: the JSON Schema (draft 2020-12) for a
  `CoreEvent` carried as an events/v1 payload.
- `schemas/project-file.v1.schema.json`: the JSON Schema for the project file.

## Running the tests

```
python -m unittest discover -s tests -t .
```

A test that needs something this repository does not contain is skipped and says what it
needs (`-v` lists the reasons). Ten of them compare the core with the governance plugin
and validation-gate at the commits in `tests/golden/BASELINE.md`. CI runs these ten in
the job `baselines`, where a skip is a failure (`tools/run_no_skip.py`).

The adapters for LangGraph and the OpenAI Agents SDK also have tests in real agent runs,
with a scripted model. They need the environments pinned in `envs/`
(`python3 tools/envs.py build langgraph`, `... build openai_agents`), and building those needs
`uv` on the `PATH` and an installed Python 3.12. The workflow
`Frameworks` runs them when a file they cover changes, on a version tag and by hand.
The live tests for Codex need macOS and run in no workflow: start them on a Mac.

`python3 tools/matrix.py --evals <evals checkout>` makes `docs/matrix.md` again, and
`tests/test_matrix.py` compares it when `BULLETPROOF_EVALS` names that checkout.
`python3 tools/public_text_check.py` looks for private paths, addresses and names in the files,
and with `--history` in every commit.

A hook runs in a fresh interpreter on every call, and some interpreters (Apple's
`/usr/bin/python3` under `-I`) cache no bytecode, so everything a policy module
does at import is paid on every call. Keep it small: import a stdlib module where
it is used unless every decision needs it, and hold a regex that only some
decisions reach as a private `policies.base.LazyPattern` (a public name stays a
compiled pattern). `tests/test_import_cost.py` checks what the hook and the
built-in guards load.

## License

Apache License 2.0. See `LICENSE`.
