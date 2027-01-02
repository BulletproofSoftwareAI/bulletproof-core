# Changelog

Releases first, newest on top. The changes before 0.1.0 are listed by date.

## 0.1.1 — 2027-01-01

- Audit chain: a row whose `prev_hash` is not 64 lowercase hex digits, or a first row whose
  `prev_hash` is not 64 zeros, is a problem of that row, so `seal` no longer continues after it.
  `verify` already rejected such a chain; a valid chain verifies and continues as before. A program
  that calls `seal` itself on such a chain now gets a `SchemaError`: run `verify`, keep the old file
  and start a new chain.
- A `Person` whose id is a reserved word, such as `verified`, is recorded as unknown with a note, as
  the same word given as text was.
- `docs/matrix.md` says that its "not covered" cells come from the manifest, not from a run.
- The comment in the `release-notes` workflow says that pull requests by Dependabot need no line here.
- The MCP proxy has a column of its own in `docs/matrix.md`, from real runs of the proxy with a scripted
  client: it refused the call in the six rows that its manifest claims. Five are planted flaws. The sixth,
  `policy-engine-default`, only shows that a refusal gets through: that policy, not configured, refuses
  every call. New: `manifests/mcp_proxy.json` and `conformance/drivers/mcp_proxy.py`. Cursor itself was
  not run, and its column says so.
- `README.md` names the versions that were run and what is still open. `docs/mcp-proxy.md` says that
  `approval_gate` needs the right `--server` name behind the proxy; under another name a send passes.
- From 0.1.0: install the new wheel over the old one and restart a running daemon, team server or agent
  process. No setting changes. A project file that names core version 0.1.0 reports the difference until
  `python -m bulletproof_core.project_file write` runs. Run it once everybody in the team has 0.1.1: a
  0.1.0 core reports the new file the same way.

## 0.1.0 — 2026-12-29

First release. It holds everything listed by date below.

- Policies for shell commands, file writes, installs, outbound sends and "done" claims, with adapters
  for Claude Code, Codex, LangGraph and the OpenAI Agents SDK, and an MCP proxy for other clients.
- Optional: a daemon, a team server and a project file. All are off until you set them up.
- Install from the wheel on the release page; `README.md` has a quick start. `SHA256SUMS` is signed.
- `docs/matrix.md` shows what happened to each planted flaw through each framework.
  `python3 tools/matrix.py --evals <evals checkout>` makes it again, and `--check` compares.
- `SECURITY.md` says how to report a vulnerability and what the policies do not protect against.
- `tools/public_text_check.py` looks for private paths, addresses and names in the files and the history.

## 2026-12-29

- New stdio MCP proxy (`docs/mcp-proxy.md`): it stands between any MCP client and one MCP server,
  runs the policies you name on each `tools/call`, and answers a refused call with an MCP error that
  holds the reason. New manifest for Cursor, `gateway` level only: Cursor's built-in tools are not
  covered.
- Session-collision guard on Claude Code: it now records a session's finished writes as well as its
  reads, when the PostToolUse half is registered for the write tools too. Before, a session's own
  second edit of a file it had read was reported as a stale read. The refusal also names a shell
  command as a possible writer. Both are as in governance 0.6.0, which the recorded cases now
  follow. The guard's module text lists its limits.
- Session-collision guard: a state file it creates gives no rights to the group or to others.
- New optional daemon (`docs/daemon.md`): one process decides for several workers, writes one
  gap-free audit chain, and holds approvals and the policies' state for all of them. LangGraph and
  the OpenAI Agents SDK use it with `daemon=<socket path>`; without that setting nothing changes. It
  listens on a Unix socket open to its owner only. When it cannot be reached, tool calls are refused.
- The daemon can take approvals for `approval_gate` with an approver's key. An approval covers one
  tool and one exact content in the session that asked, for one call unless more are given, within
  an hour.
- `python -m bulletproof_core.daemon verify` checks a daemon's chain and exits 1 when it has a problem.
- New optional project file, `bulletproof-project.json` in a repository (`docs/project-file.md`). It
  names the policies, settings, core version and plan a team expects, and every adapter reports what
  differs from it. The hooks show a warning on an allowed call, each difference once in 12 hours;
  LangGraph, the OpenAI Agents SDK and the MCP proxy write a line on stderr. It changes no decision,
  and without the file nothing is reported.
- `python -m bulletproof_core.project_file write` makes or refreshes that file, and `check` compares
  a set-up with it and exits 1 when something differs.
- LangGraph and the OpenAI Agents SDK take the settings the policies need: `redactor=`, `state_dir=`,
  `env=` and `input_map=` (which argument holds the command, path or text). Policies also see calls
  after they ran, so `session_collision_guard` works there, also for tools that run at the same time in
  one turn. Without the new settings, decisions stay
  as they were. `docs/policies.md` lists what works through each adapter.
- With `daemon=`, a tool's output that does not fit into a message is left out of the event, so the
  daemon still sees the call.
- Codex: `credential_write_guard` now reads the lines an `apply_patch` call adds; before, it let them
  pass. An `apply_patch` call reaches policies as a file edit instead of an unknown tool,
  with every file it touches, the destination of a move included. A rewritten input goes back without
  the fields the adapter added; the input of any other tool goes back complete.
- Capability manifests can give one policy a lower level than its control (`policy_levels`, with
  `policy_notes`). Codex declares `session_collision_guard` and `approval_gate` unavailable. A reader with an older copy
  of the schema refuses a manifest that has these fields.
- `conformance/drive.py --redactor <path>` runs `secret_output_guard` with a redactor.
- New optional team server (`docs/team.md`), for several people on one repository. Each person signs
  in with a token of their own, one person at a time can hold a task, a teammate approves an action
  for one use, and one audit chain names who did what. Removing a person closes their open
  connections. It listens on this machine only, unless it is given a setting and TLS files.
- `python -m bulletproof_core.team` is the members' command: `sign-in`, `tasks`, `claim`, `release`,
  `ask`, `run`, `requests`, `approve`, `refuse`, `log`, `status`. `run` starts a command only with an approval,
  which also covers the contents of the program and of the files its arguments name from the working
  directory. The command gets no standard input, and a pipe or a socket as an argument is refused.
- An administrator can fix the approving server in `/etc/bulletproof-team.json`, with a `tls:` or a plain
  loopback address. Without that file, approvals do not hold against an agent that can write the
  member's files; `status` says so.
- New policy `team_approval_gate`: `approval_gate` with a teammate's approval from the team server.
  Without the server those sends are refused, and other policies go on. It is for the agent's own hook:
  in the daemon it refuses every send.
- New example `examples/team_of_three.py` with `docs/team-example.md`: three people on one repository
  with Claude Code, Codex and LangGraph, the same policies and one audit trail. The page also says
  what the trail does not hold: calls that a policy decides on the member's own machine.

## 2026-12-24

- Events, decisions, approvals and audit records can name the person behind them (`docs/person.md`).
  All four adapters take it from one place: a `person=` argument (LangGraph, OpenAI Agents SDK), then
  `BULLETPROOF_PERSON`, else it is unknown. It is self-declared, a claim of "verified" is refused, and
  it changes no verdict. The event format stays v1: events without a person read and write as before,
  but the adapters always write one, unknown included, so a reader with an older copy of the schema
  refuses every event from them. Update readers first.
- New module `audit`: decision and approval records, and a bp-chain v1 hash chain over them. The
  chain is not signed: whoever can write the file can redo the last rows and their hashes.
- Done-check: the judge's transcript excerpt keeps the head and tail of an entry that is cut by the
  8 MiB read window, instead of dropping it. An entry that starts more than 64 MiB before the
  window keeps its tail only. The evidence check still reads complete entries only.
- Added this changelog, with the earlier changes, and the shared `release-notes` workflow, which
  requires a line here for every change.

## 2026-12-22

- Shell guards leave everyday commands alone, and the output guard no longer takes a name in
  code for an environment file.
- CI compares the core with governance and validation-gate and runs the LangGraph and OpenAI
  Agents SDK tests in their pinned environments.

## 2026-12-21

- New policies at parity with governance v0.5.0: self-kill guard, secret output,
  credential write, destructive action, outbound surface and session collision,
  approval gate and policy engine.
- The install gate is a core policy that fails closed.
- Faster hook start for the built-in guards.

## 2026-12-19

- Added the done-check policy: an evidence check, then a judge.

## 2026-12-18

- The missing-environment test runs on Linux CI.

## 2026-12-15

- First version: verdicts and the policy interface, the Claude Code hook, adapters for LangGraph,
  the OpenAI Agents SDK and Codex CLI, conformance tests, the parity corpus and a latency
  benchmark.
