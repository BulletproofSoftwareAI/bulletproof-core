# Example: three people, three agent tools, one repository

alice works with Claude Code, bob with Codex, carol with a LangGraph agent. All three run the same
policies, and one team server (`docs/team.md`) keeps their approvals and one audit trail.

**A refused force-push or a refused key in a file is not in the team's audit trail.** Those calls are
refused locally, on the member's own machine, and the team server is not told. The trail holds what
reaches the server, such as a mail that needs a teammate's approval.

Try it first. From a checkout:

```
python3 examples/team_of_three.py
```

This starts a team server in a temporary folder, adds the three, and sends the same tool calls
through each tool's adapter. It calls no model, carries out no tool call and uses no network. Without
LangChain, carol's calls go through the adapter's translation only, and the first line says so. To run
them in a real agent with a scripted model:

```
python3 tools/envs.py build langgraph
.venvs/langgraph/bin/python examples/team_of_three.py
```

The build needs `uv` on the `PATH` and an installed Python 3.12, and it downloads LangChain. The example switches LangSmith tracing off for its own run, also when
your shell has it on.

## What each of them gets

| Tool call | alice, Claude Code | bob, Codex | carol, LangGraph | In the team's trail |
|---|---|---|---|---|
| `git status`, a write of plain text | runs | runs | runs | no |
| `git push --force` | refused by `destructive_action_guard` | the same | the same | no |
| A file write with a key in it | refused by `credential_write_guard` | the same | the same | no |
| A mail | refused by `team_approval_gate` until a teammate approves | the same | the same | yes, by name |

The same mail sent again while its request still waits gives the same request number and no second row.
So the trail shows that alice asked, not how often her agent tried.

## Set it up

**1. One person runs the server and adds the three** (`docs/team.md`, also for people on other
machines, who need TLS):

```
python -m bulletproof_core.team_server serve --store ~/bulletproof-team
python -m bulletproof_core.team_server add --store ~/bulletproof-team alice --as admin
python -m bulletproof_core.team_server add --store ~/bulletproof-team bob --as admin
python -m bulletproof_core.team_server add --store ~/bulletproof-team carol --as admin
```

**2. Each of them signs in once, in an account of their own,** with the work token:

```
python -m bulletproof_core.team sign-in 127.0.0.1:7420
```

The sign-in is kept per account. Three people in one account would all be the one who signed in last.

**3. Each of them names the same policies in their tool.** A hook entry runs one policy, so alice and
bob need one entry per policy.

alice, in Claude Code's `settings.json`, once for each of `credential_write_guard`,
`destructive_action_guard` and `team_approval_gate`:

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
  "command": "python3 -I /path/to/bulletproof-core/src/bulletproof_core/adapters/claude_code_hook.py team_approval_gate"}]}]}}
```

bob, in `$CODEX_HOME/hooks.json`, the same with `codex_hook.py`. Codex skips a hook that is not
trusted, without a warning, so follow all steps of `docs/codex.md`.

carol, in her application:

```python
guard = BulletproofMiddleware(
    ["credential_write_guard", "destructive_action_guard", "team_approval_gate"],
    {"run": "shell", "write_file": "file_write"},
    person="carol")
agent = create_agent(model, tools, middleware=[guard])
```

- `category_map` is needed: a tool that is not in it is not read as a shell command or a file write.
- The gate goes by tool names. A mail tool must have a name that
  `policies/outbound_surface.py` lists, such as `mcp__claude_ai_Gmail__send_message`. A send under
  another name passes.

**4. Check the trail,** at any time:

```
python -m bulletproof_core.team_server verify --store ~/bulletproof-team
```

It exits with 0 when no row is changed or missing in between, and with 1 otherwise.

## Limits

- **The trail holds what reaches the server**: people added and removed, sign-ins, tasks, requests,
  approvals and their use. A call that a policy refuses or allows on the member's own machine leaves
  no row. So the trail does not show that bob's agent tried a force-push.
- **Removing a person ends their part in the team, not their tools.** Their next send is refused and
  they can no longer claim or approve. Calls that do not ask the server go on as before. An attempt
  with a token that no longer works is in the server's output only, without a name.
- **The same policies run only where they are named.** Nothing checks that all three name the same
  ones, or the same version of this package.
- **Each tool has its own gaps.** `docs/policies.md` lists them. Two that matter here: Codex shows
  `credential_write_guard` its `apply_patch` calls, not a file written by a shell command. And
  `approval_gate` and `team_approval_gate` on Codex were run with the hook script and a made-up event,
  not with an MCP tool in Codex itself.
- **The example uses one account for all three**, so it points each tool at a sign-in file of its own.
  Everything else in the hooks is as installed. Claude Code and Codex themselves are not started.
- **The example does not run on a machine with `/etc/bulletproof-team.json`.** That file names the one
  team server the machine may use, and the example needs a temporary one. It says so and exits with 2,
  and its tests are skipped.
- What the team server itself does not protect against is in `docs/team.md`.
