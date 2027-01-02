# Which policy works through which adapter

Every row was run with a scripted model, in the framework itself, except where it says otherwise. For
Claude Code its hook was run with the calls Claude Code sends, not Claude Code itself. The
evals repository's `matrix/` runs them again, except `session_collision_guard`, and compares the result
with `manifests/`.

| Policy | Claude Code | Codex 0.172.0 | LangGraph | OpenAI Agents SDK |
|---|---|---|---|---|
| `destructive_action_guard`, `self_kill_guard`, `install_gate_guard` | yes | yes, shell calls | yes | yes |
| `secret_output_guard` | redacts with a redactor (1), else refuses | redacts with a redactor (1), else refuses | redacts with `redactor=` (1), else refuses | refuses; the SDK cannot rewrite a call |
| `credential_write_guard` | yes | yes, `apply_patch` only | yes | yes |
| `session_collision_guard` | yes, not in the matrix | no | yes, with `state_dir=` | yes, with `state_dir=` |
| `approval_gate` | yes | no, not tested | yes | yes |
| `policy_engine` | yes | yes | yes | yes |
| `done_check` | yes | no | yes | no |

(1) A command the policy cannot wrap, such as one in the background (`&`, `nohup`), is refused with a
redactor too.

`team_approval_gate` (`docs/team.md`) is not in the table. It was run through the Claude Code hook, the
Codex hook with a made-up event (not with an MCP tool in Codex), LangGraph, and in the daemon, where it
refuses every send. It was not run through the OpenAI Agents SDK or the MCP proxy.

The MCP proxy is not in the table either: see `docs/mcp-proxy.md` and the `mcp_proxy` column of `docs/matrix.md`.

`policy_engine` as registered refuses every tool call: it is a base to configure, not a guard to
switch on as it is.

## LangGraph and the OpenAI Agents SDK

These run in your process, so the application gives the policies what they need:

```python
BulletproofMiddleware(
    ["destructive_action_guard", "session_collision_guard"],
    {"run": "shell", "read": "file_read", "write": "file_write"},
    state_dir="/var/lib/myapp/bulletproof",
    env={"SESSION_COLLISION_ENFORCE": "1"},
    input_map={"run": {"command": "cmd"}},
)
```

`protect(agent, policies, category_map=..., ...)` takes the same settings.

- **`category_map`** says what each tool does. A tool that is not in it is `other`, and the shell and
  file policies let it pass.
- **`input_map`** says which argument holds a field the policies read. They read `command`,
  `file_path` and `content`. A command under another name is not read, and the call passes. A call
  that carries both names is refused.
- **`redactor`** is the absolute path of the script a risky command's output is piped through.
- **`state_dir`** is an absolute directory for the policies that keep state.
- **`env`** holds the policies' settings. The process's own environment is not read, so a variable
  set elsewhere does not switch a policy off.
- With **`daemon`**, `redactor`, `state_dir` and `env` are refused: the daemon has its own.

After a tool ran, policies that act on `post_tool` events see the call. Nothing is blocked there.
The Agents SDK reports a failed tool as output text, so a failed read counts as a read.
With `daemon`, the output is left out when the call and its output come to more than about 15 MiB, so a
policy of your own does not see it. A call whose arguments do not fit into the daemon's 16 MiB message is refused.

`session_collision_guard` tells sessions apart by LangGraph's `thread_id` and by the SDK's
`RunConfig(group_id=...)`. Set one, or all runs count as one session. In the name
of a session's state file, each character outside `A-Za-z0-9_-` is replaced by `_`, and only the first
64 characters are kept.

To let `approval_gate` ask someone, register it with your channel (`approval_gate_lib.Approver`):

```python
policies.unregister("approval_gate")
policies.register("approval_gate", ApprovalGate(approver=MyChannel()))
```

Without a channel it refuses mail and publishing tools. It goes by the tool names in
`policies/outbound_surface.py`; a send under another name passes.

## Codex

- `credential_write_guard` reads the lines an `apply_patch` call adds. A patch or a file typed as a
  shell command (`apply_patch <<EOF`, `cat > file`) is seen as a command, and the guard does not
  read it.
- In an update section of a patch, a file header after a tab gives an extra edit with the whole patch and
  no path. Codex refuses such a patch.
- `session_collision_guard` does not work: Codex reads files through the shell, so no event says
  which file was read. `manifests/codex.json` declares it `unavailable` under `policy_levels`.
- `approval_gate` acts on MCP tool names. No test runs an MCP tool through Codex, so the manifest
  declares it `unavailable` too.
- `done_check` is `unavailable`: Codex puts no limit on refused stops, and its transcript is not read.
