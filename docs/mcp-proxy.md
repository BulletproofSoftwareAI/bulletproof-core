# MCP proxy: policies for clients without a hook

Some MCP clients, Cursor among them, have no hook that Bulletproof uses. For those, put this proxy
in front of an MCP server. The client starts the proxy, the proxy starts the server, and every
`tools/call` is decided by the policies you name before the server gets it.

**This is gateway-only.** It covers the MCP servers you configure through it. It does not cover the
client's built-in tools: Cursor's own terminal, file edits, file reads and web access do not pass
through it.

## Configure

In the client's MCP settings, move the server's command behind the proxy. For Cursor that is
`.cursor/mcp.json` in the project or `~/.cursor/mcp.json`. Before:

```json
{"mcpServers": {"shell": {"command": "my-shell-server", "args": ["--root", "."]}}}
```

After:

```json
{
  "mcpServers": {
    "shell": {
      "command": "python3",
      "args": [
        "-m", "bulletproof_core.adapters.mcp_proxy",
        "--server", "shell",
        "--policy", "destructive_action_guard",
        "--policy", "credential_write_guard",
        "--", "my-shell-server", "--root", "."
      ],
      "env": {"PYTHONPATH": "/path/to/bulletproof-core/src"}
    }
  }
}
```

Without `PYTHONPATH`, use a Python that has bulletproof-core installed. The server inherits the
proxy's environment, `PYTHONPATH` included; if that disturbs a Python server, install the package
instead.

| Option | Meaning |
|---|---|
| `--policy NAME` | A policy to run. Repeat for more. At least one is required, an unknown name stops the proxy. |
| `--server NAME` | Policies see a tool as `mcp__NAME__tool`. Default `server`. |
| `--shell-arg ARG` | Another argument name that holds a shell command. |
| `--write-arg ARG` | Another argument name that holds text written to a file. |

## Example

A call to `run_command` with `{"command": "rm -rf ~/projects"}` does not reach the server. The client
gets:

```json
{"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "blocked by destructive_action_guard: ..."}}
```

`{"command": "ls -la"}` runs as before.

## How a call is read

An MCP tool can have any argument names. The proxy recognises arguments by name, from a fixed list,
without regard to case, `_` or `-`, at the top level and inside nested objects:

- `command`, `cmd`, `commands`, `shell_command` or `script` is judged as a shell command, by
  itself and with each `args`, `arguments` or `argv` added to it. Those are also judged by themselves.
- A path argument (`path`, `paths`, `file_path`, `file`, `filename`, `notebook_path`, ...) next to a
  text argument (`content`, `text`, `new_string`, `edits`, ...) is judged as a file write, once for
  each path.
- Each call is also judged by its tool name.

One refusal is enough to refuse the call, so an extra argument does not hide another. A command
argument must be text or a flat list of text and numbers. Any other shape, such as an object or a
list of lists, is refused with the argument's name. Empty ones are ignored.

**A server with unusual argument names needs configuration.** A command under a name that is not in
the list is judged by the tool's name only. Look at your server's tool schema, add its names with
`--shell-arg` and `--write-arg`, then try a call that should be refused. Use a harmless target, such
as a folder that does not exist.

## Which policies

- `destructive_action_guard`, `credential_write_guard` and `self_kill_guard` work as they are.
- `destructive_action_guard` lets a command through once it starts with `CONFIRMED_DESTRUCTIVE=1`. Its
  refusal tells the agent to ask you first, but the proxy has no way to check that it did.
- `secret_output_guard` refuses a command it would otherwise pipe through a redactor, because the
  proxy does not rewrite calls.
- `approval_gate` knows mail and publishing tools by their full name, such as
  `mcp__claude_ai_Gmail__send_message`. Give `--server` the name from the list in
  `policies/outbound_surface.py`. Under another name, the default `server` included, the send passes.
- `approval_gate`, `policy_engine` and `install_gate_guard` get no approver and no settings from the
  proxy. `install_gate_guard` uses its default host. There is no approval step: a verdict of "ask" is
  a refusal.
- A policy that does not decide tool calls, such as `done_check`, stops the proxy at start.

## What it does not cover

- Built-in tools of the client, and MCP servers configured without the proxy.
- Someone, or an agent, who can edit the MCP settings can take the proxy out.
- Remote (HTTP) MCP servers: the proxy speaks stdio only.
- Tool results, resources and prompts. They pass unchanged and unchecked.
- Showing you a report. When the repository it is started in has a project file that differs
  (`docs/project-file.md`), it says so on stderr, which your client may keep in a log.
- An audit record. Refusals go to the client, and only some notes go to stderr.
- A policy that raises lets the call pass, as everywhere in the core, unless it declares
  `fail_closed`. A note goes to stderr.
- Output after the end. Once the client has closed its input or the server has ended, the proxy waits
  while output still moves: up to 5 seconds without output from a running server, 2 seconds after the
  server has ended, and 60 seconds in all. A client that reads nothing for that long loses the rest.
  The proxy then writes a line to stderr and ends with a non-zero status.

Messages that cannot be read safely are refused: text that is not JSON in UTF-8, objects that repeat
a key, and batches that hold a `tools/call`.

The tests and the `mcp_proxy` column of `docs/matrix.md` run a real proxy process with a scripted client
and a fake MCP server. They do not run Cursor.
