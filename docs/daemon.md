# The optional daemon

With several worker processes, each one decides for itself, and no two can write one audit
chain: both read the same last row and both add a row after it. The daemon is one process
that decides for all of them. It writes the chain, and it holds approvals and the policies'
state.

It is off unless you set it. Without the setting the adapters work as before and load none
of this code. It needs Linux or macOS and nothing beyond the Python standard library.

## Start it

```
python -m bulletproof_core.daemon serve --store ~/bulletproof --policy destructive_action_guard
```

It runs in the foreground and prints `listening on <store>/daemon.sock`. Run it under your
service manager. `SIGTERM` stops it after the row being written.

Then give each worker the socket:

```python
BulletproofMiddleware(["destructive_action_guard"], daemon="/home/me/bulletproof/daemon.sock")
protect(agent, ["destructive_action_guard"], daemon="/home/me/bulletproof/daemon.sock")
```

- The worker still names its policies. The daemon runs those, and refuses the call if it was
  not started with one of them. Both sides need the policy registered.
- An empty path is an error, so a variable that is not set does not turn the daemon off.
- `--socket PATH` puts the socket in a directory of its own. Containers on one host can then
  share that directory and not the store. They must run as the same user id, and mount the
  volume the agents work on at the same path as the daemon does (see "Files").
- To use policies of your own, register them in a script and call
  `bulletproof_core.daemon.Daemon(store, names).serve()`.
- The Claude Code and Codex hooks do not use the daemon.

Policies get no settings from workers. From the daemon's own environment they get
`CLAUDE_DATA_CLASSIFICATION_GATE`, `SESSION_COLLISION_ENFORCE` and
`SESSION_COLLISION_WINDOW_S`, and nothing else.

## Why a Unix socket and no HTTP

Every adapter that can use the daemon runs on the same machine, and the file system already
says who may open a socket. HTTP on loopback would be open to every account on the machine
and would need a credential in every worker. It can be added when a caller needs it.

## Who may connect, and what the caller's word is worth

The socket and its directory are open to their owner only. The daemon refuses to start in a
directory that others can enter, and a worker refuses a socket in a directory that others can
write to. So these can connect: processes of the same account, and root.

The daemon does not tell those processes apart. Everything in a request is the caller's word:

| In the request | What it is worth |
|---|---|
| The person | Self-declared, as everywhere (`docs/person.md`). "verified" is refused. |
| The session id, the framework | A label the worker chose. A worker can use another one's. |
| The process chain | What the worker says its parents are. `self_kill_guard` relies on it. |
| The tool call | What the worker says it is about to run. |
| The policies | The worker chooses among those the daemon runs, and can name fewer. |

This suits workers that are yours. It is no boundary against a program that runs under the
same account: that program can run a tool without asking, stop the daemon, or rewrite the
store. Use a separate account or container for what you do not trust.

Both sides also check every directory above, and refuse when others can write to one that
has no sticky bit (`/tmp` has it), or when one belongs to another account that is not root.
Whoever can write there could put another directory in its place. Group write access counts,
also when the group has one member. Links are followed first and the real path is checked.
Access lists (ACLs) are not looked at.

The real path must fit into a socket address: 103 bytes on macOS, 107 on Linux. On macOS
`/tmp` counts as `/private/tmp`. A longer one is an error in the daemon and in the client. If
the client's path is itself a link to the socket, only the link's own path is measured.

At start the daemon replaces a socket nobody answers on. A program that has made its socket
at that path and does not listen on it yet looks the same, so its socket is replaced too.
A socket whose permissions do not let the daemon connect counts as in use: remove it yourself.

## Files

Policies that look at files look at the daemon's view of them. The daemon must see the same
files as its workers, at the same paths. If a path leads to another file there, a decision or
an approval is about that other file, and nothing notices.

The daemon reads a file when it decides, and the tool reads it later. A file that is replaced
or changed in between is not noticed. If that matters, keep the files where the agent cannot
write, or have the tool check the content it sends.

## Calls at the same moment

Calls that use `session_collision_guard` are decided one at a time, so of two sessions that
write the same file at the same moment the second sees the first. A call waits at most 10
seconds for its turn and is refused after that. A policy that hangs in such a call makes all
calls with this policy refuse until it returns or the daemon is restarted. Other calls go on.

All other policies run at the same time. A policy of your own that keeps state in
`ctx.state_dir` needs its own lock.

## Approvals

`approval_gate` needs somebody to approve a send. In a worker on its own there is nobody to
ask, so it refuses. The daemon can take approvals:

1. `python -m bulletproof_core.daemon new-key` prints a key and its hash. Keep the key away
   from the agents. The daemon gets only the hash.
2. Start the daemon with `--policy approval_gate --approver-key-sha256 <hash>`.
3. The agent tries to send. The call is refused, and the request waits at the daemon.
4. `python -m bulletproof_core.daemon requests --socket PATH` lists what waits: the content
   hash, the tool, the session, a preview and who asked.
5. `python -m bulletproof_core.daemon approve --socket PATH <hash>` approves one. It asks for
   the key, which is not a command option because those show in the process list.
   When several tools or sessions wait with the same content, add `--tool` or `--session`.
6. The agent tries again with the same content in the same session, from any worker.

What an approval covers:

- This tool with exactly this content, files included, in the session that asked. Any change
  needs a new approval. Calls without a session id count as one session, so give each run its
  own: `thread_id` in LangGraph, `run_config.group_id` in the OpenAI Agents SDK.
- One call, or `--uses N` calls (at most 100), within one hour.
- It is used up in the same row that records the allowed call. Of two workers that try at the
  same moment, one gets it and the other is refused.
- A restart keeps what is left of it, because the chain is the only record of it. Requests
  that wait are kept in memory only: after a restart the agent has to try again.
- A call that another policy stops uses nothing. If another policy would change the content,
  the call is refused, because that is not what was approved.
- A file must be named by its absolute path, and the daemon must be able to read it.

The gate itself decides which tools need an approval. Some outbound tools are only recorded
unless `CLAUDE_DATA_CLASSIFICATION_GATE=1` is set for the daemon. The refusal text is the
gate's own and does not mention the daemon's commands.

An approval is a permission to try. It is used up when the call is allowed, also if the
worker then dies before the tool runs. The approver's name is self-declared: the key shows
that somebody had the key.

## The chain

`<store>/chain.jsonl` holds one bp-chain v1 row per line (`audit`). A row is on disk
(`fsync`) before the worker gets its answer. A decision row has `attrs.policies`, and
`attrs.approval_seq` when it used an approval.

```
python -m bulletproof_core.daemon verify --store ~/bulletproof
```

It exits 0 when the chain is whole and 1 with the problems when it is not. It can run while
the daemon does.

Before and after each write the daemon checks that the chain's name still leads to the same
file with the expected length, and refuses if not. A file replaced after the second check is
noticed at the next decision, or not at all if the daemon stops before that.
If something else shortens the file while the daemon is starting, that may go unnoticed: a file
cut at the end of a row is still a valid chain.
It does not read old rows again while it runs. A row that the same account edits in place,
with the same length, is found by `verify` and at the next start, not before.

A row says what was decided. It does not say that the tool ran. Nothing is signed, so
whoever can write the file can redo it (`docs/person.md`, "What the chain cannot show").
The whole file is read at start, and there is no rotation: 100,000 rows (46 MB) took about 3
seconds on a laptop.

## When something goes wrong

A policy that fails is handled as in the worker: it passes, unless it declares `fail_closed`.
Every failure of the daemon itself refuses the tool call. On LangGraph's done check it sends
the agent back to work, at most three times, as any refusal does.

| What happens | Result |
|---|---|
| No daemon, or a socket nobody listens on | Refused: `daemon is not reachable`. |
| The daemon dies before it answers, or takes over 30 seconds | Refused. The call may have been recorded, and an approval used. It is not retried. |
| A request or answer over 16 MiB | Refused. The size is checked before sending and before reading. |
| A malformed request, or a name or id in it over 1024 characters | An error, no row, and the worker refuses. |
| An answer that allows but does not name the recorded row | The worker refuses. |
| A client that sends slowly | Cut off after 10 seconds for the whole request. Others are served meanwhile, 64 at once. |
| A socket left by a killed daemon | Replaced at the next start. Any other file, or a socket another program answers on, stops the start and is left alone. |
| A second daemon on the same store or socket | It does not start, exit 2. |
| The daemon was killed while writing a row | That row was not answered. The next start cuts the unfinished line and goes on. A last row that lacks only its newline is kept. |
| Any other damage to the chain | The daemon does not start. Look at it with `verify`, and move the file away to begin a new chain. |
| The disk is full, or something else wrote to the chain | Every call is refused until a restart has checked the file. |

A policy that hangs holds one of the 64 places until it returns. If all are taken, workers
are refused after their 30 seconds.

## Not part of this

Sign-in per person, claims shared between people, and access from other machines.
