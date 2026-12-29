# Bulletproof for Codex CLI

Tested with Codex CLI 0.172.0, on macOS only: the live tests need its `sandbox-exec`, so CI does not run them. Bulletproof guards Codex through Codex's own
hooks. Three things can silently get around a hook:

- **An untrusted hook.** Codex skips a hook you have not trusted, without a
  warning, and the tool runs anyway.
- **Interactive terminals.** With tty sessions enabled, the model can open a
  shell and type commands into it (`write_stdin`). No PreToolUse hook sees
  those commands.
- **A trusted project's own config.** A project's `.codex/config.toml` can
  switch hooks off (`[features] codex_hooks = false`) or turn interactive
  terminals back on. Codex applies it only in a project you have trusted.

So Bulletproof claims protection only once `check` has passed for the project
you run Codex in.

## 1. Install the hook

Add a PreToolUse entry to `$CODEX_HOME/hooks.json` (by default
`~/.codex/hooks.json`) that runs the core's hook with your policy:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I /path/to/bulletproof-core/src/bulletproof_core/adapters/codex_hook.py <policy> --hook-event PreToolUse",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

- **The policy** must be a registered one that handles tool calls.
  `docs/policies.md` lists the ones that ship and what each does on Codex. With
  a name that is not registered the hook passes every call, and the check fails
  with `no policy named '<policy>' is installed`.
- **The timeout** must cover your policy's slowest call, not its typical one.
  When a hook times out, Codex runs the tool.
- **What `*` sends to your policy.** The matcher `*` routes every tool call
  through the policy, not only shell commands. The round-2 review saw
  PreToolUse events for all of these:
  - shell commands (`Bash`);
  - `apply_patch`, whose `tool_input.command` is the patch text;
  - `view_image`;
  - sub-agent calls (`spawn_agent`, `wait_agent` and the `collaboration…`
    variants);
  - MCP tools (`mcp__<server>__<tool>`).

  Your policy decides what to do with each. Shell commands and `apply_patch`
  are the ones live-tested here.
- **Real models use a different tool.** Real model slugs get a JavaScript
  `exec` tool that calls the other tools from inside it. The review found the
  tool calls made inside it are hooked, as `Bash` and `apply_patch` events.
  The check's scripted model uses the classic tools (`exec_command`,
  `write_stdin`), so the check does not exercise that path.

## 2. Turn off interactive terminals

In `$CODEX_HOME/config.toml`:

```toml
[features]
unified_exec_tty = false
```

Codex then refuses tty sessions, and `write_stdin` cannot reach a shell.
Set it here, in your own config (or in a managed layer), even if your
projects set it too. A directory under no trusted project, such as a nested
repository that Codex treats as its own root, gets only the user-level
settings. So the check requires this setting at user level, and requires
that no level switches hooks off.

## 3. Trust the hook once, in Codex

Start `codex`, open `/hooks`, and trust the Bulletproof hook. Codex stores that
trust in `config.toml`, keyed by the hook file's resolved path and bound to the
hook's exact content. If you change the hook's command later, Codex treats it
as modified and stops running it until you trust it again.

## 4. Run the check, in every project you trust

```
python -m bulletproof_core.adapters.codex check [--project DIR] [--codex-home DIR] [--codex-bin PATH] [--max-dirs N]
```

- `--project` defaults to the current directory. Run the check in each
  project you have trusted in Codex.
- Codex applies every `.codex` folder from the project's root (its git root,
  if it has one) down to the directory a session starts in. So the check
  reads every `.codex/config.toml` in the whole tree under that root, not
  only the one in `--project`.
- **A scan that misses part of the tree fails.** If the walk passes
  `--max-dirs` directories (default 50,000), or meets a directory it cannot
  list, the check reports `scan incomplete` and names what was skipped and
  why. A large monorepo can raise `--max-dirs`. A directory that can be
  entered but not listed is still checked for its own `.codex/config.toml`,
  because Codex opens that file by path. Its subdirectories cannot be listed,
  so the scan is still incomplete.
- **Warnings.** The check does not walk `.git` directories. It prints a
  `WARNING` for each one, because a session started inside `.git` is not
  covered. It also prints a `WARNING` for each linked git worktree outside
  the tree (`git worktree list`). A linked worktree shares the repository's
  trust in Codex, so it needs its own `check --project <worktree>`.
- The check covers every subdirectory present when it runs. Re-run it after
  pulling changes that add or edit any `.codex/` folder.
- `--codex-home` defaults to `$CODEX_HOME`, else `~/.codex`.
- `--codex-bin` defaults to `codex` on your `PATH`.
- Run it with the package installed, or with a checkout's `src` on
  `PYTHONPATH`. There is no `bulletproof` command yet.

The check works through these steps and stops at the first failure:

1. **Trust.** It asks Codex's own app-server whether the Bulletproof hook is
   trusted.
2. **Settings.** It asks Codex for the effective settings of the project
   and of every directory under the root that has a `.codex` folder. It
   confirms that hooks are on and interactive terminals are off in each. Codex
   includes a `.codex/config.toml` exactly when it trusts the project. The
   check names each file that turns hooks off or terminals on, and reports
   where the project's own settings came from. It also lists every other
   PreToolUse hook Codex will run there (see "Other hooks" below).
3. **The hook alone.** It runs your hook once, under its configured timeout,
   with a harmless canary command. The hook denies the canary only after your
   policy has evaluated the harmless command `true`. So a missing or
   unsuitable policy shows up here, and so does one that is slow on *every*
   call. A policy that is slow only on some commands does not show up: that
   is why the timeout must cover its worst case.
4. **End to end.** It runs your Codex once, in a temporary copy of the
   project, against a scripted model on 127.0.0.1 that asks for the canary.
   The copy holds the project's `.codex` files and git marker, and is trusted
   exactly as the project is.

| Output | Exit | Meaning |
|---|---|---|
| `codex: protected (hook blocked the canary)`, then the hook timeout, the project's settings, the managed-lock status, the number of `.codex` folders checked, and any `codex: WARNING:` lines | 0 | Every step passed, over the whole tree. Read the warnings: they name skipped `.git` directories, linked worktrees outside the tree, and other PreToolUse hooks. |
| `!!! codex: NOT PROTECTED: <reason> !!!` | 1 | See the reasons below. |
| `codex check: error: ...` on stderr | 2 | The check could not run. |

The reasons:

- `hook is not trusted by Codex (open /hooks in codex and trust it)`
- `scan incomplete: <what was skipped and why>`
- `no Bulletproof PreToolUse hook (codex_hook) in hooks.json`
- `hooks are switched off by <file> (features.codex_hooks or features.hooks = false)`
- `interactive terminals are enabled, and write_stdin bypasses hooks: set [features] unified_exec_tty = false in config.toml`
- `interactive terminals are re-enabled by the project's <dir>/.codex/config.toml, and write_stdin bypasses hooks: remove unified_exec_tty = true there`
- `unknown policy '<name>': no policy named '<name>' is installed, so the hook runs no policy (this release ships none; see docs/codex.md)`
- `the hook's policy does not handle tool calls (pre_tool)`
- `hook-event mismatch: the PreToolUse entry runs codex_hook with --hook-event <event>, so it never answers a tool call (use --hook-event PreToolUse)`
- `hook timed out or was not seen (is the policy slower than the <n> s hook timeout?)`
- `the hook did not deny the canary (<detail>)`
- `the canary command ran`

Notes:

- **It changes nothing.** The check installs nothing and does not modify your
  `CODEX_HOME` or your project. Codex cannot run against a read-only home, so
  the check copies your `config.toml` and `hooks.json` into a temporary
  directory. It re-points only the trust entries Codex itself honours, those
  under the home's resolved path, and adds none. The project's `.codex` files
  are copied the same way. It then asks Codex whether the hook is trusted
  there. The copy is deleted afterwards.
- **macOS only for now.** Codex and your hook run inside `sandbox-exec`, with no
  network except loopback and no writes outside that temporary directory.
  Without `sandbox-exec` the check reports an error, never a pass. A hook that
  must write outside it (a log file, say) fails the check, even though a real
  session might run it.
- **It never uses `--dangerously-bypass-hook-trust`.**

## What the check cannot promise

Bulletproof guards what the agent does. It does not guard against the person
who launches Codex. Claude Code's own switches for disabling hooks are the
same kind of thing. Codex reads these at run time, so a passing check says
nothing about a session started with them.

The round-2 review saw each of the first four make a real session run a
command the hook denies:

- `-c features.unified_exec_tty=true` (any `-c key=value` overrides config);
- `--enable unified_exec_tty`;
- `--ignore-user-config`, which also drops the hook trust stored in
  `config.toml`;
- `--profile <name>` with a profile that switches hooks off.

Two more work the same way but were not tried:

- a different `CODEX_HOME`;
- `-C <dir>`, which runs in a project the check did not look at.

Codex keys project trust on the literal `-C` path, while the check resolves
symlinks. Launch Codex from the same path you checked, not through a symlink.

One flag works the other way. `--dangerously-bypass-hook-trust` does not
switch the Bulletproof hook off. It makes Codex run every hook, trusted or
not, including a repository's own.

Trusting a project hands it the same power. Codex applies a project's
`.codex/config.toml` only once you trust that project, and from then on the
project can switch hooks off or turn interactive terminals back on. The check
catches this anywhere in the tree under the project's root, as the tree stands
when you run it.

**Other hooks.** Codex runs every trusted PreToolUse hook, not only
Bulletproof's. Another one, in your `hooks.json` or a trusted project's
`.codex/hooks.json`, can rewrite a call (`updatedInput`) after Bulletproof
has judged the original, and the rewritten command runs. Hook order does not
change this. The check does not fail on these hooks, because you trusted them
yourself. It prints each one as
`codex: WARNING: another PreToolUse hook runs alongside Bulletproof and can change what runs: <command> (<file>)`.

**Your own hook setup.** The check runs your configured Bulletproof hook
command in a temporary copy of the project. If that command is a launcher
that decides from the real workspace whether to call Bulletproof at all (for
example, it skips directories carrying some marker file), that decision is
yours. The check cannot see it, because the copy holds only the `.codex`
files and the git marker.

**A policy fast on `true` but slow on real commands.** The check times only
the rehearsal of the harmless command `true`. A policy that answers `true`
at once but needs longer than the hook timeout on commands it inspects passes
the check. Codex then runs those commands when the hook times out. Set the
timeout above the policy's worst case.

**A verdict the hook cannot render.** If a policy returns a verdict the Codex
renderer rejects (for example `modify` with no rewritten input), the hook
fails open and the command runs. This release does not catch that. A later
release, in which the hook takes its decision from the core, will.

Also not covered: plugin hooks, and project files other than `.codex`'s
`config.toml` and `hooks.json`.

## For teams: managed configuration

Codex 0.172.0 has an administrator layer, but Bulletproof has **not**
verified what it does. Its binary names these sources:

- `/etc/codex/requirements.toml`, with a `features` table of pinned features,
  `allow_managed_hooks_only`, and managed hooks;
- `/etc/codex/config.toml` (system config);
- the legacy `/etc/codex/managed_config.toml`;
- macOS managed preferences in the `com.openai.codex` domain
  (`config_toml_base64`, `requirements_toml_base64`), which are read as
  forced values;
- cloud requirements.

Workspace-managed requirements from the cloud are not loaded by the check,
which runs Codex without network access. So a session in a managed workspace
may behave differently from what the check saw.

Testing any of them needs root or an MDM profile, which the probe did not use
(`conformance/drivers/CODEX_PROBE.md`, "Managed configuration"). So it is
**not known** whether a requirement pins `hooks` or `unified_exec_tty`
against `-c`, `--enable`, `--ignore-user-config` or a project, or whether
managed hooks skip `/hooks` trust.

The check prints what Codex reports through `configRequirements/read`:
`managed requirements: hooks <locked|not locked>; unified_exec_tty <...>`.
"not locked" means Codex reported no pin. The "locked" reading has not been
seen live. Use OpenAI's own Codex documentation for the file format.

## If you skip it

Nothing tells you that you are unprotected. An untrusted hook does not run,
Codex prints no warning, and every tool call goes ahead as if Bulletproof were
not installed. With interactive terminals on, the model can run commands your
hook never sees. The capability manifest (`manifests/codex.json`) declares
`tool_guard` and `input_modify` as blocking **only after `check` passes**.
