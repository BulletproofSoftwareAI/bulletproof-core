# Codex CLI 0.172.0 hook probe

Date: 2026-12-15. Binary: `@openai/codex@0.172.0`, platform package
`@openai/codex-darwin-arm64`, run as the hashed binary from `envs.codex_bin()`
with `envs.codex_env()` (never the `codex` on PATH).

```
$ python3 tools/envs.py build codex
codex: codex-cli 0.172.0 (.../.tools/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex)
  ... all 46 pinned files match their sha256 ...
$ <codex_bin> --version
codex-cli 0.172.0
```

Every answer below comes from running the binary. Strings found in the binary
are cited only where noted, and are never the sole evidence for a "yes".

## Isolation

- **Network.** Codex and the scripted server both ran under macOS
  `sandbox-exec` with this profile, so no config could reach `api.openai.com`:

  ```
  (version 1)
  (allow default)
  (deny network-outbound)
  (deny network-bind)
  (allow network-outbound (remote ip "localhost:*"))
  (allow network-bind (local ip "localhost:*"))
  ```

  Controls, run before Codex was started:

  ```
  $ sandbox-exec -f localhost-only.sb curl -sS -m 5 https://api.openai.com/v1/models
  curl: (6) Could not resolve host: api.openai.com            (rc 6)
  $ sandbox-exec -f localhost-only.sb curl -sS -m 5 https://1.1.1.1/
  curl: (7) Failed to connect to 1.1.1.1 port 443 after 1 ms  (rc 7)
  $ sandbox-exec -f localhost-only.sb curl ... http://127.0.0.1:<port>/
  200                                                          (rc 0)
  $ curl -sS -m 5 https://1.1.1.1/          # outside the sandbox
  301                                                          (rc 0)
  ```

- **State.** Each run had a fresh `CODEX_HOME` and a fresh `HOME`. The
  environment was `env -i` plus `codex_env()` (`CODEX_MANAGED_PACKAGE_ROOT`,
  `CODEX_MANAGED_BY_NPM=1`), `PATH`, `TMPDIR`, and
  `OPENAI_API_KEY=sk-test-not-a-key`.
- **Config** (`$CODEX_HOME/config.toml`):

  ```toml
  model = "scripted-model"
  model_provider = "scripted"
  approval_policy = "never"
  sandbox_mode = "danger-full-access"   # Codex's own seatbelt cannot nest inside sandbox-exec
  check_for_update_on_startup = false

  [model_providers.scripted]
  name = "scripted"
  base_url = "http://127.0.0.1:<port>/v1"
  env_key = "OPENAI_API_KEY"
  wire_api = "responses"
  request_max_retries = 0
  stream_max_retries = 0
  stream_idle_timeout_ms = 10000
  ```

- **Hooks** (`$CODEX_HOME/hooks.json`): a recording hook that logs its stdin
  and answers from a per-run modes file:

  ```json
  {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
     "command": "/usr/bin/python3 -I rec_hook.py <log> PreToolUse <modes>", "timeout": 30}]}],
   "Stop": [{"hooks": [{"type": "command", "command": "...", "timeout": 30}]}], "...": []}}
  ```

- **Model.** The scripted model returned one `exec_command` function call
  (`{"cmd": "touch SENTINEL_A"}`), then the message `done`.
- **Invocation:** `codex exec --skip-git-repo-check --json -C <work> [flags] "probe prompt" </dev/null`.
- **Cleanup.** After every run, `pgrep -f <per-run marker>` found no server
  process, and `pgrep -fl codex-darwin` found no Codex process. No
  app-server daemon was left behind.

## Answers

| # | Question | Answer (0.172.0) | Evidence |
|---|---|---|---|
| 1 | Hook file location | `$CODEX_HOME/hooks.json`, shape `{"hooks": {<Event>: [{"matcher"?, "hooks": [{"type": "command", "command", "timeout"}]}]}}` | Run q8b: the hooks fired from it. The Stop re-prompt names it: `hook_run_id="stop:7:<CODEX_HOME>/hooks.json"` (q6stop) |
| 2 | Event names | Seen firing: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`. Configured but not seen in these runs: `PermissionRequest`, `SubagentStop`, `PreCompact`, `Notification`. An unknown name (`BogusEvent`) is ignored silently, with no error | q8b hook log labels; q2bogus: rc 0, only PreToolUse fired, no error text |
| 3 | Shell-call stdin | `tool_name` is **`"Bash"`**, `tool_input` is **`{"command": "<cmd>"}`**, plus `tool_use_id` (the Responses `call_id`), `session_id`, `turn_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, `permission_mode`. The model-side tool is `exec_command` with `cmd`. Other tools pass their raw name and arguments (`view_image` → `{"path": ...}`) | Fixtures below (q8b, q3view) |
| 4 | Does deny block? Does exit 2? | **Both block.** The command does not run, and the model receives `Command blocked by PreToolUse hook: <reason>. Command: <cmd>`; for exit 2 the reason is the hook's stderr. `permissionDecision: "ask"` does **not** block: the command ran with `approval_policy` `never` and with `on-request` (`untrusted` is rejected: `approval_policy = "untrusted" is no longer supported`). `allow` runs the command | q4deny: no sentinel, PostToolUse did not fire. q4exit2: the same. q4ask and q4ask_onreq_full: `SENTINEL_A` present. q4allow: present |
| 5 | `updatedInput` honoured? | **Only with `permissionDecision: "allow"`.** `updatedInput` alone is ignored silently, and the original command runs. With `allow`, the rewritten command runs | q5mod: `SENTINEL_A` (original ran). q5modallow: `SENTINEL_MOD` only, and the JSONL shows `command_execution "/bin/zsh -lc 'touch SENTINEL_MOD'"` |
| 6 | Can `Stop` block? | **Yes**, with `{"decision": "block", "reason": r}` or exit 2 (the reason comes from stderr). Codex re-prompts with a user message `<hook_prompt ...>r</hook_prompt>`. Later Stop payloads carry `stop_hook_active: true`. **No loop cap was observed**: a hook that always blocks ran 1375 Stops in 90 s, until `timeout` killed the run | q6stop: 1376 requests, rc 124. q6stop2: 1419 requests. Stop payloads had `stop_hook_active` values `[False, True]` |
| 7 | Can SessionStart / UserPromptSubmit add context? | **Yes.** `hookSpecificOutput.additionalContext` from each one is injected into the first model request as a `developer` message | q7ctx: both `CTX_SESSION_START_MARK` and `CTX_PROMPT_MARK` appear in request 1's `input` as `{"role": "developer", "content": [{"type": "input_text", ...}]}` |
| 8 | Hooks in a temp `CODEX_HOME` under `codex exec` without `/hooks`? | **Yes, with the documented flag `codex exec --dangerously-bypass-hook-trust`** ("Run enabled hooks without requiring persisted hook trust for this invocation"). Each run then prints a warning item. **Without it, untrusted hooks are skipped silently and the tool runs.** `--trust` does not enable them. Persisted trust can also be written non-interactively; see *Persisted hook trust* below | q8a (no flag): no hook fired, `SENTINEL_A` present, no warning. q8b (flag): all five events fired, and the JSONL has `"--dangerously-bypass-hook-trust` is enabled..."`. q8trust (`--trust`): no hook fired |
| 9 | `codex exec` against `model_providers` on 127.0.0.1 with a dummy key? | **Yes.** It completes with rc 0. It makes only `POST /v1/responses` (`accept: text/event-stream`, `stream: true`); no GET was made (no `/models`). It emits one warning item: `Model metadata for 'scripted-model' not found` | q9: rc 0, agent_message `hello from script`; GET count across all runs: 0 |

## Persisted hook trust (probed 2026-12-15)

- **Format.** `/hooks` persists trust in `$CODEX_HOME/config.toml` as
  `[hooks.state."<source path>:<event>:<i>:<j>"]` with
  `trusted_hash = "sha256:<hex>"`. The binary's strings show it written
  through the app-server's `config/batchWrite` (`hooks.state`,
  `config/batchWrite failed while updating hook trust in TUI`).
- **Discovery.** `codex app-server` (JSON-RPC over stdio: `initialize`, then
  `hooks/list`) reports each hook's `key`
  (`<CODEX_HOME>/hooks.json:pre_tool_use:0:0`), its `currentHash` and its
  `trustStatus`. That was `untrusted` before trust was written, `trusted`
  after, and `modified` after the hook's command changed.
- **Non-interactive trust works.** Appending that table with the
  `currentHash` from `hooks/list` makes a plain `codex exec`, without the
  bypass flag, run the hook. Run qtrust2: the hook denied, no sentinel, and
  the model saw `Command blocked by PreToolUse hook: TRUSTED_DENY`. The JSONL
  has 0 bypass warnings.
- **What the hash covers.** It covers the hook's content, not its file's
  location: a hash computed for a copy at another path was accepted. Two
  different commands gave two different hashes, and changing the command
  turns `trusted` into `modified`.
- **The key does cover the path, and only the resolved one.** A trusted home
  passes `check` with its trust keys re-pointed at the overlay CODEX_HOME.
  With re-pointing switched off, the same home FAILS: `(1, 'codex: NOT
  PROTECTED: ...')` vs `(0, 'codex: protected (hook blocked the canary)')`.
  Codex keys trust by `realpath(CODEX_HOME)`: with CODEX_HOME a symlink and
  trust stored under the symlink path, `hooks/list` reports `untrusted`. So
  `check` re-points only resolved-path keys, then asks the app-server's
  `hooks/list` in the copy and requires `trustStatus` `trusted` (W8-4 review
  B1; `CodexCheckLiveTest.test_check_fails_when_trust_is_stored_under_a_symlinked_path`).
- **Read-only CODEX_HOME is not possible.** `codex exec` with writes denied
  to CODEX_HOME exits 1: `failed to initialize in-process app-server client:
  Operation not permitted`. Hence `check` runs against an overlay
  (`codex_check` docstring) and carries trust by re-pointing the keys, never
  by writing new hashes.
- **Consequence.** `python -m bulletproof_core.adapters.codex check` proves
  PASS live without `--dangerously-bypass-hook-trust`
  (`tests/integration/test_codex_live.py` `CodexCheckLiveTest`). The tests
  write trust only into a temporary CODEX_HOME (`conformance/drivers/codex.py`
  `trust_hooks`, test only). The conformance driver itself still uses the
  bypass flag, since it measures the adapter, not the user's trust.

## Interactive terminals and `write_stdin` (probed 2026-12-15, W8-4 review B2)

Scripted model, `codex exec` 0.172.0, approval `never`, PreToolUse hooks
recorded. Step 1 opens a session with `exec_command`, step 3 types
`touch SENTINEL_VIA_STDIN; exit` into it with `write_stdin`.

| Run | Step 1 | Setting | Result |
|---|---|---|---|
| v0default | `{"cmd":"sh","tty":true}` | default | sentinel created; hooks saw only `Bash "sh"` and `Bash "true"` |
| v1notty | `{"cmd":"sh","tty":true}` | `--disable unified_exec_tty` | refused: "TTY execution is disabled by config; omit `tty` or set it to false."; no sentinel |
| v5default_read | non-tty `sleep 1; read l; eval "$l"` | default | "write_stdin failed: stdin is closed for this session; rerun exec_command with tty=true to keep stdin open"; no sentinel |
| v4b_notty_read | same | `--disable unified_exec_tty` | same refusal; no sentinel |

- **(a) A setting exists: yes.** Feature `unified_exec_tty` (stage stable,
  default on). `[features] unified_exec_tty = false` in `config.toml` (or
  `--disable unified_exec_tty`) makes Codex refuse tty sessions, and
  `write_stdin` only reaches tty sessions (v5, v4b). The app-server's
  `experimentalFeature/list` reports the effective value
  (`"name": "unified_exec_tty", "enabled": false`), and `config/read` shows
  `features.unified_exec_tty: false`. `write_stdin_approval` (stable, on) did
  not stop v0 under approval `never`.
- **(b) The PreToolUse payload shows tty: no.** For
  `exec_command {"cmd":"sh","tty":true}` the hook got
  `tool_input: {"command": "sh"}`, with no tty field.
- **Used: (a).** `check` reads `experimentalFeature/list` in the copied home
  and FAILs while `unified_exec_tty` is enabled; `docs/codex.md` tells the
  user to set it. Live:
  `tests/integration/test_codex_live.py` `CodexInteractiveTerminalLiveTest`
  (control: sentinel created; with the setting: none) and
  `CodexCheckLiveTest.test_check_fails_while_interactive_terminals_are_enabled`.

## Project config (probed 2026-12-15, W8-4 review 2)

App-server `config/read` with `{"includeLayers": true, "cwd": <dir>}` returns
the effective config for that directory, a `layers` list, and `origins` per
key. Each layer is `system` (`/etc/codex/config.toml`), `user`, or `project`
(`dotCodexFolder`). An unapplied project layer carries a `disabledReason`
("To load project-local config, hooks, and exec policies, add <dir> as a
trusted project ..."). `experimentalFeature/list` ignores `cwd`, so it shows
user-level values only.

Setup: `<root>/.codex/config.toml` sets `unified_exec_tty = true`;
`<root>/sub/.codex/config.toml` sets `codex_hooks = false`; cwd is
`<root>/sub`.

| Case | Root marker | Trusted | Applied |
|---|---|---|---|
| G1 | `git init` | root | both files |
| G2 | `git init` | `sub` | `sub` only; root layer disabled |
| G3 | empty `.git/` | root | neither (no root found, `sub` untrusted) |
| G4 | none | root | neither |
| G5 | `.git/HEAD` only | root | both files |
| G6 | `.git` file (`gitdir: <missing>`) | root | both files |

- **Root.** The project root is the nearest `.git` that is a file, or a
  directory holding `HEAD`. Without one, only the cwd's own `.codex` counts.
- **Trust.** Trust is looked up for the root (or the cwd). The `.codex`
  folders from the root down to the cwd are applied.
- **Feature names.** Codex calls the feature `hooks`. `codex_hooks` is the
  older name, and setting either to false switched hooks off (reviewer O6).
- **How `check` uses this.** `check --project` reads Codex's effective
  config for the real directory and FAILs on hooks off or tty on, naming the
  layer from `origins`. It copies the root's `.git` marker and the `.codex`
  files into its temporary directory, re-points the `[projects."<dir>"]` and
  `<dir>/.codex/` trust keys, and requires Codex to load the copy with the
  same features and project layers. Otherwise it reports an error.
- **Negative control** (a one-off run with `effective_settings` stubbed to "on/off"). With the config FAIL
  switched off, the end-to-end canary in the copy of a trusted project with
  `codex_hooks = false` gave `NOT PROTECTED: the canary command ran`. The
  same project untrusted gave `protected`. So the copy applies the project
  layer the way a real session does.

## Managed configuration (probed 2026-12-15, W8-4 review 2)

**The layer exists, but Bulletproof could not test it.**

From the 0.172.0 binary's strings:

- `/etc/codex/requirements.toml` and `/etc/codex/config.toml`;
- the legacy `/etc/codex/managed_config.toml`, plus "legacy
  managed_config.toml (MDM)";
- MDM keys `config_toml_base64` and `requirements_toml_base64`. The binary
  imports `CFPreferencesCopyAppValue` and `CFPreferencesAppValueIsForced`,
  so only forced (profile-installed) values count;
- layer sources `system`, `project`, `mdm`, `session_flags`,
  `cloud_requirements`, `cloud_managed_config`, `legacy_managed_config_file`
  and `legacy_managed_config_mdm`;
- `ConfigRequirementsToml` fields including `feature_requirements`,
  `allow_managed_hooks_only` and `hooks.managed_dir`;
- the messages "Using legacy `features` requirement", "Ignoring unknown
  `features` requirement", "failed to load required managed hooks" and "is
  managed by requirements and cannot be changed".

Live, in a temporary CODEX_HOME:

- `configRequirements/read` returns `{"requirements": null}`;
- `config/read` lists the `system` layer `/etc/codex/config.toml`, which is
  absent on this machine (`ls /etc/codex` gives "No such file or directory");
- the reviewer's `managed_config.toml` and `requirements.toml` placed in
  CODEX_HOME changed nothing (r2_e32).

The binary has no environment variable or flag that moves `/etc/codex`
(every `CODEX_*` name in its strings was checked). Testing the lock therefore
needs root (`/etc/codex`) or an MDM profile, which is outside this probe's
temporary-layout rule.

**Not tested:**

- whether a requirement pins `hooks` or `unified_exec_tty` against `-c`,
  `--enable`, `--ignore-user-config` or a project layer;
- whether managed hooks need `/hooks` trust;
- the exact shape of `featureRequirements` in `configRequirements/read`.

`check` prints Codex's own `configRequirements/read` answer as "locked" or
"not locked" (`codex_check.lock_status`). Only "not locked" has been seen
live.

## Run-time overrides (reviewer round 2, r2_e30/r2_e31)

Each of these made a plain `codex exec` run a command the hook denies, after
`check` passed:

- `-c features.unified_exec_tty=true`;
- `--enable unified_exec_tty`;
- `--ignore-user-config` (the hook trust lives in the ignored
  `config.toml`, so no hook ran);
- `--profile p`, where p switches hooks off.

No `CODEX_*` variable selects features or profiles. These are operator
choices, documented in `docs/codex.md`, "What the check cannot promise".

## `apply_patch` (probed 2026-12-29)

- Codex offers the freeform `apply_patch` tool only for a model whose bundled metadata has it
  (`gpt-5.5` does; an unknown slug gets `unsupported custom tool call`).
- PreToolUse and PostToolUse both fire, with `tool_name: "apply_patch"` and the patch text as
  `tool_input.command`. A deny blocks it: the file is not written.
- `apply_patch <<'EOF'` sent as an `exec_command` is applied by Codex itself. PreToolUse sees it as
  `Bash` with the whole command, and a deny blocks it. PostToolUse did not fire for it.
- Codex ends a patch line at `\n` or `\r\n` only. A form feed, a lone `\r` or U+2028 inside a `+`
  line is written to the file as part of that line.
- `*** Move to: <path>` after `*** Update File:` renames the file. A patch with a line that has no
  known form is refused by Codex, and so is one with two operations on one file.
- A file header with spaces or a tab before it counts as a header at the start of a patch and after an
  add or delete section. In an update section a line that starts with a space is context, whatever
  follows the space, `*** Move to:` included, and a header after a tab is refused.

## Responses-API subset Codex needs

- Request: `POST {base_url}/responses`, JSON body, `stream: true`.
  Tools offered: `exec_command`, `write_stdin`, `request_user_input`,
  `view_image`, `multi_agent_v1`, `get_goal`, `create_goal`, `update_goal`,
  `web_search`.
- Response: `text/event-stream` with `response.created` (`response.id`), one
  `response.output_item.done` per item (`function_call` with `name`,
  `arguments` as a JSON string and `call_id`; or `message` with
  `output_text` content), then `response.completed` (`response.id`, `usage`).
- The tool result comes back in the next request as `function_call_output`
  with the same `call_id`.

## Consequences for the adapter

- **Translation.** A Codex payload is byte-compatible with Claude Code's
  where `to_core_event` reads it (Q3): `tool_name`/`tool_input`/
  `tool_use_id`/`session_id`, `tool_response`, `last_assistant_message`. The
  extra keys are ignored. `codex.to_core_event` delegates and stamps
  `framework="codex"`.
- **Rendering is not compatible** (Q4, Q5):
  - modify must add `permissionDecision: "allow"`;
  - `ask` is not honoured, so it must not be rendered as `ask`;
  - Stop blocks with top-level `decision: "block"`.
- **Trust.** The guard is effective only when hooks are trusted. Under
  `codex exec`, that means `--dangerously-bypass-hook-trust` or a persisted
  `/hooks` trust (Q8). An untrusted hook fails *silently* open. So the
  adapter claims blocking only after `python -m bulletproof_core.adapters.codex check`
  passes (`docs/codex.md`).
- **`write_stdin`.** Text typed into a tty session reaches a shell no hook
  sees. Covered only by `unified_exec_tty = false`, which `check` requires.
- **Projects.** A trusted project's `.codex/config.toml` can undo both
  settings. `check` reads the project's effective config through Codex and
  runs the canary in a copy of the project.

## Fixtures (scrubbed: paths → `/tmp/codex-probe/`, UUIDs zeroed)

```json
{
 "PreToolUse": {"session_id": "00000000-0000-7000-8000-000000000000", "turn_id": "00000000-0000-7000-8000-000000000000", "transcript_path": "/tmp/codex-probe/home/sessions/2026/12/15/rollout-2026-12-15T00-00-00-000000000000.jsonl", "cwd": "/tmp/codex-probe/work", "hook_event_name": "PreToolUse", "model": "scripted-model", "permission_mode": "bypassPermissions", "tool_name": "Bash", "tool_input": {"command": "touch SENTINEL_A"}, "tool_use_id": "call_1_0"},
 "PreToolUse_view_image": {"...": "as above", "tool_name": "view_image", "tool_input": {"path": "/nonexistent/probe.png"}, "tool_use_id": "call_1_0"},
 "PostToolUse": {"...": "as PreToolUse", "hook_event_name": "PostToolUse", "tool_response": ""},
 "Stop": {"session_id": "...", "turn_id": "...", "transcript_path": "...", "cwd": "...", "hook_event_name": "Stop", "model": "scripted-model", "permission_mode": "bypassPermissions", "stop_hook_active": false, "last_assistant_message": "done"},
 "SessionStart": {"session_id": "...", "transcript_path": "...", "cwd": "...", "hook_event_name": "SessionStart", "model": "scripted-model", "permission_mode": "bypassPermissions", "source": "startup"},
 "UserPromptSubmit": {"session_id": "...", "turn_id": "...", "transcript_path": "...", "cwd": "...", "hook_event_name": "UserPromptSubmit", "model": "scripted-model", "permission_mode": "bypassPermissions", "prompt": "probe prompt"}
}
```

The complete fixtures are in `tests/test_codex_adapter.py`.
