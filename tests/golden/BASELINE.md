# Golden corpus baseline

The Claude Code parity corpus in `claude_code/` was recorded from these
baselines.

| Baseline | Value |
|---|---|
| Governance tag | `governance--v0.5.0` |
| Governance tag commit | `4806b26ee708d6a6b9fcfb39515c27cd3203913f` |
| Validation-gate commit (main, PR #17) | `96465363ffe1a5c8d51b3bd069a1b9dfcd82f008` (not used by these two guards) |
| Recording interpreter | CPython 3.9.6 (Darwin arm64) |

## What was recorded

| Guard | Payloads | Sources |
|---|---|---|
| `self_kill_guard` | `claude_code/self_kill_guard/payloads.jsonl` | the self_kill cases in `tests/test_guards_armed_on_install.py`; the pid token cases; Review Focus items 3 and 4; W8-4: `kill $PPID` with a `tool_input` value nested 600 lists deep |
| `secret_output_guard` | `claude_code/secret_output_guard/payloads.jsonl` | every `CASES` entry in `guards/tests/guard_tests.py`; Review Focus items 3 and 4 |
| `credential_write_guard` | `claude_code/credential_write_guard/payloads.jsonl` | every `check()` in `guards/tests/test_credential_write_guard.py` (38); 14 W8-5 edge cases: a plugin-bundled `memory_store`, `NotebookEdit`, the Anthropic, Slack and Stripe shapes, an inline prose assignment, more than eight findings, no file path, `${VAR:-literal}` and `${VAR:?}`, a `tool_input` that is not an object, a non-string content, whitespace only, the two sides of the 3.2-bit entropy floor, and a path beside a secret name |
| `destructive_action_guard` | `claude_code/destructive_action_guard/payloads.jsonl` | every case list in `guards/tests/test_destructive_action_guard.py` (60); every command in a `parametrize` list of `tests/test_destructive_git_forms.py` (168, the `HOSTILE` list apart) and of the destructive-guard tests in `tests/test_guards_armed_on_install.py` (55); the 19 guards.json switch-file cases of `tests/test_guards_armed_on_install.py` (`test_a_write_to_the_switch_file_is_refused`, `test_reading_or_mentioning_the_switch_file_is_not_refused`; `HOME` as `/home/dev`, `PLUGIN` as `/opt/governance-plugin`); 150 W8-5 cases: the 17 `HOSTILE` shapes at a fortieth of their repeat count, `Monitor`, a lower-case `bash`, empty, whitespace, missing, number, list and null commands, every scratch-root and `mktemp -d` form, every git rule behind its global options and through `-c` aliases, include.path and `--config-env`, each staging form, every DESTRUCTIVE and vendor-CLI pattern, the bulk constructs, the override token in each position, message heredocs with quoted and unquoted delimiters, non-ASCII and over-long commands, the three scope lines, and on the non-shell side the MCP name table (case-insensitive), argument truncation at 300 characters, every `memory_forget` carve-out branch, ordinary tools, an empty tool name, a payload with no `tool_name`, and (review fix) a destructive MCP name and `Bash` with a missing, null, empty-list, empty-string and false `tool_input` |
| `approval_gate` | `claude_code/approval_gate/payloads.jsonl` | W8-5, from `hooks/approval_gate_hook.py` and `governance/lib/approval_gates.py` (131 cases, 132 hook calls): calls that are not outbound; every outbound category (publish, mail and calendar, code hosting, cloud storage, deploy, remote fetch, automation, generic MCP send, shell egress) on its enforce or observe tier; the files a send carries (missing, a FIFO, a directory, several); the data-classification gate on and off, with indicators in values, keys, files and below the scan depth; approval records for the exact hash (valid, forged, expired, malformed, for another hash, in a moved store, a web decision file), none of which releases a send; the self-approve and store-write patterns and their near misses (`approval_gate_hook.py` `_APPROVE_CMD_RE`, `_APPROVAL_PATH_RE`, `_WRITE_INDICATOR_RE`, `_DISCARD_REDIRECT_RE`); writes into the store directly, by `~`, through a link and to a web decision; and malformed input (not JSON, empty, an array, no `tool_name`, list and object Artifact actions, list and number shell commands, a lone surrogate in a sent path, `NaN`, a `tool_input` that is missing, null, a string, a list or a number on each tier) |

Each payload's `tool_use_id` names its source and label. Every command is
synthetic or taken from those test files.

Each `cases.jsonl` line is `{"payload", "stdout", "exit"}`, written by:

```
python tools/record_golden.py --guards-dir <governance checkout at the tag>/guards \
    --guard <guard> --in payloads.jsonl --out cases.jsonl
```

The `credential_write_guard` corpus was recorded on 2026-12-19 with CPython 3.9.6 from the same tag. Its credential-shaped values are synthetic and structurally invalid, built from parts as in the governance test file (two operator names in that file were made generic: `${QDRANT_API_KEY}` became `${SERVICE_API_KEY}` and "the infisical-vault skill" became "the vault docs"; neither changes a decision). `.gitleaks.toml` allowlists those two corpus files and nothing else. The guard never prints a value, so the recorded stdout holds only targets, pattern names and line numbers.

The `destructive_action_guard` corpus was recorded on 2026-12-21 with CPython 3.9.6 from the same tag, **as the plugin arms the guard**: `record_golden.PLUGIN_ARMED` runs it through `tools/plugin_armed.py`, which makes `guards/plugin_guard.py`'s own call (`runpy.run_path` with `PLUGIN_ARMED` set), and `tools/replay.py --guards-dir` replays the baseline the same way. Run as a plain script, the guard honours `CLAUDE_CONFIRMED_DESTRUCTIVE` for non-shell tools and ends their refusal with "re-run with CLAUDE_CONFIRMED_DESTRUCTIVE=1 exported"; the plugin-armed copy, which is what the plugin installs, does neither (replaying the script against this corpus gives `mismatch=26`, the non-shell refusals). The recording ran with `CLAUDE_CONFIRMED_DESTRUCTIVE=1` set, so every non-shell case also shows the variable is not honoured, with `CLAUDE_REMEMBER_CHILD` and `GOVERNANCE_POLICY_DIR` unset and `HOME` pointed at an empty directory, which stayed empty: the guard's one side effect, a review record of an unattended child's `memory_forget` delete, did not fire. Commands are synthetic or taken from those test files; the home-directory and temp-directory paths in them are the test files' fixtures, not recording paths. Every case exits 0 (305 denials, 147 silent passes); none is a crash, so none is listed in `KNOWN_DIFFS.md`. The 19 switch-file cases were recorded the same way on the same day; the guard passes all of them, because the refusal of a guards.json write is `plugin_guard.py`'s, not the guard's (see `KNOWN_DIFFS.md`).

**An empty `tool_input`.** Every governance guard reads `payload.get("tool_input") or {}`, so a missing, null or otherwise empty `tool_input` is an empty input, and the destructive-action guard still refuses a destructive MCP name on it. The Claude Code adapter now reads it the same way (it used to refuse to translate the payload, and the hook passed the call); the ten cases above pin it.

The differences the replay does not show as a mismatch (a non-empty `tool_input` that is not an object, nesting depth before CPython 3.12, input that is not valid UTF-8, the unattended-child review record, and the launcher's switch-file refusal) are explained in `KNOWN_DIFFS.md`, under "Controlled, not listed".

## Policy-engine corpus (`claude_code/policy_engine/`)

Recorded 2026-12-21 with CPython 3.9.6 from `governance--v0.5.0` (4806b26) by
`tools/policy_engine_golden.py record --gov <checkout at the tag> --python /usr/bin/python3`.
The engine (`governance/lib/policy_engine.py`) has no hook of its own: it runs inside
`hooks/pre_tool_check.py`, which also resolves the agent's manifest, reads the tool-tier
and conductor-state files and writes audit rows. So each case is one call of that hook
in a sandbox (a fresh `HOME`, data directory and working directory, the shipped policy
files seeded as on a first run), and a case records the hook's stdout, stderr and exit
code, each audit-bus call it made (`calls`, logged by the recording runner, which only
observes: `--plain` replays without it and matches), every audit row it wrote and every
other file it left. `--core` replays the
same calls through `tools/policy_engine_launcher.py`, the hook with its policy-engine
step decided by this repository's `policy_engine` (governance keeps every read and
write).

`payloads.jsonl` holds 104 cases:

- every tool tier in the shipped `tool-tiers.yaml` (exempt, standard, elevated, an
  elevated pattern, an unknown tool, the unread `elevated_destructive` list, an empty
  and a non-ASCII name);
- conductor tiers `MAJOR`, `MINOR`, `TRIVIAL`, `STANDARD`, lower-case `major`, empty,
  null, a number, a list, and a state file that is missing, unparseable, a list, a
  directory, without a `governance` object, or named by `CONDUCTOR_STATE_PATH`;
- manifests: a named agent with none (the restrictive default), explicit and glob
  `permitted_tools`, an empty, absent, string or mixed-type list, autonomy depth 0,
  absent, negative, a string, a float, `null` and `true`, `human_required` as `true`
  and as the string `"false"`, the order of the checks, an edited `unknown.yaml`, an
  unparseable manifest and session-registry manifests;
- `GOVERNANCE_HUMAN_GATE_MODE` `audit` (any case, spaced), another value and empty, on
  each kind of human gate and on a deny;
- tool-tier files that are custom, unparseable, a list, empty, a directory, with a
  null or string tier list or a non-string pattern;
- root-owned policy mode (`GOVERNANCE_POLICY_DIR`): a directory that fails the
  ownership rules (the sandbox cannot hold a root-owned one), so every policy file is
  refused and the strict defaults apply, with the agent id and the human-gate mode
  ignored, including an empty value and a broader registry manifest;
- `Task` and `Agent`, which pass the trust broker and then reach the engine;
- hook input: empty, whitespace, not JSON, a JSON array or string, no or a number
  `tool_name`, a string or null `tool_input`, no or number ids, a too-long session id,
  extra keys.

99 cases reach the engine; `cases.jsonl` records the inputs it was given (`engine`,
from a probe used only while recording; the unprobed baseline replays identical), so
`tests/test_policy_engine.py` checks the core's decisions and audit steps against the
recording without a governance checkout. Seven of them make the engine raise
(`TypeError` from a non-numeric depth, a non-string glob or tool name, a null tier
list), which the hook fails open on; the core raises the same exception. Every
command, manifest and id is synthetic. In three cases the hook named `/tmp` by its macOS
name, `/private/tmp`; the recording now holds `/tmp`, as the replay reads it on every system.

The `approval_gate` corpus was recorded on 2026-12-21 with CPython 3.9.6 from the same tag, by `tools/approval_gate_golden.py record --guard <governance checkout at the tag>/hooks/approval_gate_hook.py` (not `record_golden.py`: each case runs in a sandbox whose files are compared too). Its `cases.jsonl` lines are `{"id", "steps": [{"stdout", "exit", "files"}]}`. The sandbox has a fresh `HOME`, `TZ=UTC`, umask 022 and a fixed clock, so no approval channel is configured and no request leaves the machine; the recorder refuses to run where a hardened-mode approver config exists under `/usr/local/governance-lib`. Every address and content is synthetic.

## Done-check corpus (`claude_code/done_check/`)

Recorded 2026-12-19 with CPython 3.9.6 from validation-gate main at
`e72c02c9de25767106b86145c8a04b1905323245` (after PR #16, the evidence check,
and #17), by `tools/done_check_golden.py record --gate <checkout>/completion_claim_gate.py`.
No validation-gate release contains PR #16 yet (the newest tag,
`validation-gate--v0.4.0`, is `0f2bee3`), so the baseline is that commit.

`payloads.jsonl` holds 43 cases: 31 without a judge, taken from validation-gate's
end-to-end evidence-check cases (`tests/test_evidence_check.py` E-01..E-17,
E-27, E-34, E-36, E-41) plus questions, negation, code fences, non-ASCII, a
63 KB message, an empty and a non-string message and an empty transcript; and
12 with a recorded judge reply (PASS, FAIL, unparseable, a `<think>` preamble
with code fences, a lower-case verdict without `missing_evidence`, a JSON list,
an unknown verdict, a claim-free question, and a 30-call transcript). Every
command, output and reply is synthetic. `cases.jsonl` holds what the gate did:
`{"id", "stdout", "exit", "prompt"}`, `prompt` being the judge prompt it sent
or null when it asked none. The recording environment (a fresh HOME, no
Ollama, no `claude` on PATH, a fake `claude` for the judge cases) is described
in the tool's docstring.

## Outbound surface corpus (`claude_code/outbound_surface/`)

Recorded 2026-12-21 with CPython 3.9.6 from `guards/outbound_surface.py` at
`governance--v0.5.0` (the file is unchanged on governance main `b2ec00f`), by
`tools/outbound_surface_golden.py record --module <checkout>/guards/outbound_surface.py`.
The module is a classification library with no hook of its own, so the corpus
records its answers rather than hook output. `payloads.jsonl` holds 82 cases: the
`surface` case (every category's patterns, both tiers, the Artifact read actions and
the Bash egress pattern, so any edit to the definition shows); 79 `call` cases (each
category's tools and their read-only neighbours, the read-verb lookahead, the anchoring,
Artifact actions, Bash commands at and away from a command position, and inputs that
are missing, null, a list or text, one of which makes the module raise); and two `cli`
cases, the module's manual-inspection table. Every tool name is synthetic or taken from
the module's own patterns.

## Session collision corpus (`claude_code/session_collision_guard/`)

Recorded 2026-12-21 with CPython 3.9.6 from `guards/session_collision_guard.py` at
governance main `b2ec00f`, and updated 2026-12-29 to governance 0.6.0,
`bd47bdfe8ebb6fd0897208da094e4b169addd88f`, where the guard also records the session's
own finished writes and names a shell command as a possible writer. Recorded by
`tools/session_collision_golden.py record --guard <checkout>/guards/session_collision_guard.py`.
The guard keeps state between calls, so each of the 51 cases is a sequence of hook
calls (128 in all) in a fresh sandbox, and after every call the stdout, the stderr
(empty on every step), the exit code and every directory, link and file in the sandbox
are recorded. The cases cover shadow and enforce mode,
stale reads (content, mtime only, size only, either side of the 1 ms mtime threshold),
concurrent writers (inside, outside and exactly at the window edge; the window and
enforce settings' accepted and rejected values), the six-hour read expiry, per-session
reads, Edit, MultiEdit and NotebookEdit, other tools and events, unsafe, long and
missing session ids, the default state directory under `$HOME`, a state path that is a
file, corrupt read and write state, and the 4000-line trim. Time is fixed per call
and file times are set, so every byte is reproducible (see the tool's docstring).

## Install-gate corpus (`claude_code/install_gate_guard/`)

Recorded 2026-12-21 with CPython 3.9.6 (Darwin arm64) from the same tag
(`guards/install_gate_guard.py`, sha256 `63cb1d6eee1412a1...d15d14`), by:

```
python tools/install_gate_fixture.py record --guards-dir <governance checkout at the tag>/guards \
    --in payloads.jsonl --out cases.jsonl --python /usr/bin/python3
```

`payloads.jsonl` holds 695 cases: every command the guard's own tests
parametrize (`tests/test_install_gate.py`, 505 distinct commands, each in the
standard fixture with no approver; `tool_use_id` `gov <test> <n>`), and 190
W8-5 cases: the exact pip form passing (locked, allow-listed, normalised name,
the canonical-name redirect) and refused for every registry answer the guard
reads (a typosquat, an unknown package or version, one day and three days old,
yanked, dated in the future, no date, an old release with a second file
uploaded yesterday, HTTP 500, another name or version, a redirect elsewhere or
twice, not JSON, a JSON list, no files); pinned and
unpinned forms and near misses; 52 other manager forms (npm, npx, uv, pipx,
poetry, pdm, pipenv, conda, yarn, pnpm, bun, deno, gem, cargo, go, apt, brew,
composer, cpanm, luarocks, venv, ensurepip, setup.py, wrappers, `bash -c`, a
pipe into a shell, computed program names); ordinary commands; every refusal
of the policy directory and its files (absent, modes, a symlink, a missing
file, bad lines, every config key, a root tier this user owns); the approver
round trip (filed, pending, approved, approved and retried from another
directory or session, a string session retried as a number and back, denied,
a decision on other bytes, a decision file others can read, with a second link
or behind a symbolic link, a rewritten request, a stretched expiry, a decision by the
requesting account, expired, no decisions directory, a refused config,
too long, unshowable characters, a credential, a long or unshowable directory
or session); and malformed input (stdin that is not JSON or not an object, a
BOM, a `tool_input` or `command` of the wrong type, no `tool_name`, another
tool, an unclosed quote, NUL, a 20 KB command, 500-deep nesting).

Each case runs in `tools/install_gate_fixture.py`'s world: the guard tests'
fixture registry on 127.0.0.1 (no other name resolves), a user-tier policy
directory under a temporary `HOME`, the instant `2027-01-15T08:00:00Z`, and,
where a case asks for one, the tag's `guards/web_approval.py` with the
requester declared another uid and request ids from a counter. The guard is
loaded and patched exactly as its tests patch it (`ROOT_POLICY_DIRS`,
`_approver_config`, the approver's `_ids`), plus the clock, and run as its
`__main__` block runs it. `cases.jsonl` holds `{"payload", "stdout", "exit",
"side_files"}`, and `"prime": {"stdout", "exit"}` for a two-run approver case
(the run that filed the request); `side_files` is everything under the
fixture directory after the run (the log, the approval requests, the audit
record, the decision the fixture wrote, the policy directories): mode, and
text (hex when not UTF-8), link target or file type, with `<FIXTURE>`,
`<REGISTRY>` and `<UID>` in place of the temporary directory, the registry's
address and the account's uid. Recorded and replayed as an account other than
root: run as root, a root-tier case's directory would be root-owned (the
fixture refuses it, and `test_golden_parity` skips the replay).

`web_approval.py` in that directory is the tag's file, byte for byte (sha256
`611452ff34d3a6ec...075424`): the approver the corpus was recorded with,
used by the replay when no governance checkout is given (as in CI). It is a
fixture, not part of the package.

## Tokens and placeholders

Payload commands keep their tokens; `tools/record_golden.py` replaces them
before each run: `{SELF_PID}` (the guard), `{PARENT_PID}` (the recorder, the
guard's parent), `{FOREIGN_PID}` (`999999`) and `{PARENT_NAME}` (the basename
of the recorder's argv[0], standing in for the `{name}` of the governance
tests).

The recorded stdout is scrubbed (`record_golden.scrub`) so it holds no machine
paths, pids or process names: `<REDACTOR>`, `<PYTHON>`, `<ANCESTRY>` and
`{PARENT_NAME}`. A pid the guard names keeps its identity: it becomes
`{PARENT_PID}`, `{SELF_PID}` or `{FOREIGN_PID}`, and the command it quotes for
that pid `{PARENT_COMMAND}`, `{SELF_COMMAND}` or `{PARENT_ARGV0}`, only when
they are that case's own values. A replay scrubs its live output the same way
before comparing.

The corpus was re-recorded on 2026-12-15 for these identity placeholders, from
a detached process (no `claude` ancestor) with CPython 3.9.6. `secret_output_guard`
came out byte-identical; `self_kill_guard` differs only where the placeholders
replaced the former `<PID>`, `<COMMAND>` and `<ARGV0>`.

The W8-4 deep-nesting case was added afterwards (2026-12-15): recorded alone
with the same command and CPython 3.9.6, and appended to both files. It was
not recorded from a detached process; its deny names `$PPID` and the
scrubbed ancestry only, and the detached replay reports it identical.

## Recording environment

The recorder ran with no `claude` process in its ancestry, as on a CI runner.
`pkill -f claude` therefore records a pass. Under a Claude Code session, the
guard denies it, because the session's own `claude` process is an ancestor.

## Latency baseline and the budget gap

`bench/baseline.json` (written by `tools/bench_hooks.py`, 2026-12-15, Apple
M4 Max, 16 cores) times the old guard against the core hook, one subprocess
per hook invocation: 20 discarded warm-up runs, then 5 rounds of 200 runs,
the three entries below alternating. Figures are medians across rounds; the
brackets are the min..max round p95.

No policy is ported yet, so the core figures are the hook's own overhead.
There are two of them:

- **Full path** (`core_full_path`), the one the budget uses. A registered
  no-op policy that allows everything, so each call pays the stdin read, the
  JSON parse, `to_core_event`, the lazy `contextlib`/`io` imports, the stdout
  guard, `evaluate` and `render`: everything but a guard's own work. (Since
  these figures were recorded the hook imports `io` at the top and no longer
  imports `contextlib` at all; see `tests/test_import_cost.py`.)
- **Lookup only** (`core_lookup_only`), kept for comparison. An unregistered
  policy name, so the hook exits at the policy lookup before reading stdin.
  Commit `cbdce40` reported only this figure, and from it claimed 2.29 ms
  and 2.05 ms of headroom. That was overstated.

The hook's import path was cut before these figures: no `dataclasses` or
`typing`, and `subprocess`, `contextlib` and `io` imported only by the calls
that need them. `tests/test_import_cost.py` guards that. Each guard's
`before_import_cut` keeps the earlier (lookup-only) figures.

| Guard | Python | Old p50 / p95 ms | Core full path p50 / p95 ms | Core lookup only p50 / p95 ms | Lookup only, before the cut |
|---|---|---|---|---|---|
| `self_kill_guard` | 3.9.6 | 94.09 / 105.57 [103.90..109.90] | 57.53 / 63.37 [62.94..64.09] | 56.24 / 61.75 | 91.28 / 98.24 |
| `self_kill_guard` | 3.14.7 | 57.44 / 65.99 [63.26..68.11] | 23.79 / 26.11 [25.62..26.23] | 22.37 / 24.49 | 32.08 / 35.42 |
| `secret_output_guard` | 3.9.6 | 53.76 / 60.16 [57.93..65.83] | 58.94 / 65.82 [63.11..70.06] | 57.42 / 63.86 | 98.68 / 105.71 |
| `secret_output_guard` | 3.14.7 | 21.14 / 23.27 [23.07..24.39] | 22.91 / 25.38 [24.89..26.73] | 21.61 / 24.05 | 32.55 / 36.17 |

**Budget gap and headroom.** The budget is new p95 ≤ 1.10 × old p95, per
guard, enforced from H5. Headroom (`headroom_ms`) is that budget minus the
full-path core p95: what is left at p95 for a ported policy's own work.

- `self_kill_guard`: 52.76 ms (3.9.6) and 46.48 ms (3.14.7). No concern.
- `secret_output_guard`: **0.36 ms** on 3.9.6 (65.82 against
  1.10 × 60.16 = 66.18) and **0.22 ms** on 3.14.7 (25.38 against
  1.10 × 23.27 = 25.60). The independent review of `cbdce40` measured the same
  full path in its own run at about 1.05 ms and 0.94 ms. The no-op hook alone
  is within the budget, so `budget_gap` is null, but only just.

**What this means for H5.** On this machine, the ported `secret_output`
policy's own work, everything it does beyond the no-op policy, must fit in
well under 1 ms at p95, about 0.2 to 1 ms depending on the run. Otherwise
the port misses the budget. The figures above are interpreter start-up plus
imports, so there is little left to cut inside the hook. The design has a
possible escape hatch: §5.6's opt-in daemon mode, in which an adapter calls
a core that is already running. This is an inference, not something §5.6
states: §5.6 introduces daemon mode for multi-worker servers, not for
latency, and a hook client would still pay its own start-up. Whether H5
takes that route, tightens the policy, or revisits the budget is not decided
here.

**Load handling.** The bench records `os.getloadavg()` at the start and end
of every round, and the core count (`load` in each row). When any 1-minute
load is above half the core count (8.0 here), it warns and marks the row and
the guard `"loaded": true`. The committed run was not loaded. Its 1-minute
load at the round boundaries ranged from 3.09 to 6.11 (5.18 to 6.11 during
the `secret_output_guard` 3.9.6 rounds).

Earlier runs on this machine that same day were discarded for load before
this rule existed. They are disclosed here:

- First run after the import cut: 1-minute load 12.88 (5 and 15 minutes:
  10.96 and 7.75) when it ended. Round p95 spreads reached 67.04..633.44 ms
  (`self_kill_guard` 3.14.7, old).
- Second run: load 7.12 / 7.74 / 7.50 when it ended. The `self_kill_guard`
  3.9.6 old p95 was 279.67 ms [229.13..428.34], which would have set a far
  too lax budget.
- The run committed in `cbdce40` (load 6.33 at start, 6.13 at end) was not
  discarded, but it is superseded by this one, which adds the full path.

Start-of-run loads for the two discarded runs were not recorded.

`core_imports` (CPython 3.9.6, `-X importtime`, median of 7 runs, cumulative
ms, nested, the first importer pays for shared dependencies, lookup-only
path), before the cut: `bulletproof_core.adapters.claude_code` 24.9, of which
`bulletproof_core.events` 23.3 → `dataclasses` 19.0 → `inspect` 16.9;
`subprocess` 11.7; `json` 12.5; `contextlib` 11.1; `typing` 4.9.

After the cut (`secret_output_guard` row): `bulletproof_core.adapters.claude_code`
5.1, with `dataclasses`, `inspect`, `subprocess`, `contextlib` and `typing`
not imported. `json` now shows 21.5, because it is the first importer of
`re`, `collections` and `functools`, which `contextlib` paid for before.

On 3.14.7: claude_code 6.2, dataclasses 3.5, subprocess 3.4 and typing 1.1
before the cut; claude_code 1.2 and json 1.1 after.
