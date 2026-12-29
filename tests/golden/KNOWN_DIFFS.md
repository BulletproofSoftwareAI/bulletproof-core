# Known differences

Claude Code parity means byte-identical stdout and the same exit code for
every golden case. The cases below are the only allowed exceptions.
`tools/replay.py` reads the table: a case listed here with a reason may
differ from its recording only by the new path passing silently (empty
stdout, exit 0). Any other difference is still a mismatch.

Each listed case is one where the governance guard crashed: a non-zero exit
and empty stdout (`tests/test_golden_parity.py` checks this). A case id is the
payload's `tool_use_id` when no other case in its guard's corpus shares it;
cases that share one are numbered `<tool_use_id>#1`, `#2`, ... in corpus order
(`replay.case_ids`). `tools/replay.py` exits 2 when this table lists a case id
that is not in the corpus.

| Guard | Case id | Reason |
|---|---|---|
| `self_kill_guard` | `review-focus-3: list command` | The guard calls `re.search` on a list `command` and exits 1 with a TypeError traceback. The core fails open: exit 0, no output. Claude Code treats both as a non-blocking error or pass, so the call proceeds either way; only the exit code and the stderr traceback differ. |
| `self_kill_guard` | `review-focus-3: number command` | The guard calls `re.search` on a number `command` and exits 1 with a TypeError traceback. The core fails open: exit 0, no output. The call proceeds either way; only the exit code and the stderr traceback differ. |

## Controlled, not listed

- **Two sentences of the `credential_write_guard` refusal.** The guard recommends one
  particular secret vault and describes one particular memory store; the core names no
  product. `tools/replay.py` (`REWORDED`) replaces exactly these two sentences in the
  recorded text before it compares; the rest must match byte for byte.

- **The `Matched risk pattern` line for a file name that only the guard's
  operator-specific pattern named** (`secret_output_guard`). The guard had a risk
  pattern listing three operator file names followed by `.env` and more word characters;
  the core replaces it with `ENV_FILE_NAME`. That wraps a name that begins with `.env`
  (`.envrc`), and a name with one of these endings: `rc`, `old`, `bak`, `backup`,
  `copy`, `orig`, `save`, `prod`, `production`, `dev`, `development`, `local`, `stage`,
  `staging`, `test`, `secret`, `secrets`, `live` or a number (`app.env_old`,
  `app.env2`), or one the shell fills in (`app.env_*`). An env file with another ending
  is shown, for example `app.env_mycompany`, and so is a listed ending that is quoted or
  in brackets (`app.env_'old'`, `app.env_[0-9]*`), as with the guard. A name in code
  such as `os.environ` or `self.env_name` is left alone; one that looks like a file
  (`self.env_test`, `from .env_utils import`) is wrapped, which the guard did not do.
  The same rule holds for the guard's operator-specific names: with an unlisted, quoted
  or bracketed ending they are now shown, which the guard masked. Otherwise the decision
  for them is the same. Where it is a deny (a command that cannot be wrapped: a
  background job or `nohup`), the `Matched risk pattern` line names this pattern, or a
  later pattern of the list that the command also matches (it is last, so that every
  other command keeps the guard's report), instead of the guard's pattern. Not in the
  corpus, which holds no operator file names.

- **Hook input that is not a hook payload** (a JSON array or number at the
  top level, or an object the adapter cannot translate, such as a list
  `tool_name`). A guard that calls `.get()` on it crashes with exit 1 and
  empty stdout; the core hook writes one note to stderr and exits 0 with
  empty stdout (`claude_code_hook.py`). Claude Code never sends such input,
  and it treats exit 1 and exit 0 with no output alike: the call goes on to
  its own permission flow. The same holds for a field of the wrong type in a
  payload that does translate, such as a Bash `command` that is an object:
  the guard crashes with exit 1, and the core hook, catching the policy's
  error, exits 0 with empty stdout. Not in the corpus, because no real
  payload has this shape.

- **A non-empty `tool_input` that is not an object** (`destructive_action_guard`;
  a list, a string, a number). The guard reads `payload.get("tool_input") or {}`
  and still refuses a destructive MCP name on it, quoting the value in its
  `Args:` line; the adapter refuses to translate it (a `CoreEvent` tool input is
  an object), so the core hook passes the call, as for any other untranslatable
  payload above. Claude Code always sends an object, so the case is not in the
  corpus. A missing, null or otherwise empty `tool_input` is read as `{}`, as
  the guard reads it, and the corpus pins those forms.

- **Nesting depth before CPython 3.12** (`destructive_action_guard`). The
  cutoff depends on the interpreter. Measured on CPython 3.9.6, 3.10.19 and
  3.11.16, the plugin-armed guard decodes a `tool_input` nested at most 985
  levels deep (`plugin_guard.py`'s `runpy` frames come first) and passes
  anything deeper; the core hook decodes up to 991 and decides those six extra
  levels, which can only refuse more. On CPython 3.12.14, 3.13.11 and 3.14.7
  both decode more than 5,000 levels. `tests/test_destructive_action_guard.py`
  pins that the core hook decides at 985.

- **Hook input that is not valid UTF-8** (`destructive_action_guard`). The
  plugin runs its guards as `python -I -X utf8`, so the guard decodes stray
  bytes with `surrogateescape` and still decides (for example, it refuses a
  destructive MCP name whose arguments hold a `0xff` byte). The core hook
  decodes stdin strictly, writes one note to stderr and passes the call, as
  for any input it cannot parse. Claude Code serialises the payload with
  `JSON.stringify` and writes it as UTF-8, so its input is always valid UTF-8;
  the case is not in the corpus.

- **The unattended-child review record** (`destructive_action_guard`). Inside
  the session-remember child (`CLAUDE_REMEMBER_CHILD` set), the guard appends
  each `memory_forget` delete its carve-out allows to
  `~/.claude/state/memory-forget-review.jsonl`; the carve-out relies on that
  after-the-fact audit. The core policy decides the same (the call is
  allowed) and writes nothing: it reads no environment and writes no file.
  `curation_audit_record` returns the record's fields for exactly the calls
  the guard records, and a host that runs such an unattended child writes the
  record itself (the guard adds a UTC timestamp and the session id from
  `CLAUDE_REMEMBER_PARENT_SESSION`, else `CLAUDE_SESSION_ID`); without that,
  the audit is gone. The corpus was recorded with
  `CLAUDE_REMEMBER_CHILD` unset, where the guard writes nothing either.

- **The guards.json switch-file refusal** (`destructive_action_guard`). It is
  not the guard's decision: governance's launcher, `guards/plugin_guard.py`,
  refuses a tool call that would write a `guards.json` before it runs the
  guard, and the guard itself passes such a call. The corpus is recorded and
  the baseline replayed through `tools/plugin_armed.py`, which makes the
  launcher's own call to the guard without that refusal, so it pins the
  guard's decision: its 19 switch-file cases (from
  `tests/test_guards_armed_on_install.py`) are all silent passes, on the guard
  and on the core alike. Run through the full `plugin_guard.py`, 13 of them
  (the writes) are refused instead. The refusal protects the plugin's own
  off-switch file, so it stays with the plugin: a host that arms this policy in
  place of the plugin's guard keeps that launcher, or its own equivalent, in
  front of it.

- **A `claude` ancestor** (`pkill -f claude`). The corpus was recorded with no
  `claude` process in the guard's ancestry, so the case records a pass. The
  replay runs every case from a detached runner whose ancestry is only itself
  and init (or a subreaper), so the case passes again under Claude Code too.
  The replay refuses to compare if the runner still has a `claude` ancestor.
- **Machine text** (the ancestry line, the redactor and interpreter paths,
  the parent process name). Both sides are normalised with
  `record_golden.scrub`, the recorder's own function. A pid the guard names,
  and the command it quotes for it, become `{PARENT_PID}`, `{SELF_PID}` or
  `{FOREIGN_PID}` and `{PARENT_COMMAND}`, `{SELF_COMMAND}` or
  `{PARENT_ARGV0}` only when they are that case's own values. Any other pid
  or command stays as written, so a deny naming the wrong process is a
  mismatch.

## Policy engine (`claude_code/policy_engine/`)

Replayed by `tools/policy_engine_golden.py`, not by `tools/replay.py`, because the
baseline is a hook with audit rows and side files, not a guard. Nothing is listed: the
hook's stdout, stderr, exit code, audit rows and every file it leaves must match with the
core deciding, and so must the hook's audit-bus calls (`calls`: `emit` or
`emit_nowait`, event type and outcome, in call order). Both sides are normalised alike
(the tool's docstring): sandbox and checkout paths, UUIDs (numbered per case, so an id
shared by an audit row and the pending-gate record must still be shared), ISO times, a
traceback's frames (its exception line is kept), the trust broker's random delegation
token and the hash of the manifest it derives (it covers a time), the YAML parser's
wording of a parse error (PyYAML on one interpreter, governance's subset parser on
another), CPython 3.13's rewording of "argument of type ... is not iterable", and the
place of a `tool_invoked` row in the audit store, which the audit bus writes from a
background queue (`calls` keeps the order the hook asked for).

Controlled, not listed:

- **The policy through the core's own hook** (`claude_code_hook.py policy_engine`).
  The registered built-in has no host configuration, so it applies the strict
  defaults (no tool tiers, nothing permitted) and denies every tool, rendered as the
  core renders a deny (`hookSpecificOutput`), not governance's `{"decision": "block"}`
  and `{}`. Governance's hook keeps its own output format; the corpus pins that.
- **A root-owned policy directory that passes the ownership rules.** The sandbox
  cannot create one (every parent must be root-owned and not world-writable), so the
  corpus has only refused directories. `GOVERNANCE_HUMAN_GATE_MODE=audit` being
  ignored in policy mode on a human gate is pinned by `tests/test_policy_engine.py`,
  for the core (`AnswerTest`) and for the launcher's wiring (`LauncherWiringTest`).

## Approval gate (`claude_code/approval_gate/`)

The approval gate corpus is replayed by `tools/approval_gate_golden.py`, not by
`tools/replay.py`. Each case runs in its own sandbox (umask 022), and after every
call the tool compares the hook's stdout, its exit code and every entry in the
sandbox: files with their content and permission bits, links with their targets,
and directories.

No case is listed in the table above. Stdout and exit code match byte for byte,
and so does every state file the decision writes (the observation log).

Two paths are left out of the comparison, because governance components that
stay in the plugin write them on every call, whatever the decision:

- **`<ROOT>/home/.claude/governance/`**: the governance audit chain
  (`approval_gate_hook._record_verdict`). It holds an SQLite database, its
  journal files, default policy files and a manifest. Audit is a plugin side
  channel. A governance launcher that dispatches the decision to the core
  writes it as before.
- **`<ROOT>/home/.claude/state/approval-pending/`**: the Telegram approver's
  request de-duplication directory. `telegram_approval.ensure_requested` creates
  it before it finds that no channel is configured. The approval channels are
  plugin I/O, and the core's built-in policy has no channel.

The directories that hold those two paths are left out as well (`home`,
`home/.claude`, `home/.claude/state`), because whether they exist depends on
those writes. The files inside them are still compared.

The exclusion is one-sided in effect. Replaying the core, the tool checks after
every call that the two paths are exactly as the fixture set them up, so a core
that wrote there would mismatch.

Controlled, not listed:

- **The approval channel.** The core's built-in policy has none, so it answers as
  governance does when no channel is configured: an enforce-tier send, or any
  send in a gated skill, is refused with `NO APPROVAL CHANNEL REACHED`. The
  `Gate check` line is always governance's line for a missing Telegram config at
  its user path (`GOVERNANCE_APPROVAL_BOT_ENV`, else
  `<state_dir>/governance-approval-bot.env`).
  - Where governance finds a config there that it refuses (wrong owner or mode,
    no approver id), it prints that reason instead. The core does not read the
    file, so its line differs, and both deny.
  - An install with a working channel, including a root-owned hardened-mode
    config under `/usr/local/governance-lib`, is decided by that channel in the
    plugin. The corpus records none, and the recorder refuses to run where a
    hardened-mode config exists.
- **A host channel's answers** are checked before use, which governance's in-tree
  channels did not need:
  - An interactive answer is used only when it is a dict with `decision` exactly
    `allow` or `deny` and a string `reason`. Anything else fails closed.
  - A `check` answer approves only when it is a 3-tuple with a string `why` whose
    `approved` and `configured` are both exactly `True`.
  - An exception a host channel raises is reported by its type only, never by its
    message, which could hold a URL with a token.
  - A send whose files could not all be read in full is refused before a host
    channel is asked, because no approval can bind to their bytes.

  Stricter; unit-tested; the built-in policy is unaffected.
- **A pending request with no working channel.** Governance's Telegram approver
  reports "asked" when a de-duplication marker for the same hash exists under
  `approval-pending/`, before it reads its config. The core's built-in channel
  never asks, so its deny says no channel was reached. Both deny; only the retry
  guidance differs. Not in the corpus: the marker directory is plugin-only.
- **Failures once a call is known to be outbound.** If the evaluation thread
  cannot start, or ends with `SystemExit`, governance falls back to its name-only
  test or exits with that status, so an outbound `Bash` command, for example,
  passes. The core denies (`APPROVAL GATE CRASHED`). Stricter; unit-tested.
- **A decision module that cannot be imported.** As in governance, the
  self-protection checks still run and an outbound-looking name is denied
  (`APPROVAL GATE UNAVAILABLE`). The text names `approval_gate_lib.py` where
  governance names its library. An import that ends in
  `SystemExit` would end governance's hook non-zero. Its launcher then denies by its
  own broader name test (`Artifact`, `WebFetch`, `WebSearch`, any `mcp__`, as a
  `"tool_name"` key at any depth of the input), and the core applies that test
  itself (`launcher_denies`). Apart from the deny text, there are three
  differences. On a failed import the policy sees the event, so the core walks
  `tool_input` but not the payload's other fields (in Claude Code those are
  strings), and not a non-object `tool_input`, which reaches the policy as `{}`.
  For a failure around the evaluation, the hook passes the payload as it was read. A
  JSON object with duplicate keys keeps its last value, where the regex sees each
  one; Claude Code does not send them. Past 100,000 values the core denies. A `SystemExit(0)` ends
  governance's hook with success and no output, so everything passes there. The core
  treats it like any other exit and denies. That is stricter. Unit-tested.
- **The policy module itself cannot be loaded.** The hook does what the governance
  launcher does when its own hook exits non-zero: it captures the input before the
  import and blocks the call when that matches the launcher's pattern, else
  passes. This holds for any failure, `SystemExit` included, so a hook registered
  without the launcher fails closed too. As in bash, NUL bytes are dropped from
  the input, here and when the policy loads. A byte that is not UTF-8 is kept
  (surrogateescape), as the governance hook's stdin keeps it in the C locale; in a
  UTF-8 locale governance would pass such input, so the core is stricter there.
  These things differ:
  - The block is stderr with exit 2 rather than a JSON deny on stdout. Nothing
    the failed import leaves on stdout can spoil it (the launcher discards that
    output).
  - An import that ends in `SystemExit(0)` passes in governance (its hook exits
    0) and is blocked here, which is stricter.
  - The pattern's `[[:space:]]` is the C locale's, and bash in another locale may
    count more characters as spaces. That differs only on input that is not
    JSON.
  - If stdout cannot be put back after the policy loaded, the policy still
    decides: a deny goes to stderr with exit 2, and anything else passes without
    output (a notice is then not shown).

  A launcher in front of the core hook must pass an exit 2 through as a block. The
  governance launcher re-decides every non-zero exit by the tool's name, which
  would pass a blocked non-outbound call. Unit-tested.
- **A failure around the evaluation** (translating the event, building the
  context, rendering). Governance's last-resort handler denies an outbound-looking
  name. A failure that is not an `Exception` would end its hook non-zero, and the
  launcher test above applies. The core asks `ApprovalGate.error_verdict` for the same
  verdict. A deny the policy had already decided is kept, and when a deny cannot be
  rendered or written, the hook writes the reason to stderr and exits 2. Exit 2 blocks
  the call where governance's launcher would deny. Unit-tested.
- **No home directory.** Governance cannot import its library without one. The
  core decides the same way: an outbound-looking name is denied
  (`APPROVAL GATE UNAVAILABLE`, naming the core module), and self-protection
  resolves the store from `os.path.expanduser("~")`, as governance's hook does. A
  host `state_dir` does not change this. "No home" is what `Path.home()` decides on the
  running interpreter: 3.9 accepts any `HOME`, 3.10 to 3.13 refuse one starting with
  `~`, and 3.14 and later refuse `~` itself. A test pins this against `Path.home()`.
  There is one
  difference. A call that governance passes because its name does not look outbound
  is still decided by the core. A step that needs the default state root then fails
  closed (`APPROVAL GATE FAILED CLOSED`, no home directory). This is stricter, and
  it is unit-tested.
- **Settings from the host.** `ApprovalGate(settings=...)` reads the gate's
  settings from a mapping the host gives instead of the environment. The built-in
  policy reads the environment, as governance does.
- **The self-protection patterns are evaluated in linear time.** Governance's
  `_APPROVE_CMD_RE`, `_WRITE_INDICATOR_RE` and `_DISCARD_REDIRECT_RE` backtrack
  quadratically on long commands: a few hundred kilobytes take minutes, past the
  hook's timeout. The core matches exactly the same commands with linear matchers.
  A test compares them with the governance patterns on generated commands, and
  runs commands of 400 KB.
- **A NUL in a write target.** `os.path.realpath` resolves it lexically on CPython
  3.9, the recording interpreter, which gives a deny when the target lies in the
  approval store. On 3.14 it raises `ValueError`, which gives a pass. Governance
  and the core both follow the interpreter they run on. No such file can be
  written, so either answer leaves the store unchanged. It is not in the corpus,
  which must replay the same on both interpreters.
- **Monitor.** The self-protection checks for a shell command apply to every
  `ToolCategory.SHELL` tool, so Claude Code's `Monitor` is checked as `Bash` is.
  Governance checks `Bash` only. Stricter; not in the corpus.
  `Parity.test_monitor_is_the_one_stricter_shell` pins both sides: governance's
  pass when a governance checkout is given, and the core's deny.

A `tool_input` that is missing or not an object is in the corpus: the policy sets
`coerce_tool_input`, so the hook reads it as `{}`, as governance does.

## Install gate (`claude_code/install_gate_guard/`)

No case is listed: every one of the corpus's cases must match the guard byte for
byte, in its stdout, its exit code and every file it leaves (the log, the
approval requests, the audit record, the policy directory), and a two-run
approver case in its first run's stdout and exit code too. The guard fails
closed: when its input is not a JSON object, or it raises, it exits 2 (a block)
with nothing on stdout. The core does the same for this policy (`fail_closed`), so those cases compare as
identical, not as crash cases.

A `session_id` that is a number binds an approval to no session, as in the
guard: the hook gives the policy the session exactly as sent when it is a
string, and `""` otherwise (`PolicyContext.session`); the corpus holds both
directions.

Controlled, not listed (none is weaker than the guard):

- **A shell tool that is not `Bash`.** The guard read `tool_name == "Bash"` only;
  the policy reads every shell-category tool (on Claude Code, `Bash` and
  `Monitor`). Registered with the documented matcher `Bash`, it never sees
  `Monitor`. Not in the corpus.
- **Input the guard would have read and the core cannot.** The hook reads its
  input as strict UTF-8 and translates it before the policy runs. For this
  policy, bytes that are not UTF-8, a payload that names a tool and carries a
  command but cannot be translated, a usage error on a hook line that names it,
  and the policy failing to load all block (exit 2); so does an answer that cannot be written, as in the
  guard. The guard took no arguments, read stdin as text in the locale's
  encoding and the command straight from the payload, so it may have decided
  such a call; a guard file that failed to import exited 1, which Claude Code
  does not read as a block. Stricter, never weaker; not in the corpus (its stdin is UTF-8
  JSON).
- **The default log when the governance plugin's own path module is not there.**
  The guard asked `governance.lib.paths` for its data directory and fell back to
  `~/.claude/governance/logs/install-gate.log`; the core host uses that fallback,
  or the path its launcher gives it (`InstallGateHost(default_log=...)`). In the
  corpus the environment holds only `HOME`, so both resolve to the same file.
- **An approver.** The core host has none unless one is given
  (`InstallGateHost(approver=...)`); on its own, every command that needs a person
  is refused, as the guard refused it with no approver configured. The corpus
  replays the approver cases with the guard's own `web_approval.py` given to both.
- **Time and trust re-checked where the guard checked once.** A registry lookup
  is no longer waited for just after the policy's deadline, whatever it is
  waiting on: name resolution, a proxy, the TLS setup, an answer sent a byte at
  a time (the guard bounded each wait only, so such a lookup could outlast its
  budget and the hook's timeout); a TLS setup that uses up the budget ends the
  lookup there; and when no thread can be started for it, or 16 lookups
  are already running in the process (in flight or given up on), the
  registry is not asked; a `PYPI_URL` / `NPM_URL` whose `https` scheme is not
  lower case gets the policy's TLS and `CA_FILE` (the guard's lower-case check
  left it to urllib's stock handler); `CA_FILE`'s owner and mode
  are checked again on the descriptor its certificates are read from (the guard
  checked them by path when it loaded the policy); and an approval that has
  expired by the time the lookups end is not used (the guard compared with the
  time the call began). Each refuses where the guard would have passed (or
  hung), except the upper-case scheme, which is now verified against exactly
  the trust the policy names instead of urllib's default (which reads
  `SSL_CERT_FILE` from the session's environment). Not in the corpus (its
  lookups answer at once, its files stay put, its approvals are minutes from
  expiry, its registry URLs are lower case).

## Done-check (`claude_code/done_check/`)

The done-check corpus is replayed by `tools/done_check_golden.py`, not by
`tools/replay.py`, because each case carries a transcript and a recorded judge
reply. Against validation-gate (`--gate`) nothing may differ. Against the core
(`--core`) two classes of difference are allowed; each is decided per case by
`done_check_golden.compare`, and any other difference is a mismatch:

- **`stop-pass-through`.** When validation-gate lets a stop through it prints
  `{}`; the core's Claude Code hook prints nothing. Claude Code reads both as
  "no decision", so the agent stops either way.
- **`judge-error-hint`.** When the judge cannot answer (an unparseable reply),
  both refuse with the same head line, `COMPLETION-CLAIM GATE could not verify
  this turn's done-claim.`, and fail closed. The fix hint after it differs:
  validation-gate names its own backends and settings (Ollama, the claude CLI,
  `VALIDATION_GATE_*`), which belong to that packaging, not the core.

Both listed differences need the same kind of answer on both sides: a
`judge-error-hint` case must be exactly `{"decision": "block", "reason": ...}`
in both outputs with the same first line of `reason`; the lines after it (the
verifier's error and the fix hint) may differ.

Not listed, and so required to match byte for byte: every evidence refusal,
every judge FAIL refusal, the exit code, and the judge prompt (after replacing
the nonce the judge prompt itself carries, in the prompt and the output alike,
and the run's temporary HOME). The fake judge appends every prompt it is sent,
so an extra judge call is a prompt mismatch.

Outside the corpus, and so not replayed, the core differs from validation-gate
in three places, each no weaker:

- **Unpairable turn.** A turn whose `tool_use` ids cannot be paired (an id that
  is not hashable) is read as a turn with no evidence, so the claim keeps its
  tier. validation-gate judged such a claim as POSSIBLE; the core refuses a
  STRICT one without asking a judge.
- **Excerpt size.** The judge's transcript excerpt is cut from the last
  `EVIDENCE_TAIL_BYTES` of the transcript, not the whole file; it differs only
  when the last 40 lines are longer than that window. The entry the window cuts
  is shown by its raw head and tail (its tail only when it starts more than
  `CUT_ENTRY_SCAN_BYTES` before the window), and earlier entries are left out.
- **Judge parse error text.** A reply that is not a verdict is refused with a
  fixed reason; the parser's message, which can quote the reply, is not shown.

## Outbound surface and session collision (`claude_code/outbound_surface/`, `claude_code/session_collision_guard/`)

Replayed by `tools/outbound_surface_golden.py` and `tools/session_collision_golden.py`.
No difference is listed for either: every answer, output byte and state file must match.

