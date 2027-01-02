# The project file

People on one project can each use their own tool: Claude Code, Codex, LangGraph, the OpenAI
Agents SDK. The project file says what the team expects of all of them. Every adapter
compares itself with it and reports what differs. It is a report only: no decision changes.

No file, no change: an adapter then answers as before and reports nothing.

## The file

`bulletproof-project.json`, at the root of the repository, committed like any other file:

```json
{
  "core_version": "0.1.1",
  "format": "bulletproof-project/v1",
  "plan": {
    "path": "docs/plan.md",
    "sha256": "<64 hex digits>"
  },
  "rules": {
    "policies": ["destructive_action_guard", "session_collision_guard"],
    "settings": {"SESSION_COLLISION_ENFORCE": "1"}
  }
}
```

- **`core_version`**: the version of bulletproof-core everybody runs. Compared as text.
- **`rules.policies`**: the policies everybody runs. A person may run more.
- **`rules.settings`**: `CLAUDE_DATA_CLASSIFICATION_GATE`, `SESSION_COLLISION_ENFORCE` and
  `SESSION_COLLISION_WINDOW_S`, the ones that change what a policy does for a team. Two
  spellings of one meaning are equal, and a setting that is not set has its default, here and
  in the file. Keep paths and secrets out; the core compares no other setting.
- **`plan`** (optional): where the plan is, and its SHA-256. The plan itself stays in its file.

The schema is `schemas/project-file.v1.schema.json`. The root is the nearest directory at or
above the working directory that holds `.git`, else the working directory.

## Write it, check it

Run these in the repository:

```
python -m bulletproof_core.project_file write --plan docs/plan.md
python -m bulletproof_core.project_file check
```

`docs/plan.md` stands for your own plan file; leave `--plan` out when you have none.

`write` takes the policies from your Claude Code and Codex hook settings, and the settings
from your environment: what each means, so the default for one that is not set. Name them
yourself with `--policy NAME` and `--setting NAME=VALUE`, both repeatable. When the file is
there already, `write` updates the version and the plan's digest and keeps the rest, except
what you name.

`check` prints what differs for each hook set-up it finds. A set-up with hooks but no policy
of this core gets a line that says it was not compared. `check` exits 1 when something
differs, and 2 when it cannot compare. For a set-up in code, name its policies with
`--policy`. Settings are compared with the environment `check` runs in.

## What an adapter reports

One message, for example:

```
Bulletproof: this set-up (codex_hook) does not match bulletproof-project.json: core version 0.1.0 here, 0.2.0 in the project file; policies not in use here: credential_write_guard. No decision changes.
```

| Adapter | Where | How often |
|---|---|---|
| Claude Code and Codex hooks | A warning to the person (`systemMessage`), on an allowed call that has nothing else to say. A deny keeps its exact answer, and the report waits. | Each difference once in 12 hours for each adapter and repository |
| LangGraph, OpenAI Agents SDK | A line on stderr when the middleware is built or `protect` is called. The repository is the one of the working directory. | Once per process |
| MCP proxy | A line on stderr when it starts. The repository is the one of the directory the client starts it in. | At each start |

A hook remembers a report as an empty file under `~/.cache/bulletproof-core/project-file/`.
When it cannot write there, it repeats the report.

A hook process runs one policy, so it looks for the others in the hook settings:
`settings.json` and `settings.local.json` for Claude Code, `hooks.json` for Codex, yours and
the repository's. When its own policy is not named there, a plugin or a launcher armed it,
and it does not report missing policies.

## Trust

The file comes from the repository, so anybody who can change the repository can change it.

- It leads to a report and to nothing else. No policy sees it. It cannot name a file to
  write, a command to run or a place outside the repository to read.
- At most 64 KiB of it is read, and 1 MiB of the plan. Neither may be a link, or sit behind
  one, or be anything but a plain file.
- The report quotes no text from it except the version, which must look like one. Names this
  core does not know are counted, not shown.
- A file that is broken, too large or in another format gives one report that says so.

A person who can edit the file can also make it agree with a weaker set-up. Review changes to
it as you review code.

## Cost

Measured with the Claude Code hook on one busy laptop, 150 runs each, median: 0.3 ms more per
call without a file, about 4 ms more with one, on a call that takes 70 ms (Python 3.9) or
28 ms (Python 3.12).

## Limits

- Every build before 0.1.0 has the version `0.1.0.dev0`, so two of them look equal.
- A hook that is named in the settings counts as in use, whether or not the tool runs it.
- The LangGraph and OpenAI Agents SDK adapters compare the settings in `env=`. The MCP proxy gives
  policies no settings, so a setting the project turns on is reported there, and so is a policy
  it does not run, `done_check` included, which it cannot run. A client that starts the proxy
  outside the repository gets no report. With a daemon the settings are the daemon's: they are not
  compared, and neither is the daemon's version.
- `BULLETPROOF_PERSON`, tool category maps and other options in code are not compared.
- A system without `O_NOFOLLOW` (Windows) gets no report, and `write` and `check` refuse there.
- Two hooks that run at the same moment can both show a warning whose 12 hours are over.
- Nobody but the person at the terminal, or the reader of stderr, sees a report. It is not
  sent anywhere and not written to an audit chain.
