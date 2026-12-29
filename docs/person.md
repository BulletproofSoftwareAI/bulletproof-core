# The person behind an event

A team can work on one project with a different toolset each. So that a shared record still
says who was behind each step, an event can name a person, and decisions, approvals and the
audit chain carry that name.

## The setting

Set `BULLETPROOF_PERSON` to your id in the environment your agent runs in:

```
export BULLETPROOF_PERSON=alice
```

The Claude Code and Codex hooks read it from the environment the hook process gets. The
LangGraph and OpenAI Agents SDK adapters also take it as an argument, which wins:

```python
BulletproofMiddleware(["self_kill_guard"], person="alice")
protect(agent, ["self_kill_guard"], person="alice")
```

They resolve it once, so one middleware or protected agent stands for one person. For several
people:

- **LangGraph:** build one middleware for each. They can share tools.
- **OpenAI Agents SDK:** build one agent for each, with its own tool objects. The guardrail
  sits on the tool object, so agents that share one, `agent.clone()` included, cannot be
  protected for different people: the second `protect` replaces the first one's guardrail, and
  the first agent's next run stops with `UnprotectedChange`.

An id is 1 to 128 ASCII letters, digits and `. _ : @ -`, starting with a letter or digit.
Choose one per person and keep it: the project knows who `alice` is. An e-mail address works
but is not needed, and a handle is the better choice (see Privacy).

Every adapter asks one function, `person.resolve_person`: the argument first, then the
variable, then nothing. The machine's account, the version-control identity and the event's
own fields are never used, because a shared or service account would name the wrong person.
With no setting the person is unknown. A setting that cannot be used also gives unknown, with
one line on stderr that does not quote it; it never falls through to the next source.

Do not put the variable in a settings file the project shares: it would name one person for
the whole team.

## How far to trust it

| `assurance` | `id` | Meaning |
|---|---|---|
| `unknown` | `null` | Nobody said who it is. |
| `self-declared` | the id | A setting says so. Nothing checked it. |
| `verified` | the id | Reserved for a component that has checked a sign-in. There is none yet. |

A self-declared id shows who works on what in a team that trusts its members. It is not
proof: anyone who can set the variable can write any name. Show the assurance next to the id
wherever you show the id.

The core refuses `verified` from every source: a setting, the variable, a hook payload, an
event read from JSON, and a record put on a chain. `audit.verify` reports a row that claims
it. A sign-in component will have to change that rule together with these. Code running in the same process can
rewrite any object, and this does not defend against that.

The person never changes a verdict. No built-in policy reads it, and a policy you write
should not either while no sign-in is checked.

## Where it goes

- **Events.** `CoreEvent.person`, and `person` in the JSON
  (`schemas/core-event.v1.schema.json`).
- **Decisions.** `Outcome.person`, from `decide`.
- **Audit records.** `audit.decision_record` names the person behind the event.
  `audit.approval_record` names who answered, and `attrs.requested_by` who asked. A record
  always has a person, unknown included.
- **The chain.** `audit.seal` puts a record on a hash chain and `audit.verify` checks it. The
  person is inside the hash, so changing, removing or adding one is detected unless the hashes
  are redone too.
- **What the chain cannot show.** Nothing in it is signed. Whoever can write the file can cut
  rows off the end, or change a row and redo its hash and those of the rows after it. For the
  last row that is one hash, so the name on the newest approval can be swapped for another
  self-declared one and `verify` finds nothing. Keep a copy or a checkpoint where that writer
  cannot reach it.

The hooks and adapters store no records; a host does. The optional daemon (`docs/daemon.md`)
is such a host: it records every decision it makes.

## Why the format stays v1

- `person` is optional. An event without one is written exactly as before, and every event
  written before still validates.
- A later version would make every reader handle two formats to gain one optional field, and
  the format has not been released.
- The schema does not allow unknown fields, and the adapters always write `person`, unknown
  included. So a reader with an older copy of the schema refuses every event from an updated
  adapter, also in a team that never sets a person. Update readers before writers.
- The chain format, bp-chain v1, lets a record carry further fields inside the hash. Rows
  from before verify unchanged, and new rows can follow them on the same chain.

A change that removes a field, makes one required or changes a meaning needs a v2.

## Not covered yet: one server for many people

`decide` and `CoreEvent` take a person per event, but the hooks always use their own process's
environment, over any person already in the event, and the LangGraph and OpenAI Agents SDK
adapters fix one person when they are built. Without the daemon those two adapters also do not
hand their `Outcome` to the host, so it cannot make a `decision_record` from them, and every new
chain is named `core`. All of this can be added without changing the format. The daemon serves
one account and checks no sign-in, so it is not that server.

## Privacy

- **Stored:** the id and its assurance, in every event and audit record the host keeps, the
  daemon's chain included. The core keeps no other copy, sends it nowhere else, and has no list
  of people.
- **Shown:** wherever the host shows those events and records. The core prints the id nowhere:
  not in a verdict, a reason, a refusal or a stderr line.
- **Kept:** a chain cannot forget a row without breaking, so an id on it stays as long as the
  chain does. Use a handle that means something only to the project, and keep the list of
  names outside the chain, where it can be changed or erased.
- There is no display name in the format for the same reason.
- A policy can read the hook's environment, so the variable is visible to the policies you
  install.
