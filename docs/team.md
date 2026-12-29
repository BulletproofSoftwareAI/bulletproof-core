# The optional team server

Several people, each with their own agent tools, work on one repository. The team server gives
them four things: a sign-in per person, tasks that one person at a time can hold, approvals by a
teammate, and one audit trail of all of it.

It is off unless you start it. It needs Linux or macOS, Python 3.9 or later, and nothing beyond
the standard library. It is separate from the daemon (`docs/daemon.md`). You can run either one
without the other.

## Set up

One person runs the server and is its administrator:

```
python -m bulletproof_core.team_server serve --store ~/bulletproof-team
```

It runs in the foreground and prints `listening on 127.0.0.1:7420`. Run it under your service
manager. `SIGTERM` stops it. People, claims and approvals are still there after a restart.

In a second terminal of the same account, add each person. `--as` names you in the audit trail:

```
python -m bulletproof_core.team_server add --store ~/bulletproof-team ana --as root-admin
```

This prints two tokens, once. The server keeps only their hashes. Hand them to the person over a
channel you trust:

| Token | Who uses it | What it can do |
|---|---|---|
| Work token | The person's tools and agents. `sign-in` stores it, readable by that account only. | Everything except answering requests |
| Approval token | The person, by hand. It is asked for each time and not stored. | List, approve and refuse requests, nothing else |

Keep the approval token where your agents cannot read it, for example in a password manager.

Each person then signs in once. The command asks for the work token and does not show it:

```
python -m bulletproof_core.team sign-in 127.0.0.1:7420
```

### Stop an agent from choosing the server

Without this step, approvals do not hold against an agent that runs as the member's account and can
write the member's files. It can change the sign-in to name a server of its own that approves
everything, and an approval token typed after that goes to that server.

To prevent it, the machine's administrator writes `/etc/bulletproof-team.json` as root:

```json
{"address": "tls:team.example.org:7420", "ca": "/etc/bulletproof-team-ca.pem"}
```

- When the file exists, address and CA come from it alone. The member's own file gives only the
  token, and a sign-in that names another server is refused.
- The file, the CA file and the folders above them must belong to root and not be writable by group
  or others. Otherwise every command is refused. A shared folder with the sticky bit, such as
  `/tmp`, is accepted. The checks look at owner and mode, not at ACLs.
- Use a `tls:` address. With a plain address on this machine, a program of any account can take the
  port while the server is down. A `unix:` address is refused here.
- The agent's account must also not be able to change the installed package and the hook's settings.

`python -m bulletproof_core.team status` shows which of the two cases you are in.

### People on other machines

Without further settings the server listens on this machine only. For any other address it needs
all three options below, or it does not start:

```
python -m bulletproof_core.team_server serve --store ~/bulletproof-team \
    --listen 0.0.0.0:7420 --allow-network --tls-cert cert.pem --tls-key key.pem
python -m bulletproof_core.team sign-in tls:team.example.org:7420 --ca cert.pem
```

- The second line is for each member. `--ca` is needed when the system does not already trust the
  certificate. The name in the address must be a name in the certificate.
- The key file must not be open to all accounts (mode 600 or 640).
- The server takes TLS 1.3. `--allow-tls12` also lets in clients with TLS 1.2, which some system
  Pythons need. No test covers that option yet. A Python without TLS 1.3 cannot run the server on a network address.
- The client sends a token without TLS to this machine only.

On one machine, `--listen unix:/path/team.sock` uses a Unix socket. Its directory is open to one
account only, so it suits several agents of one account and not several accounts.

## An example with three people

`team` stands for `python -m bulletproof_core.team`. Ana adds a task, and Ben takes it:

```
ana$ team add-task "Release 1.4"
added T7
ben$ team claim T7
claimed T7
cleo$ team claim T7
bulletproof-core team: T7 is claimed by ben
```

Ben's agent wants to run the deploy script. `run` runs a command only with an approval:

```
ben$ team run -- ./deploy.sh staging
bulletproof-core team: R10 waits for the approval of a teammate
```

Nothing ran. Ana reads the request and approves it with her approval token:

```
ana$ team requests
R10  ben  waiting
    {"tool": "command", "content_sha256": "5f0c...", "input": {"argv": ["./deploy.sh", "staging"],
     "cwd": "/home/ben/app", "files": [[0, "/home/ben/app/deploy.sh", "91ab..."]], ...}}
ana$ team approve R10
```

Now the same command runs, once. A second run, other arguments, another directory or a changed
`deploy.sh` make a new request. `files` lists what is covered with its contents: the program
(position 0) and each file that an argument names, also as `--option=FILE`, with the position of the
argument. An argument names a file when it leads to one from the working directory. Links are
followed. A pipe, a socket or a file that cannot be read is refused. In `status=queue`, `queue` counts
as a file name too, so a pipe of that name in the folder makes the command be refused. The command gets `/dev/null` as
its standard input. Cleo cannot use Ben's approval, and Ben cannot approve his own request.

```
ben$ team run -- ./deploy.sh staging
bulletproof-core team: R10 was approved by ana
ben$ team done T7
```

`team run --wait 300 -- COMMAND` waits up to 300 seconds for the answer. The exit status is 1 when it
was refused or is not approved yet, and 2 when it was not carried out, for example because the server
cannot be reached. Once the command starts, the exit status is its own, so it can also be 1 or 2. The
line `R10 was approved by ana` says that the approval was used, not that the command started: a script
whose interpreter is missing ends with status 2 after that line. If another client of the same person
uses the approval during the wait, and exactly the same action is approved again, the later approval
is used.

Ben leaves the team:

```
python -m bulletproof_core.team_server remove --store ~/bulletproof-team ben --as root-admin
```

His tokens stop working and his open connections are closed. His tasks are free again. His
requests are dropped, and so are approvals he gave that nobody has used yet.

`team log` shows the newest rows of the audit trail. The administrator checks all of it, also
while the server runs. Sign-ins with a wrong token are in the server's output only:

```
python -m bulletproof_core.team_server verify --store ~/bulletproof-team
ok: 16 rows, last hash 8e1acf01...
```

Other administrator commands: `people`, `new-tokens PERSON` (the old ones stop
working, but approvals already given stay; `remove` drops those), and
`release TASK`, for a task whose holder is away.

## Approvals inside an agent tool

Name the policy `team_approval_gate` where you would name `approval_gate`, for example in the
Claude Code hook. It stops the same outbound sends as `approval_gate` does. A send goes through
when a teammate approved exactly that tool with exactly that input. Until then the agent gets a
refusal that names the request, and can try the same send again later.

- Without the server or a sign-in, these sends are refused. Other tools and other policies go on:
  they do not contact the server.
- The contents of files count only for the input fields `file_path`, `file_paths` and
  `writes[].file_path`. A file named in another field, such as `attachments`, is approved by its
  name. It can change after the approval.
- Do not name it in the daemon. There it refuses every send, because the daemon does not have the
  sign-in of the person who sends.
- It decides only the events that the hook can read. The Claude Code hook lets a call pass when its
  event is malformed and holds no shell command, and the policy does not see it.

In your own Python code, `team.connect()` gives a client, and `client.permit(action)` returns only
when an approval was used up for that action. Every other outcome raises.

## What it does not protect against

- **A program under a member's account.** It can read the stored work token and act as that
  person in everything but approvals. It can also run a command directly instead of through
  `team run`.
- **An approval token in the wrong hands.** Whoever has it approves as that person.
- **The administrator and the server's account.** They can add people who do not exist and approve
  with them, and they can rewrite the audit trail. Its hash chain shows a changed or missing row,
  but it is not signed. Someone who can write the file can redo all hashes, or cut rows off the end.
  Note the last hash elsewhere to notice that.
- **Other accounts on the machine, on a plain loopback address.** While the server is down,
  another account can listen on its port and collect the tokens of those who connect. Use TLS or a
  Unix socket when you share the machine with people you do not trust.
- **An agent that names its own server**, when `/etc/bulletproof-team.json` is not there (see above).
- **Changes the approval does not cover.** `team run` does not bind the files a command finds itself,
  such as those a script loads, or those it looks up in another directory (`tar -C data letter.txt`
  reads `data/letter.txt`). It also does not bind the contents of a directory given as an argument,
  what comes from a device such as `/dev/null` or a terminal, the interpreter in a script's first
  line, or environment variables. It checks the files directly before it uses the approval. A change in the
  moment between that and the start is not noticed.
- **A failure after the approval was used.** It is used up when the server answers. If the
  connection breaks at that moment, another policy refuses the call or the command fails, ask again.
- **Somebody who fills the connections.** Whoever can reach the port can open connections without
  signing in and so keep members out. The server ends an unfinished sign-in after 10 seconds, but
  new ones can follow. Let only the members' machines reach the port. The administrator's commands
  have connections of their own.
- **A careless approver.** Any teammate other than the asker can approve. There are no roles.

The trail names a person by the token that was used. It cannot tell who held the token, so its rows
say `self-declared`, as everywhere (`docs/person.md`). Two agents of one person share that
person's approvals.

Everyone signed in sees every request in full, and task titles stay in the trail for good. Do not
put secrets in commands you ask approval for, or in titles.

## Limits

- An approval or a refusal counts for an hour. A request waits for 24 hours.
- The text of a request is kept in memory only. After a restart, its person has to ask again
  before it can be approved.
- A claim does not run out. The holder or the administrator releases it.
- 64 connections in all, 16 per person. A connection without a request ends after 5 minutes.
- 1000 open tasks, 50 waiting requests per person, 256 KiB per action.
- One server per store. If a row cannot be written, the server stops answering until it is
  started again.
- When nobody reads the output of `serve`, up to 1000 lines wait and further ones are lost. A program
  that calls `TeamServer.serve()` itself has to see to its own error output: a write to it that
  blocks can hold up the server.
- The file `chain.jsonl` in the store grows without a limit and is read in full at a start.
