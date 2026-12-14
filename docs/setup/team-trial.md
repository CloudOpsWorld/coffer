# Trying team sharing on one Windows PC

This walkthrough lets you try coffer's team sharing (the first slice: a
team server, a witness, two founders, scopes, shared items, requests,
approvals, revocation, new versions and invites) on one Windows PC. Every
role runs on 127.0.0.1, each person with their own throwaway vault.

**Dummy secrets only.** Team sharing has not had its independent
cryptographic review and penetration test yet. Until it has, no real
credential goes into a team (spec §16, release requirement). Everything
below uses made-up values such as `dummy-db-password-1`.

**One PC simulates the controls, it does not enforce them.** In a real
team, Alice, Bob and Carol are three people on three machines, and two
admins approving a change means two people agreeing. Here you play all of
them, and every Windows Hello prompt is answered by you. Use the trial to
learn the commands and the flow.

What you need: Windows Hello set up for your account (see
[windows.md](windows.md), section 1), Go to build coffer (the same as for
`.\make.ps1 build`), and a clone of this repository. No administrator
rights, no downloads.

## The roles and their terminals

You open one PowerShell window (or Windows Terminal tab) per role. The
helper script prints the lines that start each one. They set `$T` (the
trial folder), put the trial's `coffer.exe` and `coffer-server.exe` first on
`PATH`, and, for a person's terminals, set `COFFER_HOME` to that person's
folder. These settings last only as long as that window is open. Your own
vault and `COFFER_HOME` are never touched.

| Terminal | Runs | `COFFER_HOME` |
|---|---|---|
| SERVER | `coffer-server init`, then `coffer-server serve` (stays running) | none |
| WITNESS | `coffer-server witness init`, then `witness run` (stays running) | none |
| ALICE-AGENT | Alice's `coffer agent` (stays running) | `$T\alice` |
| ALICE | Alice's commands: first founder, team admin | `$T\alice` |
| BOB-AGENT | Bob's `coffer agent` (stays running) | `$T\bob` |
| BOB | Bob's commands: second founder, team admin | `$T\bob` |
| CAROL-AGENT | Carol's `coffer agent` (optional, step 12) | `$T\carol` |
| CAROL | Carol's commands: a member who joins with an invite (optional) | `$T\carol` |

Never run `coffer` in the SERVER or WITNESS terminal: it has no
`COFFER_HOME` there, so it would use your real vault.

Secret codes (the founding code, the founder's answer, the invite) are
written to `$T\handover`, in files only your account can read. That folder
stands in for "hand it over privately".

## What the Windows Hello prompts are for

Every confirmation is a Windows Hello prompt ("Making sure it's you") that
reads `coffer: <what> <item> for <program>`. It comes from that person's
agent and is brought to the front. In this trial:

| Command | Prompts |
|---|---|
| `coffer init` | two: create this vault's Windows Hello key, then use it once |
| `coffer unlock` | one |
| the very first confirmation on your Windows account | one extra, creating the `coffer-presence-v2` key (skipped if you already use coffer) |
| `coffer add` (a personal item) | one |
| `team found start`, `found join`, `found finish` | one each, naming the team and the other founder |
| `team scope create` (a proposal), `team cosign` | one each ("propose: ..." / "co-sign: ...") |
| `team add`, `team edit` | **two**: reading the personal item's secret field, then "write a new team item" (or "a new version") |
| `team approve` | one, naming the member, the item, how long and their reason |
| `team revoke` | one |
| `team get` | one ("use team item") |
| `team invite` | one |
| `team join` | one |
| `team admit JOINID ...` | one per admin, naming the fingerprint you compared |

`team request`, `deny`, `sync`, `status`, `list`, `requests`, `grants`,
`pending` and `admit` without arguments ask nothing. **Cancel** on a prompt
refuses that one action. Win+L locks every trial vault. Run `coffer unlock`
again in each person's terminal afterwards.

## Pace

Every terminal connects from the same address, 127.0.0.1, and the team
server silently drops a source that opens connections too fast
([known limitations §50](../security/known-limitations.md#50-connection-limits-per-source-address)).
Run one team command at a time. Do not chain several with `;`. If a command
times out, wait a second and run it again.

## 1. Set up the trial folder

In a PowerShell window at the root of the repository:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\team-trial.ps1
```

It builds `coffer.exe` and `coffer-server.exe` with `.\make.ps1 build`
(`-NoBuild` uses the ones an earlier build left; `-BinDir FOLDER` copies
them from a folder). It creates `$HOME\coffer-team-trial` (`-Root` to
choose another), with `bin`, `server`, `witness`, `alice`, `bob`, `carol` and
`handover` folders, picks a free local port, and prints a block of lines
for each terminal. It also saves them in `terminals.txt` in that folder.
It refuses a folder that is not empty. `-Force` reuses a trial folder it
made before and prints the lines again.

Open the terminals SERVER, WITNESS, ALICE-AGENT, ALICE, BOB-AGENT and BOB,
and paste each one's lines into it.

## 2. Start the team server (SERVER)

```powershell
coffer-server init --dir "$T\server" --listen "127.0.0.1:$P"
```

You see the node key's fingerprint and a **bootstrap code**, one long line
starting `coffer-bootstrap-1:`. It is a secret: it lets one founder create a
team on this server, once. Keep it on screen for step 6.

```powershell
coffer-server serve --dir "$T\server"
```

It prints `serving on 127.0.0.1:<port>` and keeps running. Leave it.

## 3. Create the witness key (WITNESS)

```powershell
coffer-server witness init --dir "$T\witness"
```

It prints `witness public key (for the team admins' witness set):`
followed by 64 hex digits. Alice needs it in step 6. A witness co-signs
each state of the team log, so the server cannot show different members
different histories. In a real team it runs on a machine the server's
operator does not control. The witness starts in step 8, once the team
exists.

## 4. Create Alice's and Bob's vaults (ALICE, BOB)

First check that the terminal points at the trial:

```powershell
coffer status
```

The `vault:` line must be inside the trial folder (`...\coffer-team-trial\alice\vault.coffer`).
If it shows your own vault, the terminal is missing its `COFFER_HOME` line:
do not go on in it.

```powershell
coffer init
```

Type a passphrase twice. Any dummy passphrase of 12 or more characters will
do. Then Windows Hello asks twice (creating this vault's key, then using
it). A recovery key is shown. For this throwaway vault you need not keep
it, but type its last group when asked. You should see `Recovery key confirmed`.

Do the same in BOB.

## 5. Start the agents and unlock (ALICE-AGENT, BOB-AGENT, then ALICE, BOB)

In ALICE-AGENT:

```powershell
coffer agent --no-ssh
```

It prints `coffer agent (pid ...) on \\.\pipe\coffer-agent-...` and keeps
running. `--no-ssh` matters. Only one program can serve Windows' SSH agent
pipe, and your own coffer agent may already hold it. Do the same in
BOB-AGENT.

Then in ALICE (and then in BOB):

```powershell
coffer unlock
```

Passphrase, then one Windows Hello prompt. `unlocked`.

## 6. Found the team (ALICE, BOB, ALICE)

Alice starts the team. Paste the bootstrap code from step 2 in place of
`BOOTSTRAP-CODE` and the witness key from step 3 in place of `WITNESS-KEY`:

```powershell
coffer team found start --bootstrap 'BOOTSTRAP-CODE' --name acme --as alice --witness WITNESS-KEY --quorum 1 --out "$T\handover\found.code"
```

A warning says that a code on the command line can be seen by other
processes and stays in your shell history. With a dummy team on one PC
that is acceptable. With a real team, put the code in a file only you can
read and use `--bootstrap-file FILE`. Do not pipe it with PowerShell: a
pipe can add an invisible byte-order mark, and the code is then refused as
"not a bootstrap code". One Windows Hello prompt (found team "acme"). The
founding code is now in `$T\handover\found.code`.

Bob, the second founder, co-signs it (one prompt, naming Alice and her
fingerprint):

```powershell
coffer team found join "$T\handover\found.code" --as bob --out "$T\handover\answer.code"
```

Alice finishes (one prompt, naming Bob and his fingerprint). In a real team
both founders compare those fingerprints with each other first:

```powershell
coffer team found finish "$T\handover\answer.code"
```

`Team founded.`

## 7. Look at the team before the witness runs (ALICE)

```powershell
coffer team sync
```

```powershell
coffer team status
```

Both show that nothing is trusted yet. `sync` fails with "no co-signed head
yet". `status` shows the team id, but no team name, `members: 0`,
`log: size 0`, `you: (not a member in the verified log yet)` and a
`sync error:` line. Nothing the server says counts until a witness has
co-signed it. Step 9 shows the same commands once the witness runs.

## 8. Start the witness (WITNESS)

The witness code pins the witness to this server and this team. It exists
only once the team does. This one command reads it from the server folder
and starts the witness with it:

```powershell
coffer-server witness run --dir "$T\witness" --server (coffer-server witness-code --dir "$T\server")[-1] --poll 5s
```

It prints `witness ... running` and `pinned team id ..., genesis hash ...`
and keeps running. It stores the code, so if you close it, restart it with
`coffer-server witness run --dir "$T\witness" --poll 5s`. Without `--poll`,
it checks every 30 seconds instead of 5. A witness code is a secret too:
in a real team the server operator hands it to the witness operator.

## 9. Sync and status (ALICE, BOB)

In each of ALICE and BOB:

```powershell
coffer team sync
```

```powershell
coffer team status
```

`synced: log size 1`, then `log: size 1, newest head ...`, with no
"waiting for witnesses". Bob's status says `you: bob`, `team admin: yes`.
Each fingerprint shown is the one the other founder saw in their prompt.

## 10. Create a scope, co-signed (ALICE, BOB)

Team changes need two admins. Alice proposes the scope `ops` (one prompt):

```powershell
coffer team scope create ops
```

It prints `Proposed: create scope "ops"` and an `id` line. Bob looks at
what waits for him:

```powershell
coffer team sync
```

```powershell
coffer team pending
```

He sees the same id, `create scope "ops"`, `proposed by alice`. He
co-signs it (one prompt, "co-sign: create scope ..."), with the id in place
of `PROPOSAL-ID`:

```powershell
coffer team cosign PROPOSAL-ID
```

`Co-signed: appended as log entry 1.` Wait a few seconds for the witness,
then in ALICE and in BOB run `coffer team sync`. It shows `log size 2`.

## 11. Share a dummy item, request it, approve it, use it (ALICE, BOB)

Alice makes a personal dummy item (one prompt). Type a made-up value such
as `dummy-db-password-1` for the token, and press Enter to skip issuer,
scopes and expires:

```powershell
coffer add demo-db --type token
```

She shares a copy of it as the team item `ops/db`, in the `sensitive`
tier. Two prompts: reading `demo-db`'s secret field, then "write a new
team item":

```powershell
coffer team add ops/db --tier sensitive --from demo-db
```

`Added ops/db (id ..., version 1).` Even Alice cannot read the team item
now: `coffer team get ops/db` would answer "no valid grant". Everyone,
the author included, reads a team item only through a grant.

Bob wants it. He lists the items of his scopes:

```powershell
coffer team sync
```

```powershell
coffer team list
```

He sees `ops/(name not known here)` with a 32-digit id, tier `sensitive`,
version 1, author alice. The name is encrypted, and Bob's vault learns it
only once he has opened the item. Until then he uses the id (in place of
`ITEM-ID`). He asks for one hour, with a reason. No prompt:

```powershell
coffer team request ITEM-ID --for 1h --reason "trial: check the db"
```

`Request ... sent`. Alice looks at her inbox:

```powershell
coffer team sync
```

```powershell
coffer team requests
```

The request id, `db (item ...) for 1h0m0s`, `by bob, fingerprint ...`,
`reason: trial: check the db`. She approves it for 30 minutes (one prompt
naming Bob, the item, the time and his reason; a reason is required for
`sensitive` items):

```powershell
coffer team approve REQUEST-ID --for 30m --reason "trial: ok"
```

`Grant ... delivered.` An admin cannot approve their own request: if Bob
tries, he gets "an admin may not approve their own access". Bob fetches
his grant and reads the value, still by the id (one prompt, "use team
item"):

```powershell
coffer team sync
```

```powershell
coffer team grants
```

```powershell
coffer team get ITEM-ID --reveal
```

`grants` shows the grant: version 1, `USES 1`, `RIGHTS use`, and an end 30
minutes away, the shorter of the two times. `get` prints
`dummy-db-password-1`. Now that Bob has opened the item, his vault knows
its name, and `ops/db` works from here on. A grant is **one use** unless the
admin approves with `--unlimited`. A second get, such as
`coffer team get ops/db --reveal`, answers "no uses left on this grant".

## 12. Revoke a grant (BOB, ALICE)

Bob asks again:

```powershell
coffer team request ops/db --for 1h --reason "trial: second look"
```

Alice runs `coffer team sync` and `coffer team requests`, then approves it
as before:

```powershell
coffer team approve REQUEST-ID --for 30m --reason "trial: ok"
```

Before Bob uses it, she takes it back (one prompt), with the id from
`Grant ... delivered.` in place of `GRANT-ID`:

```powershell
coffer team revoke GRANT-ID
```

`Grant revoked.` In BOB, `coffer team get ops/db --reveal` is now refused.
It says "no valid grant for this item", or "grant revoked" if Bob had
synced the grant before the revoke. After `coffer team sync`, no live grant
is left in `coffer team grants`. A one-use grant is refused at once. An `--unlimited`
grant keeps working on the member's device until their agent next syncs
([known limitations §49](../security/known-limitations.md#49-grants-on-the-members-device-revocation-expiry-and-versions)).

## 13. Edit: a new version (ALICE, BOB)

Alice makes a second dummy item (one prompt; type `dummy-db-password-2`,
then Enter three times):

```powershell
coffer add demo-db-2 --type token
```

She writes it as version 2 of `ops/db` (two prompts, the second one "write
a new version of a team item"):

```powershell
coffer team edit ops/db --from demo-db-2
```

`Wrote version 2 of ops/db.` In BOB, `coffer team sync` then
`coffer team list` shows version 2. A grant covers one version: a grant
for version 1, even an unlimited one, does not open version 2. Bob
requests again:

```powershell
coffer team request ops/db --for 1h --reason "trial: new version"
```

Alice approves it (`coffer team sync`, `coffer team requests`,
`coffer team approve REQUEST-ID --for 30m --reason "trial: ok"`). Bob runs
`coffer team sync`, and then `coffer team get ops/db --reveal` prints
`dummy-db-password-2`.

## 14. Invite a member, admitted by both admins (optional: CAROL)

Open CAROL-AGENT and CAROL with their lines from step 1. In CAROL, check
with `coffer status` that the vault path is `...\carol\vault.coffer`, then
run `coffer init` as in step 4. Run `coffer agent --no-ssh` in CAROL-AGENT,
then `coffer unlock` in CAROL.

Alice makes a one-time invite into scope `ops` (one prompt):

```powershell
coffer team invite --scope ops --out "$T\handover\carol.invite"
```

`Invite ... to scope "ops", valid until ... (one use).` Carol asks to join
(one prompt):

```powershell
coffer team join --code-file "$T\handover\carol.invite" --name carol
```

It prints `Your fingerprint:` followed by four groups of eight characters,
then waits up to 10 minutes for the admission. Leave it waiting. In a real
team Carol reads this fingerprint out to each admin, in person or on a
video call. This is what stops someone else from joining in her name.

Alice lists the join requests:

```powershell
coffer team sync
```

```powershell
coffer team admit
```

A line with a `JOINID`, `carol`, her fingerprint, scope `ops`, invited by
alice. **Compare the fingerprint with the one in CAROL** character by
character, then admit her with it (one prompt naming the fingerprint you
compared):

```powershell
coffer team admit JOINID --fingerprint FINGERPRINT --scope ops
```

`Admission proposed: add member "carol" (...) to scope "ops"`. A second
admin must do the same. In BOB, run `coffer team sync` and `coffer team admit`,
compare the fingerprint again, and run:

```powershell
coffer team admit JOINID --fingerprint FINGERPRINT --scope ops
```

`Admitted ... (log entry 2).` Within seconds, Carol's waiting `join` prints
`Admitted: you are a member`. If it had already given up, run
`coffer team join --resume` in CAROL. Her `coffer team status` shows
`you: carol` and `scopes: ops`, with no `team admin` line.

Carol can now do what Bob did in step 11. She runs `coffer team list`
(the item shows as `ops/(name not known here)` with version 2), then
`coffer team request ITEM-ID --for 2h --reason "trial: deploy"`. Bob or
Alice approves it with `coffer team approve`. Carol runs `coffer team sync`,
and then `coffer team get ITEM-ID --reveal` prints `dummy-db-password-2`.

## 15. Clean up

1. In SERVER and WITNESS, press Ctrl+C.
2. In each person's terminal (ALICE, BOB, CAROL), stop their agent:

   ```powershell
   coffer agent stop
   ```

3. Close all the trial terminals. Then, in a **new** PowerShell window at
   the root of the repository, delete the trial folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\team-trial.ps1 -Clean
   ```

   It deletes the folder only if it holds the script's marker file
   (`.coffer-team-trial`), and asks first (`-Yes` skips the question). It
   also stops any agent, server or witness still running from the trial's
   `bin` folder. It refuses to run in a terminal whose `COFFER_HOME` points
   into the trial folder. Add `-Root FOLDER` if you chose another folder in
   step 1.

4. Each trial vault left a Windows Hello key. coffer has no command to
   delete a discarded vault's key, and the script never deletes one itself.
   Before it deletes the folder, `-Clean` reads each trial vault's key name
   from that vault's file. It only reads the file and never touches the key
   store. It then prints, for each of alice, bob and carol, the vault id, the
   key's domain (`coffer-vault-<32 hex vault id>-<16 hex>`) and the exact
   command that deletes that key:

   ```
   certutil -csp "Microsoft Passport Key Storage Provider" -delkey "<your SID>//coffer-vault-...//coffer-vault-..."
   ```

   First check that each printed domain is in the list of keys:

   ```powershell
   certutil -csp "Microsoft Passport Key Storage Provider" -key
   ```

   Each key appears there as `<your SID>/<guid>/<domain>//<domain>` (add
   `-user` if your keys are not listed). Then run the printed `-delkey`
   lines, and only those. Never delete a key whose domain was not printed by
   `-Clean`: not `coffer-presence-v2`, and not your own vault's
   `coffer-vault-...` key (see [windows.md](windows.md#checking-a-machine-by-hand)).
   The `-delkey` name form is the one coffer creates the key under. It has
   not been tried on real hardware yet. If certutil refuses it, give the
   matching line from the `-key` list instead. If the printed text says
   "no key name" for a vault, its file could not be read. Leave that vault's
   key alone, or match it only by the full vault id shown.

## Not covered here

Linux and macOS: the commands are the same, but this guide and its script
are written for Windows PowerShell and have been run only on Windows.
Also not covered here: a witness outage (sync and status then say "waiting
for witnesses", and newcomers wait), removing a member
(`coffer team remove`), `--unlimited` and `--edit` grants, and invite
cancellation. `coffer team help` lists every sub-command.
