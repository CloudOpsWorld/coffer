# Trying team sharing on one Windows PC

This walkthrough lets you try coffer's team sharing on one Windows PC: a
team server, a witness, two founders, scopes, shared items, requests,
approvals, revocation, new versions and invites (steps 1-14), then
threshold approvals: a third admin, an approval policy that needs two
admins per grant, joined approvals, re-share, versions written while `k`
was 1, and a stuck tier (steps 15-19), then a group of members who share
one grant, and the re-key when one of them is removed (step 20, with a
fourth person, Dave). Every role runs on 127.0.0.1, each
person with their own throwaway vault.

**Dummy secrets only.** Team sharing has not had its independent
cryptographic review and penetration test yet. Until it has, no real
credential goes into a team (spec §16, release requirement). Everything
below uses made-up values such as `dummy-db-password-1`.

**One PC simulates the controls, it does not enforce them.** In a real
team, Alice, Bob, Carol and Dave are four people on four machines, and two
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
| CAROL-AGENT | Carol's `coffer agent` (steps 14-20) | `$T\carol` |
| CAROL | Carol's commands: a member who joins with an invite (step 14), then a scope admin (steps 15-19), then a group member (step 20) | `$T\carol` |
| DAVE-AGENT | Dave's `coffer agent` (step 20) | `$T\dave` |
| DAVE | Dave's commands: a second group member, who joins with an invite (step 20) | `$T\dave` |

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
| `team found start`, `found join`, `found finish` | one each, naming the team (the other founder's name and fingerprint are past the 48 characters shown; the terminal prints them in full first: see below) |
| `team scope create`, `team scope admin add` / `remove`, `team policy set` (proposals), `team cosign` | one each ("propose: ..." / "co-sign: ...") |
| `team add`, `team edit` | **two**: reading the personal item's secret field, then "write a new team item" (or "a new version") |
| `team approve` | one: the item, and the start of the terms (`approve: give "bob", who claims to be that memb…`; a second admin joining a grant: `approve: joining the grant already approved by …`) |
| `coffer lock`, then `coffer unlock` (to run a re-share or a group key job now, steps 15-20) | one (the unlock) |
| `team revoke` | one |
| `team get` | one ("use team item") |
| `team invite` | one |
| `team join` | one |
| `team admit JOINID ...` | one per admin, naming the fingerprint you compared |

`team request`, `deny`, `sync`, `status`, `list`, `requests`, `grants`,
`pending`, `policy` and `admit` without arguments ask nothing.

**A prompt shows only the start of the reason; the terminal shows all
of it first.** The "what" part of a prompt is cut at 48 characters, so
the rest of a long one is not on screen: a founder's fingerprint; for an
approval, the version, the grantee's fingerprint, how long, the uses and
the reasons; for a policy change, everything after the scope and tier,
including the warning that older versions keep their exposure. So before
every prompt of `team found start` / `join` / `finish`, `invite`,
`join`, `admit`, `reset`, the proposals, `cosign`, `approve` and
`revoke`, the
terminal prints `Confirm in the prompt that follows only if this is what
you mean ...` and below it the prompt's text in full and what the agent
will sign: these come from the agent, which then refuses ("item changed
during confirmation") instead of prompting if what it would confirm is no
longer exactly that. Read them there before you answer. **Cancel** on a prompt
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
choose another), with `bin`, `server`, `witness`, `alice`, `bob`, `carol`,
`dave` and `handover` folders, picks a free local port, and prints a block of lines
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

Bob, the second founder, co-signs it (one prompt, `co-found team "acme"
on "127.0.0.1:...`; Alice's name and fingerprint come after the cut, so
the terminal prints them first: `first founder "alice": fingerprint ...`,
in full). Alice's own `found start` printed `Your fingerprint: ...`:
in a real team she reads it out and Bob compares the two before
answering:

```powershell
coffer team found join "$T\handover\found.code" --as bob --out "$T\handover\answer.code"
```

Alice finishes (one prompt, `create team "acme" with "bob" (fingerprint …`:
the fingerprint itself is cut off). The terminal prints both in full
first (`second founder "bob": fingerprint ...` and `you ("alice"):
fingerprint ...`); Bob's `found join` printed his as `Your fingerprint:`.
In a real team both founders compare them with each other before
answering:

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
Each fingerprint shown is the one the other founder's terminal printed
before their prompt (step 6), where the prompt itself cut it off.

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

`Co-signed. Applied at log index 1.` Wait a few seconds for the witness,
then in ALICE and in BOB run `coffer team sync`. It shows `log size 2`.
(`coffer team pending` also shows `signatures 1/2 (alice)` for the change
before BOB co-signs. A change that needs more than two admins, such as a
group add in a scope whose `k` is 3, prints
`Co-signed: 2 of 3 signatures; 1 more admin must co-sign.` instead, until
the last admin co-signs.)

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
naming the item and starting `approve: give "bob", who claims to be that
memb…`: the time, the uses and his reason are past the cut, so the
terminal prints them first, with the version and his fingerprint in
full; a reason is required for `sensitive` items):

```powershell
coffer team approve REQUEST-ID --for 30m --reason "trial: ok"
```

`Grant ... delivered.` With no `--once`, `--unlimited` or `--edit`,
`team approve` gives one use, or, when another admin has approved the
request already, joins that admin's grant on its terms (step 17). An admin
cannot approve their own request: if Bob tries, he gets "an admin may not
approve their own access". Bob fetches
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

## 14. Invite a member, admitted by both admins (CAROL)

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

Steps 15-20 need Carol: do step 14 first.

## 15. Make Carol an admin of `ops`; the re-share (ALICE, BOB, CAROL)

A grant can need more than one admin's approval: each version's key is
split into one share per admin of the scope, and any `k` of them open it,
where `k` is the tier's policy (`coffer team policy`). With two admins
there is no room for `k` = 2: it needs at least three, so that one admin
can be away (a tier with fewer than `k` + 1 admins is *stuck*, step 19).
Alice proposes Carol as an admin of `ops` (one prompt), Bob co-signs it as
in step 10 (`coffer team sync`, `coffer team pending`,
`coffer team cosign PROPOSAL-ID`):

```powershell
coffer team scope admin add ops carol
```

After a few seconds for the witness, in ALICE:

```powershell
coffer team sync
```

```powershell
coffer team policy ops
```

Two lines, `ops standard` and `ops sensitive`, each with `APPROVALS 1`
and `ADMINS 3`. The shares of `ops/db` still belong to Alice and Bob only.
Moving them to the three admins is a *re-share*: each admin's agent does
its part in the background, with no prompt, at unlock and every 15
minutes, and only while that vault is unlocked. To run it now, in ALICE,
then BOB, then CAROL, one at a time (passphrase and one prompt each):

```powershell
coffer lock
```

```powershell
coffer unlock
```

Nothing is printed: the agents send and derive the new shares by
themselves. If Carol's approval in step 17 answers "no share of yours for
this version", the re-share has not finished: lock and unlock again in
ALICE, BOB and CAROL. A re-share never rebuilds a version's key, and the
server never sees a share in the clear
([known limitations §55](../security/known-limitations.md#55-re-share-is-not-verifiable)).

## 16. Raise `k` to 2 for sensitive items (ALICE, BOB)

Alice proposes that a `sensitive` grant in `ops` needs two approvals (one
prompt):

```powershell
coffer team policy set ops sensitive --k 2
```

It prints the change after the proposal was sent: `policy for scope "ops",
tier sensitive (current → proposed): k 1 → 2, ...; the scope has 3 admins;
older versions keep their exposure until edited (team edit)`. In BOB,
`coffer team sync`, then:

```powershell
coffer team cosign PROPOSAL-ID
```

prints `Change to co-sign: ...`, the same text, **before** the Windows
Hello prompt. The prompt itself shows only `coffer: co-sign: policy for
scope "ops", tier sensitive… team change for ...`: read the rest in the
terminal. Only a stronger
policy can be proposed in this version (a higher `k`, a shorter ceiling,
a reason required); `--k 1` now would be refused before any prompt.

After `coffer team sync`, `coffer team policy ops` shows `APPROVALS 2` for
`sensitive`. A grant that had only one approval stops opening: its holder's
`coffer team sync` and `coffer team status` say "the item's policy now
needs more approvals than it has; request access again". Bob's and Carol's
grants from steps 13 and 14 were one use and are spent already. Run the
re-share of step 15 again (`coffer lock`, `coffer unlock` in ALICE, BOB,
CAROL) to move `ops/db`'s shares to `K` = 2; grants work meanwhile, with
two approvals.

## 17. Two approvals for one grant (BOB, ALICE, CAROL)

Bob asks again (no prompt):

```powershell
coffer team request ops/db --for 1h --reason "trial: two admins"
```

Alice approves first (`coffer team sync`, `coffer team requests`, then one
prompt):

```powershell
coffer team approve REQUEST-ID --for 30m --reason "trial: first of two"
```

`Approval recorded (1 of 2); another admin must run coffer team approve
REQUEST-ID.` Bob has no grant yet, and is not told of a half-approved one.
If Alice runs the same command again, it is refused before any prompt:
she approved it already. In CAROL:

```powershell
coffer team sync
```

```powershell
coffer team requests
```

The request shows `approved 1/2 by alice`. Carol joins Alice's grant: she
gives **no** `--once`, `--unlimited` or `--edit`, so her approval takes
the terms Alice chose (one use, use rights), and a term flag that differs
is refused. One prompt (`approve: joining the grant already approved by
…`; the terminal prints the rest first, the terms taken and the latest
end included):

```powershell
coffer team approve REQUEST-ID --for 30m --reason "trial: second of two"
```

`Grant ... complete (2 of 2) and delivered.` The grant ends at the earlier
of the two approvers' ends. In BOB, `coffer team sync`, then
`coffer team grants` shows `APPROVED BY alice, carol`, and
`coffer team get ops/db --reveal` prints `dummy-db-password-2`. Bob's
client combined one share from each approval; neither admin's share alone
opens the item.

## 18. Versions written while `k` was 1 (ALICE)

Raising `k` moved `ops/db`'s shares, but its version 2 was written while
`k` was 1: every admin of that time held its whole key, and a re-share
does not take that away. In ALICE:

```powershell
coffer team list
```

`ops/db` has `written at k=1 (server says): edit it (team edit)` in its
NOTE column, and `coffer team status` lists it under `k=1-era versions`
(both are the server's claim: "none reported by the server" does not
prove there are none, known limitations §57). (Before any
`team list` since the unlock, status says `not checked`.) Alice writes a
new version from a third dummy item (one prompt for `coffer add`, type
`dummy-db-password-3`, then Enter three times; then two prompts for the
edit):

```powershell
coffer add demo-db-3 --type token
```

```powershell
coffer team edit ops/db --from demo-db-3
```

`coffer team list` now shows version 3 with no note: it was split 2-of-3
when it was written. The note is what the server reports, not checked by
the client. After raising `k` because an admin may be compromised, edit
every item of the scope and tier anyway
([known limitations §57](../security/known-limitations.md#57-policy-changes-raising-k-ends-grants-weakening-needs-plan-4)).

## 19. A stuck tier (ALICE, BOB, CAROL)

Alice proposes removing Carol as an admin of `ops` (one prompt); Bob
co-signs it (step 10's way):

```powershell
coffer team scope admin remove ops carol
```

Two admins are left, and `sensitive` needs `k` = 2: nobody could be away,
so the tier is *stuck*. After `coffer team sync` in ALICE (which prints
`1 tier(s) stuck: see coffer team status`), `coffer team policy ops`
shows `2 (stuck: needs 3)` for `sensitive`, and `coffer team status` has a
`Stuck` block. In BOB, a request is still accepted:

```powershell
coffer team request ops/db --for 1h --reason "trial: stuck"
```

but Alice's `coffer team approve REQUEST-ID --for 30m --reason "trial"` is
refused before any prompt ("too few admins to approve"). Grants made
before keep working. A change that would leave fewer than `k` admins (here,
removing Bob as well) is refused by every client and witness. To unstick
the tier, add an admin again: `coffer team scope admin add ops carol`
(Alice), co-signed by Bob. If a re-share ran while Carol was not an admin
(at an unlock, or a 15-minute background sync), she needs a new share
before she can approve: run the lock and unlock round of step 15 again,
twice in each terminal (two old holders must each send before the new
shares can be derived).

## 20. A group: one grant for everyone on call (ALICE, BOB, CAROL, DAVE)

A grant can go to a group of a scope's members instead of one person:
every member of the group uses it, and nobody else. The group has its own
key pair, which only a member's agent makes, and each approver's share is
sealed to that key. Steps 15-19 left `sensitive` stuck or at `k` = 2, so
this step uses a `standard` item, whose `k` is 1. The group gets two
members, Carol and a fourth person, Dave, so that removing Carol at the
end shows a real re-key.

Dave first joins `ops`, as Carol did in step 14. Open DAVE-AGENT and DAVE
with their lines from step 1. In DAVE, check with `coffer status` that
the vault path is `...\dave\vault.coffer`, then run `coffer init` as in
step 4. Run `coffer agent --no-ssh` in DAVE-AGENT, then `coffer unlock`
in DAVE. Alice makes his invite (one prompt):

```powershell
coffer team invite --scope ops --out "$T\handover\dave.invite"
```

Dave asks to join (one prompt) and leaves it waiting:

```powershell
coffer team join --code-file "$T\handover\dave.invite" --name dave
```

Alice and then Bob each run `coffer team sync` and `coffer team admit`,
**compare Dave's fingerprint with the one in DAVE**, and admit him (one
prompt each):

```powershell
coffer team admit JOINID --fingerprint FINGERPRINT --scope ops
```

Dave's waiting `join` prints `Admitted: you are a member`.

Alice proposes the group `ops/oncall` (one prompt). The terminal prints
the change first, with the group's id on a line of its own
(`group id: ...`):

```powershell
coffer team group create ops/oncall
```

Bob co-signs it as in step 10 (`coffer team sync`, `coffer team pending`,
`coffer team cosign PROPOSAL-ID`); his terminal prints the same group id
before his prompt. Then Alice proposes Carol and Dave as its members, and
Bob co-signs that too:

```powershell
coffer team group add ops/oncall carol dave
```

The preview says `signatures needed: 2`. Adding a member needs as many
admins as the scope's highest `k`, and at least two: in a scope whose `k`
is 3, Bob's co-sign would print
`Co-signed: 2 of 3 signatures; 1 more admin must co-sign.` and Carol and
Dave would join only at the third admin's co-sign. A proposed change is
tied to the log entry it follows: if another change is appended before
the last co-sign, the server drops the pending change, so the next
co-sign answers that the change is not in `coffer team pending`
"(expired, or the log moved)" (or, if it races the move, "the team log
moved; propose the change again"). The signatures collected so far no
longer count, and Alice proposes the change again. A group member must be a member of
the scope: Alice and Bob are team admins, not members of `ops`, so they
cannot join it.

The group's key is made in the background by a member's agent: here,
Carol's or Dave's. To run it now, in CAROL, lock and unlock (passphrase
and one prompt), then:

```powershell
coffer team groups --keys
```

`ops/oncall (id ...), rekey 0`, `2 members: carol, dave`, `you are in
it; 2 admins outside it` and `key ready`. If it says `re-keying`, lock
and unlock again.

Alice makes a dummy item and shares it as `ops/web` in the `standard`
tier (one prompt for `coffer add`: type `dummy-web-password-1`, then Enter
three times; two prompts for `team add`):

```powershell
coffer add demo-web --type token
```

```powershell
coffer team add ops/web --tier standard --from demo-web
```

Carol finds its id with `coffer team list` and asks for it for the whole
group (no prompt):

```powershell
coffer team request ITEM-ID --for 2h --reason "trial: on call" --group oncall
```

In ALICE, `coffer team sync` and `coffer team requests` show the request
with `group ops/oncall`. Alice approves it with `--unlimited`, so that
every member can use it for the hour, not just the first one (one use is
the default, and uses are counted for the whole group). One prompt:

```powershell
coffer team approve REQUEST-ID --for 1h --unlimited --reason "trial: group"
```

The terminal prints `group id: ...`, `group members now: 2`,
`members added later: get it too`, `group key: rekey 0, hash ...` and
`group name: "oncall"` before the prompt. An approver may not be in the
group: if Carol were an admin of `ops`, she could not approve this
request (refused before any prompt). In CAROL, `coffer team sync`, then
`coffer team get ITEM-ID --reveal` prints `dummy-web-password-1`. Any
other member added to the group later would get it the same way, at
their next sync, without a request of their own. Carol's device keeps
the parts of this unlimited grant, so her next `get` opens from those
parts without fetching `W_v`. Dave does not open it yet: his first `get`
comes after the re-key below.

Removing a member re-keys the group. Alice proposes removing Carol, Bob
co-signs (the preview says `effect: re-keys the group`):

```powershell
coffer team group remove ops/oncall carol
```

The server refuses Carol's `W_v` for the group's grants at once. Her
device kept the parts of the unlimited grant, so a `get` before her next
contact may still open from them; they go at her next
`coffer team sync`, after which `coffer team get ITEM-ID` answers "no
valid grant". The grant itself stays live for the group's other members,
even though Carol requested it.

Dave's agent makes the group's new key and re-wraps the grant's shares
to it. To run it now, in DAVE, lock and unlock (passphrase and one
prompt), then `coffer team groups --keys` shows `ops/oncall (id ...),
rekey 1`, `1 member: dave` and `key ready` (if it says `re-keying`, lock
and unlock again). In DAVE, `coffer team sync`, then
`coffer team get ITEM-ID --reveal` prints `dummy-web-password-1`: Dave
opens the grant through the shares re-wrapped to the new key.

Removing a group's last member is different: nobody is left to re-key,
so the server revokes the group's grants and mails each requester (P3-19).

A removed member still holds the old group key: with the server host's
help they could open the versions granted to the group while they were
in it, and only a new version (`coffer team edit`) ends that
([known limitations §82](../security/known-limitations.md#82-removing-a-member-from-a-group)).
A scope with a group cannot be deleted; delete the group first
(`coffer team group delete ops/oncall`, co-signed).

## 21. Clean up

1. In SERVER and WITNESS, press Ctrl+C.
2. In each person's terminal (ALICE, BOB, CAROL, DAVE), stop their agent:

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
   store. It then prints, for each of alice, bob, carol and dave, the vault id, the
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
(`coffer team remove`), `--unlimited` and `--edit` grants, invite
cancellation, the `top` tier and weakening a policy (both refused in this
version), and a corrupt re-share (a grant then says "shares corrupt"; see
[known limitations §55](../security/known-limitations.md#55-re-share-is-not-verifiable)).
For groups: a member added to a group with live grants, and a change
needing three co-signers.
`coffer team help` lists every sub-command.
