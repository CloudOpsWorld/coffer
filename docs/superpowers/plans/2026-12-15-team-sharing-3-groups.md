# Team sharing, plan 3 of 7: groups — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A grant can name a group instead of a person (spec §6.2). Each
group has one X-Wing key pair whose private half is wrapped to every
member (§10.6). A grant to a group seals each approver's share once, to
the group key. Removing a member re-keys the group and re-wraps the shares
of its current grants in the background. The cost of that grows with the
group and its grants, not with the team.

**Architecture:**
- **Team log.** Three new entry kinds (create, delete, members) under the
  §9.1 rule "2 admins of the group's scope". `teamlog.State` holds the
  groups. Each group has a **re-key count** (`Rekey`), which rises with
  every entry that takes a member out of the group, whether that is an
  explicit removal or a removal from the scope.
- **Group key.** The new stdlib-only package `internal/team/groupkey` holds
  the group key record, signed by the **group member** who generated it,
  and the per-member wraps.
  - Only a current member's agent ever generates, wraps or re-wraps a
    group key, as a background job (P3-4). An admin outside the group
    never holds the private half.
  - Clients authenticate a key against their verified state: the signer is
    a current member, and the key names the group's current `Rekey`.
- **Items.** `items` gains group approvals (shares sealed to the group
  key) and **re-wraps**. A re-wrap is a share moved to a newer group key
  by a member, signed by that member and kept outside the approval's
  signature, as reason envelopes are (R40a).
  `items.GroupGrantKey` is the group counterpart of `GrantKey`.
- **Server.** The server stores keys, wraps and re-wraps, and lists
  re-key jobs to members.
  - It delivers no mail per member. Members pull their groups' grant ids
    at each sync (P3-8).
  - It releases `W` to the calling member, sealed to that member's
    identity key, after checking membership in its own current state.

**Tech Stack:**
- Go 1.25.4 and the standard library (`crypto/sha256`, `crypto/hkdf`,
  `crypto/aes`, `crypto/cipher`, `crypto/ed25519`, `io`).
- The repository's `internal/crypto/xwing`, `internal/secmem` and
  `internal/team/{identity,wire,teamlog,shamir}`.
- No new modules.

**Spec:** `docs/superpowers/specs/2026-12-13-team-sharing-design.md`. Read
§2 goal 12, §6.2–§6.5, §9.1, §9.3, §9.4, §10.6, §13, §14, §16, §17 and §19
before any task. Also read plan 2
(`docs/superpowers/plans/2026-12-14-team-sharing-2-threshold.md`). Its
rulings P2-1 to P2-20 bind, as do plan 1's R1–R43 (in
`team-sharing-rulings.md` in the main checkout; it is not committed),
unless a P3 ruling below replaces one.

**The plan series (renumbered by this plan, P3-1):**

| Plan | Scope |
|---|---|
| 1 (merged) | Core slice with `k` = 1 |
| 2 (merged) | `k` ≥ 2: Shamir, re-share, policies, stuck tiers |
| **3 (this)** | Groups (spec §16 item 7), without `top` |
| 4 | Security keys, top-tier keys, the `top` tier (with group `top` keys), weakening a policy |
| 5 | Lock sets; sharing and must-lock; opt-in escrow and admin opening |
| 6 | Detection: shard chains, alerts, decoys, emergency stop, rotation lists |
| 7 | Scale-out, and the §14 scale test as the design's tested target |

## Rulings

Each ruling gives what was decided — why — what it costs if wrong.

- **Ruling P3-1 (order and `top`):** groups come before security keys.
  The FIDO2 spike of §16 item 1 is blocked, because the owner has no key
  yet.
  - Groups refuse `top` everywhere: requests, approvals and grants of a
    `top` item for a group return `ErrNotImplemented`, as `top` does today.
  - The seam for plan 4 is `groupkey.Key.Class`:
    - `ClassMember` (1) is wrapped to the members' identity keys;
    - `ClassTop` (2) is reserved for a key wrapped to the members' top-tier
      keys (§7.3), and `VerifyKey` refuses it with `ErrNotImplemented`.
  - `items.GroupKeyClass(tier)` is the one function that chooses the
    class for a tier. Plan 4 changes only that function and adds the
    `ClassTop` wraps.

  — §16 order, with the hardware blocked. — Cost if wrong: plan 4 adds a
  second key per group, which this plan leaves room for.
- **Ruling P3-2:** formats change in place, as under P2-1:
  - `items.Approval` and `items.Request`;
  - store grant metadata;
  - `proto.GrantView` and `proto.PendingGrant`.

  There is no migration, and `loadGrant` drops a cached grant it cannot
  decode. — No release has shipped team sharing, and §16 allows dummy
  secrets only. — Cost: testers re-create their test teams.
- **Ruling P3-3 (group entries):**
  - The kinds are `KindGroupCreate` (13), `KindGroupDelete` (14) and
    `KindGroupMembers` (15).
  - Each needs 2 distinct admins of the group's scope, that is scope
    admins plus team admins (§9.1). An entry that adds members needs more
    when the scope's `k` is higher (P3-20).
  - A group belongs to exactly one scope. Its name is unique within the
    scope (case-insensitive, `fold`) and passes `validText`. Its id is 16
    random bytes chosen by the proposer.
  - A deleted group is kept as a tombstone, so its id can never be used
    again: old approvals name the id.
  - A group member must be a member of the group's scope (in
    `Member.Scopes`). An admin role alone is not enough: admins who want
    group access join the scope as members.
  - `GroupMembers` carries sorted, disjoint `Add` and `Remove` lists of
    key ids, at most `MaxGroupBatch` = 1024 in all (32 KiB, under
    `proto.MaxPendingEntry` = 64 KiB). A 10 000-member group therefore
    takes 10 entries.

  — §9.1 row "group membership; create or delete a group". The scope
  binding answers "a group in two scopes": that cannot happen. — Cost: one
  group per scope for people who need items of two scopes.
- **Ruling P3-4 (who makes the group key):** only an agent of a current
  member of the group generates its key pair, wraps it and re-wraps
  shares to it.
  - The key record is signed by that member. Every client accepts it only
    if the signer is a current member and the record names the group's
    current `Rekey` in the client's verified state. Group keys are not in
    the log.
  - The generator wraps the key to every member, itself included.
  - A member checks its wrap by deriving the X-Wing public key from the
    unwrapped seed and comparing it with the key record's. Signatures on
    wraps only attribute them.

  — Whoever generates a key knows its private half. An admin outside the
  group who held it could open every approver's share sealed to the group,
  which voids "approvers are not in the grantee group" (§6.3). With the
  server host, that admin could open `k` ≥ 2 group grants they were never
  given. Re-wrapping needs the old private key, which only members hold.
  The server cannot forge a member's signature, so it cannot swap in a key
  of its own. It can only show different member-made keys to different
  approvers, which costs availability, never secrecy.

  **Decided (2026-12-15, the owner's standing rule: the most secure option):**
  members only. §10.6 does not say who makes the key, and §6.3 gets a group
  row in Task 12.

  — Cost if wrong: a re-key waits until some remaining member's agent is
  online.
- **Ruling P3-5 (re-key count):** `Group.Rekey` starts at 0. It rises by
  one for every log entry that takes at least one member out of the group:
  - a `GroupMembers` entry with a removal;
  - a `MemberRemove` from the group's scope, which also takes the key out
    of every group of that scope.

  Adding members does not re-key: a holder of the current key wraps it to
  the newcomers (a **wrap job**). New approvals need a complete key at the
  current `Rekey`. — The rule is derived from the verified state, as P2-13
  derives share definitions, so every party agrees. — Cost: none.
- **Ruling P3-6 (approvers, requesters, grantee):**
  - A group grant answers a request that a member of the group signed for
    that group. `Request` gains `Group`. `Approval.Grantee` stays the
    requester's key id, so `GrantIDFor` is unchanged.
  - The approval adds `Group`, `GroupRekey` and `GroupKeyHash`, all part
    of `commonPart`.
  - The approver must not be a member of the group. This is checked
    against the state at the time of every check (approval, server
    release, client use), as P2-15 does for `k`. If an approver later
    joins the group, the grant stops working, and the member is told to
    request again (`SyncResult.Rerequest`).
  - The requester must be a group member at the first approval
    (server `checkRequest`, client `PrepareApprove`). It need not stay one.
  - The item's scope must be the group's scope.

  — §6.3 and §18 Q2. — Cost if wrong: one more re-request after a
  membership change.
- **Ruling P3-7 (group grant terms):**
  - Group grants are `use` only. `RightsEdit` for a group returns
    `ErrNoGrant`.
  - `Uses` is counted for the whole group: the grant's one counter, as
    today. Each release still records the member who fetched `W`.
  - The approval's reason is sealed to the requester and the scope's
    admins (the existing envelopes). Other members see
    `client.ReasonUnreadable`.

  — §6.2 says "every member gets the same access" and leaves use counting
  open. A shared count gives "one use of the root password for whoever on
  call needs it". Edit rights for a group are left for a later plan. —
  Cost if wrong: a per-member counter later, with no format change in the
  approval.
- **Ruling P3-8 (delivery without per-member mail):**
  - The requester alone gets `MailGrant` when a group grant completes.
  - Every member pulls `TypeGroupGrants`: the ids of the complete,
    unrevoked, unexpired grants of its groups, paged by an `After` cursor
    at `MaxGroupGrants` = 4096 per page. It does this at each sync while it
    is in at least one group.
  - A cached group grant missing from the full paged list is removed,
    whether it was revoked or expired.
  - A revocation still mails only the requester.

  — §10.6: a grant to 50 000 people costs the same as a grant to one. —
  Cost: one extra round trip per sync for group members.
- **Ruling P3-9 (re-key jobs on the server):**
  - The first `PutGroupKey` for (group, rekey) freezes its generator and
    key hash. Another member's attempt gets `CodeConflict`.
  - An attempt that has not completed within `GroupKeyLife` = 1 h is
    abandoned at tick, with its wraps and re-wraps dropped. The next member
    may then try the same rekey.
  - A key completes when two conditions hold:
    1. there is a wrap for every current member, in the server's state;
    2. every complete, live grant of the group has re-wraps for each of
       its approvals at this rekey, unless the grant was approved at this
       rekey.
  - On completion the server deletes the older rekeys' keys, wraps and
    re-wraps.
  - A key job is offered only to a member that holds a wrap of the latest
    complete earlier key, or to any member when there is none (rekey 0, or
    a group with no live grants).

  — Mirrors the P2-14 freeze. — Cost: up to an hour of "group not ready"
  after a generator goes offline.
- **Ruling P3-10 (pending grants and re-keys):**
  - A pending group grant is stale once its `GroupRekey` is no longer the
    group's current one, or once the group is deleted. It is dropped
    (`pendingStale`), and a joining approval gets the retryable
    `CodeGroupChanged`.
  - While the current rekey has no complete key, approvals get
    `CodeGroupKeyPending`, which is not retryable.
  - Complete grants survive a re-key through the re-wraps.

  — Like a superseded share epoch (§19). — Cost: approvers approve again
  after a removal.
- **Ruling P3-11 (scopes and deletion):**
  - `KindScopeDelete` is refused while the scope has a live group.
  - `KindGroupDelete` is allowed with members, and every grant of the
    group stops at once (the group is not live).
  - A scope re-created under the same name has no groups, because the old
    ids are tombstones of the old scope.

  — An explicit audit trail. Policies (P2-18 as overturned) are kept
  because they constrain; groups grant, so they are not inherited. —
  Cost: one more step to delete a scope.
- **Ruling P3-12 (group secrets on the client):**
  - Group private keys are never persisted. A member fetches its own wrap
    (`TypeGetGroupKey`) when it needs the key: the first use of a grant, or
    a job. It opens the wrap inside `Keys.With` and wipes the key before
    returning.
  - Cached grant parts (`A`, `SealedW`) work as for personal grants
    (R33), and offline use works the same way.

  — No new vault item type, and the lock rule (known-limitations §41/§52)
  holds trivially. — Cost: one round trip at the first use of each group
  grant.
- **Ruling P3-13 (sizes):**
  - `MaxWrapBatch` = 256 wraps per `PutGroupWraps` frame, about 330 KiB.
  - A re-wrap list carries one grant's re-wraps, at most `MaxShares`.
  - `MaxGroupJobs` = 64 jobs per list. A wrap job lists at most
    `MaxWrapBatch` missing members.
  - The store writes one atomic file per uploaded wrap batch and never
    rewrites one, with an in-memory index from member to batch.
  - Every new decoder caps lengths before allocating.

  — R26 (one frame) and plan 2's 64 KiB pending-entry cap. — Cost: a
  10 000-member re-key is about 40 frames.
- **Ruling P3-14 (background jobs):** key and wrap jobs run from
  `teamTick` after the re-share jobs, only while the vault is unlocked,
  with no presence prompt. Each is audited as `audit.KindTeamGroupKey`
  ("team-group-key"). — They grant nobody access beyond the verified
  membership, as P2-16 argues for re-share. — Cost: a prompt per job
  later.
- **Ruling P3-15 (approvability):** a group grant needs at least Need =
  max(policy `k`, `K`) admins of the scope outside the group.
  - `items.CheckGroupApprovable` returns `ErrGroupNoApprovers` when there
    are fewer, and `team groups` shows the count.
  - The log does not refuse such a membership change. That is reported,
    not prevented.

  — The P2-7 analogue. A group may legitimately contain admins. — Cost:
  none.
- **Ruling P3-16 (what removal does not do):**
  - Removing a member from a group flags nothing for rotation: rotation
    lists are plan 6. Releases already record the member, so plan 6's
    list will include group releases.
  - It does not rotate the knock key: the person is still in the team.

  - **Residual risk, stated plainly:** a removed member held the old
    key, and with it every share that was sealed to it.
    - For every version granted to the group while they were in it, that
      person plus the server host (which holds `W_v`) can open it. This
      rule is therefore server-enforced only.
    - Re-wraps do not change this: they exist for the members who stay
      and for newcomers.
    - The remedy is a new version (`coffer team edit`).

  — §9.4 asks for rotation and a knock rotation only for removal from the
  team. — Cost: none until plan 6.
- **Ruling P3-17 (state cost):** `State.Clone` shares each group's
  member map, and every write path clones the one map it changes before
  writing (copy on write). — `Apply` clones the state per entry, so a
  10 000-member group would otherwise multiply every entry's cost. —
  Cost: none.
- **Ruling P3-18 (an old key whose generator left):** `VerifyKey` needs a
  signer who is a current member.
  - Suppose a removed member generated the key of the previous rekey.
    Until the new key completes, members cannot use the old key's grants
    they have not cached, and the client says the group is being re-keyed.
  - Cached parts keep working.

  — Fail closed. It costs availability only, never secrecy. — Cost: a
  short outage of uncached group grants after such a removal.
- **Ruling P3-19 (orphaned grants):** a `GroupMembers` entry may remove
  every member who held the previous key. That happens in an on-call
  rotation that removes everyone and adds the new people.
  - When no current member holds a wrap of the latest complete key (the
    server's wrap index shows it), nobody can re-wrap.
  - In that case the server revokes the group's live grants, queuing
    `MailRevoked` to each requester. It then offers the key job with
    `From` = `NoRekey` to any member.
  - The new members request again.

  — Otherwise the group would stay at `CodeGroupKeyPending` for good. —
  Cost: a rotation of the whole group costs a re-request.

  **Decided (2026-12-15, the owner's standing rule: the most secure option):** as above.
- **Ruling P3-20 (adding members needs `k`):** a `GroupMembers` entry
  with any addition needs max(2, the highest `K` of the scope's
  standard and sensitive policies in `State.Policies`) distinct admin
  signatures of the scope. A removal-only entry needs 2.
  - Witnesses and `CheckProposal` enforce this through `Apply`.

  — An added member receives every live group grant. Without this rule,
  2 admins could add themselves or an accomplice to a group and open an
  item whose policy needs 3 approvals, with no help from the server host.
  That is a conflict between §9.1 (2 admins) and §6.5 (`k` approvers). —
  Cost: adding to a group in a `k` = 3 scope takes a third co-signer.

  **Decided (2026-12-15, the owner's standing rule: the most secure option):** as above.

### Pre-flight rulings (2026-12-16, against main 35c90d0)

The plan was written against f0543ce. PR #7 (team-preview and the
`shown` digest, `DescribeFields`, `dropGrant` and the unready cache,
`BornK`) and PR #8 (vault item types) merged since. These rulings
reconcile the plan with them and with the pre-flight scan.

- **Ruling PF3-1 (multi-signature co-signing):** a pending log entry
  collects co-signatures until its signature rule passes, and only then
  is it appended (new Task 2).
  - `teamlog` reports a shortfall of signers as `*SigsError{Have, Need}`,
    distinct from every other refusal. `teamlog.SigsNeeded` gives the
    count an entry needs on a state.
  - The server keeps the entry pending with the signatures so far. It
    appends the entry when `Apply` accepts it. Witnesses, `CheckProposal`
    and `Apply` check the full count, unchanged.
  - Each co-sign raises its own presence prompt. Its preview, and so its
    `shown` digest, names the signatures so far and the count needed.
  - Kinds that need 2 signatures behave exactly as today: the first
    co-signature appends them.
  - The signature list is bounded by `teamlog.MaxSigs` (16) and the entry
    by `proto.MaxPendingEntry`.

  — Without it, `coSignEntry` appends at the first co-signature, so a
  P3-20 add in a scope with `k` ≥ 3 can never apply. — Cost if wrong: one
  more wire response type, and a pending entry rewritten once per
  co-signature.
- **Ruling PF3-2 (group id):** the CLI draws a new group's 16-byte id
  once, with `crypto/rand`, and sends it as Arg `id` to both the
  team-preview and the real run. The agent refuses a `group-create`
  without a valid, non-zero `id`. — The two runs are separate calls. An
  id drawn by the agent would differ between them, so every
  `group create` would end in `ErrConflict`. — Cost: none.
- **Ruling PF3-3 (what prompts show for groups):**
  - `client.DescribeFields` covers the three group kinds. Each checked
    value is on a line of its own, ahead of chosen text: the change, the
    scope, the group id, the group name (quoted), "signatures needed: N",
    "effect: re-keys the group" for a removal, and each added or removed
    member's fingerprint followed by the quoted name.
  - `client.Describe` is bounded: at most 8 names per list, then
    "+N more".
  - A group approval's prompt shows these lines in its details: group
    id, member count now, `GroupRekey`, `GroupKeyHash`, and "uses shared
    by every member".

  — #7 binds the preview digest to these lines, and a 1024-member text
  must not flood the prompt reason or the audit. — Cost: none.
- **Ruling PF3-4 (requester outside the scope):** `checkApproval` does not
  check `inScope(Grantee)` for a group approval. The requester was
  checked at the first approval (`checkRequest`, `PrepareApprove`).
  Releases check the releasing member instead: a member of the scope
  and of the group, in the server's current state. — With the check, a
  requester who leaves the scope would end the grant for the whole
  group (P3-6: "need not stay one"). — Cost if wrong: a removed
  requester's grant outlives them for the other members, as designed.
- **Ruling PF3-5 (completion cache):**
  - `completeReady`'s `unreadyMark` gains the group's latest complete
    rekey (`NoRekey` when there is none; 0 for a personal grant). A group
    key that completes without a log entry therefore clears the mark.
  - `CodeGroupKeyPending` and `CodeGroupChanged` are never cached.
  - Every pending-grant drop in this plan uses `s.dropGrant`.
  `store.DropGroup` drops keys, wraps and re-wraps, never grants.

  — #7's mark is keyed on the log size, which a key completion does not
  change. — Cost: one more field in the mark.
- **Ruling PF3-6 (approvability):**
  `items.CheckGroupApprovable(st, scope, tier, group, need)` takes
  Need = max(policy `k`, epoch `K`) (P3-15). `team groups` has no epoch,
  so it counts against the policy `k` and says so. — Cost: none.
- **Ruling PF3-7 (persistence with the field):** the agent's `loadGrant`
  and `teamPersistLocked` carry `client.Grant.Group` in Task 9, the task
  that adds the field. — This is the global constraint "every caller in
  the same commit". — Cost: Task 9 touches `internal/agent`.
- **Ruling PF3-8 (pins):**
  - `ErrNotInGroup` → `CodeNotMember`, and Task 7's test expects that
    code.
  - Task 7 allows types 32–33, and Task 8 adds 34–37 with their
    handlers.
  - `team groups` prints "rekey N".
  - The e2e passes `--from`.
  - Server tests use the package's `fx` fixture.
  - Task 5 creates `items.combine`.
  - `Rerequest` gets new wording.
  - CLI tests stub `teamDial`.
  - Each package that needs a wipe-recording hook defines it in the
    task that first uses it.
  - `FuzzUnmarshalGroupKeyReq` exists.

  — The pre-flight scan. — Cost: none.
- **Ruling PF3-9 (requests raise no prompt):** `team request --group`
  gets no preview. `team-request` has no presence prompt today, and it
  is in neither `previewOps` (agent) nor `shownOps` (CLI). The approval
  is the gate. Adding a prompt later means editing `opTeamRequest` and
  both maps. — Cost: none.

## Global Constraints

- Go 1.25.4, module `coffer`.
- standard library plus vendored golang.org/x/{crypto,sys,term} only, no
  new dependencies (NIS2 / ISO 27001).
- network code only in internal/team/{transport,server,client (dial
  only),witness} and cmd/coffer-server. (The new `internal/team/groupkey`
  is network-free, so `nonet_test.go` needs no change.)
- tests never trigger a real Windows Hello / security-key prompt or a real
  TPM (soft backends).
- `go test -race` in WSL for team packages is part of done (the
  `race2.sh` pattern: clone into WSL, `GOTOOLCHAIN=local`,
  `CGO_ENABLED=1`).
- Windows CRLF checkout.
- spec §16: dummy secrets only in team trials until the external crypto
  review and pen test.
- Carried from plan 2 unchanged:
  - TLS 1.3 only, `X25519MLKEM768` only, ALPN `coffer/1`, no HTTP;
  - signed objects: `"coffer-team-v1" ‖ domain ‖ body`, canonical binary
    encoding, Ed25519 with the algorithm byte;
  - X-Wing plus HKDF-SHA-256 plus AES-256-GCM for every seal
    (`identity.SealTo`);
  - the §9.1 rules exactly as the spec's table;
  - the lock-safety rules (wipe before I/O, no network I/O under `s.mu`,
    secrets only through `withSecret` / `Keys.With`);
  - every decoder bounded and strict, with a `Fuzz…` target for each
    network decoder;
  - a task that changes a format updates every caller in the same commit
    and ends with `go build ./...` green;
  - no code outside `items.GrantKey` and `items.GroupGrantKey` combines
    shares into `a_v`;
  - wording: never "unbreakable" or "untraceable";
  - every task ends with `go vet ./...` and `go test ./...` green on
    Windows;
  - commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
    Never commit `.superpowers/` or `team-sharing-rulings.md`.
- **Added by this plan:**
  - New signature domains: `group/key`, `group/wrap` and `item/rewrap`.
    `item/approval` and `item/request` change their bodies in place
    (P3-2).
  - A group private key (a 32-byte X-Wing seed) is a team secret. It is
    opened only inside `Keys.With`, never stored, and wiped with
    `secmem.Wipe` before return, including on every error path.
  - Every client check of a group (membership, approver outside the
    group, key signer, `Rekey`) reads the client's verified state, never a
    server claim.
  - `top` is refused for groups (P3-1).
  - Every new presence prompt (group proposals, co-signs and group
    approvals) goes through #7's `teamConfirm` with `details`, one
    checked value per line, ahead of quoted chosen text, and with no
    clock-dependent text, so team-preview and the real run produce the
    same digest.

## Review Focus

1. **A re-key racing a grant use.** Member M opens a group grant while
   another member's re-key job is half uploaded.
   - The server keeps serving the approvals or re-wraps of the latest
     **complete** key and M's wrap of it. A half-built rekey is never
     mixed in.
   - `GroupGrantKey` refuses shares from two rekeys (`ErrOpen`).
   - After completion, the next use goes through the re-wraps.
   - Tests: Task 7 `TestRekeyRacesUse` and Task 8 `TestUseDuringRekey`
     (under `-race`).
2. **A member removed while a group grant is pending.**
   - The removal raises `Rekey`.
   - The pending grant is dropped, and the second approver gets
     `CodeGroupChanged`.
   - Once the new key completes, a fresh approval works.
   - The removed member's `FetchW` on any group grant gets `CodeNoGrant`
     at once, and its client drops cached parts at the next sync.
   - Tests: Task 6 `TestGroupPendingDroppedOnRemoval`,
     `TestRemovedMemberRefusedAtOnce`, and Task 8 `TestRemovedMemberDropsCache`.
3. **An approver who is in the grantee group.**
   - The approval is refused before the presence prompt (agent), by
     `ValidPending` (`ErrApproverInGroup`), and by the server.
   - An approver who joins the group after approving ends the grant for
     everyone (`Rerequest`).
   - Tests: Task 4 `TestApproverInGroup`, Task 6
     `TestGroupApprovalByMemberRefused`, Task 9 `TestAgentApproveInGroupNoPrompt`.
4. **A group in two scopes, and scope deletion.**
   - A group has one scope.
   - A request for an item of another scope is refused.
   - `scope delete` with a live group is refused.
   - A re-created scope has no groups.
   - A tombstoned id cannot be created again.
   - Tests: Task 1 `TestGroupScopeRules`, Task 4 `TestGroupGrantOtherScope`,
     and Task 6 `TestGroupRequestOtherScope`.
5. **Very large groups.**
   - A 10 000-member group is built in 10 entries of 1024 keys.
   - `Apply` stays cheap (copy on write).
   - Every wrap and re-wrap list fits one frame.
   - The `GroupGrants` list is capped.
   - A full re-key of 10 000 members completes through about 40 frames.
   - Tests: Task 1 `TestGroupBatchCap`, `BenchmarkApplyLargeGroup`; Task 5
     `TestGroupListsFitFrame`; Task 11 `TestRekeyTenThousand` (skipped
     under `-short`).

---

### Task 1: Groups in the team log

**Files:**
- Modify:
  - `internal/team/teamlog/entry.go`: the kinds, their names, the bodies
    and `MaxGroupBatch`.
  - `internal/team/teamlog/state.go`: `Group`, `State.Groups`, `Clone`,
    `apply`, the new rule functions, `memberRemove` and `scope` (delete
    refusal).
- Create: `internal/team/teamlog/group.go` (the rules and lookups)
- Test:
  - `internal/team/teamlog/group_test.go` (new);
  - `internal/team/teamlog/fuzz_test.go` (seeds; `FuzzGroupBodies`);
  - `internal/team/teamlog/bench_test.go` (`BenchmarkApplyLargeGroup`).

**Interfaces:**
- Consumes: the existing `world` test helpers in `state_test.go`.
- Produces:
  - `KindGroupCreate` (13), `KindGroupDelete` (14) and `KindGroupMembers`
    (15). Their names are `"group-create"`, `"group-delete"` and
    `"group-members"`.
  - `const MaxGroupBatch = 1024`.
  - Bodies, each with `Marshal` and `(*T).Unmarshal`:
    - `GroupCreate{Header; GroupID [16]byte; Scope, Name string}`;
    - `GroupDelete{Header; GroupID [16]byte}`;
    - `GroupMembers{Header; GroupID [16]byte; Add, Remove [][32]byte}`.
      Each list is strictly ascending, and the decoder refuses more than
      `MaxGroupBatch` keys in all.
  - `type Group struct{ ID [16]byte; Scope, Name string; Members map[[32]byte]bool; Rekey uint32; Deleted bool }`.
  - `State.Groups map[[16]byte]Group`, which includes the tombstones.
  - Lookups:
    - `func (st *State) Group(id [16]byte) (Group, bool)` returns live
      groups only;
    - `func (st *State) GroupByName(scope, name string) (Group, bool)`
      (case-insensitive);
    - `func (st *State) InGroup(id [16]byte, key [32]byte) bool`;
    - `func (st *State) GroupMembers(id [16]byte) [][32]byte` (sorted);
    - `func (st *State) GroupsOf(key [32]byte) [][16]byte` (live, sorted
      by id);
    - `func (st *State) ScopeGroups(scope string) []Group` (live, sorted
      by name).

- [ ] **Step 1: Write the failing tests** (`group_test.go`)
  - `TestGroupCreate`:
    - 2 admins of `ops` (a scope admin plus a team admin) create
      `ops/oncall`;
    - one signature → `ErrRule`;
    - a scope admin of another scope → `ErrRule`;
    - an unknown scope, a bad name, a name equal under `fold` to an
      existing group of `ops`, or a zero id → `ErrRule`;
    - the same name in another scope is accepted.
  - `TestGroupMembers`:
    - adds and removes apply;
    - a key that is not a member of the scope → `ErrRule`;
    - adding a present key or removing an absent one → `ErrRule`;
    - unsorted, duplicate or overlapping lists, or empty lists →
      `ErrRule`;
    - `Rekey` rises by exactly 1 for an entry with any removal, and not
      for an entry with adds only.
  - `TestGroupAddNeedsK`:
    - `ops` sensitive `k` = 3, with 4 admins;
    - an add entry with 2 signatures → `ErrRule`, and with 3 it applies;
    - a removal-only entry with 2 applies;
    - in a scope with default policies, 2 signatures suffice;
    - `CheckProposal` accepts the eligible proposer either way, and the
      required count shows in the error text;
    - a scope whose `K` is above `MaxSigs` (16) refuses every add
      entry, with "needs N signatures, more than 16". This fails closed
      and is listed in Task 12's §64.
  - `TestGroupBatchCap`:
    - an entry with 1024 keys applies;
    - the decoder refuses 1025;
    - the encoded 1024-key entry with `MaxSigs` signatures is under
      `proto.MaxPendingEntry` (assert the literal 64<<10 here: teamlog
      does not import proto).
  - `TestMemberRemoveLeavesGroups`:
    - `MemberRemove` from `ops` takes the key out of both of `ops`'s
      groups that hold it, and raises each one's `Rekey`;
    - a group of another scope is untouched.
  - `TestGroupScopeRules`:
    - `scope delete ops` with a live group → `ErrRule` ("still has
      groups");
    - after `group delete`, the scope delete is accepted;
    - a re-created `ops` has no groups;
    - `GroupCreate` with the tombstoned id → `ErrRule`;
    - `Group(id)` of a deleted group → false;
    - `GroupDelete` of a group with members is accepted.
  - `TestCloneGroupsCopyOnWrite`: after `Apply` of a `GroupMembers`
    entry, the old state's member map is unchanged, and a clone that is
    changed by hand leaves the original alone.
  - `TestCheckProposalGroup`: `CheckProposal` refuses a group entry from a
    proposer who is not eligible, and accepts an eligible one without
    signatures.
  - `FuzzGroupBodies`: the three `Unmarshal`s never panic, and accepted
    bodies re-marshal to the same bytes.
  - `BenchmarkApplyLargeGroup`: a group of 10 000 members (10 entries),
    then `Apply` of an unrelated entry. Report ns/op. The benchmark is an
    evidence row for Task 12.
  - `TestCloneSharesGroupMaps` (the guard for P3-17): after a clone, the
    clone's group member map is the original's (the same map, compared
    with `reflect.ValueOf(m).UnsafePointer()`). `testing.AllocsPerRun`
    of `Clone` with one 10 000-member group is within 16 allocations of
    its count with no group.
- [ ] **Step 2: Run** `go test ./internal/team/teamlog/` and see the tests fail.
- [ ] **Step 3: Implement.**
  - Each rule reads the state for all its checks before its first write
    (the existing `apply` contract).
  - `groupMembers` computes its signature count with P3-20's rule, using
    `st.Policy(scope, TierStandard/TierSensitive).K`.
  - `memberRemove` with a scope removes the key from that scope's live
    groups, cloning each changed map (P3-17).
  - `scope` delete checks `ScopeGroups`.
  - `genesis` initialises `Groups`.
- [ ] **Step 4: Run** `go test ./internal/team/teamlog/ ./internal/team/witness/`,
  plus `go test -fuzz=FuzzGroupBodies -fuzztime=30s ./internal/team/teamlog/`,
  and see them pass. The witness replays through `Apply`, so it enforces
  the new rules unchanged.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/teamlog
  git commit -m "feat(team): group entries, membership rules and re-key count in the team log" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 2: Multi-signature co-signing (PF3-1)

**Files:**
- Modify:
  - `internal/team/teamlog/state.go`: `checkSigs` returns `*SigsError`
    for a shortfall alone, plus the new `SigsNeeded`.
  - `internal/team/proto/pending.go`: `CoSignResult` and its bounded,
    strict decoder (a fixed 10-byte body).
  - `internal/team/store/pending.go`: `UpdatePending`.
  - `internal/team/server/pending.go`: `coSignEntry`.
  - `internal/team/client/governance.go`:
    - `PendingChange` gains `Signers` and `Need`;
    - `Pending` fills them;
    - `CheckCoSign` accepts a shortfall;
    - `CoSign` returns `CoSignResult`.
  - `internal/agent/team.go`:
    - `opTeamCosign` (the details, and Data `{"applied", "have", "need"}`);
    - `opTeamPending` (`PendingInfo` gains `Signed []string`, `Have`,
      `Need`).
  - `internal/cli/team.go`: `teamCosign` and `teamPrintPending`.
- Test:
  - `internal/team/teamlog/proposal_test.go`;
  - `internal/team/proto/pending_fuzz_test.go` (`FuzzUnmarshalCoSignResult`)
    and `proto_test.go` (round trip);
  - `internal/team/store/pending_test.go`;
  - `internal/team/server/pending_test.go`;
  - `internal/team/client/governance_test.go` (new);
  - `internal/agent/team_preview_test.go`;
  - `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: from Task 1, the P3-20 count in `groupMembers` (through
  `st.sigs`). The existing pending machinery: `proto.CoSignEntry`,
  `store.PendingEntry`, `client.PendingChange` and `CheckCoSign`.
- Produces:
  - `type SigsError struct{ What string; Have, Need int }`. Its `Error`
    reads "WHAT: needs N distinct signers, has H", and `Unwrap` gives
    `ErrRule`, so existing `errors.Is(err, ErrRule)` callers are
    unchanged.
    - `checkSigs` returns it only when every present signature is in
      order, eligible and valid, the proposer signed, and `Have` <
      `Need`.
    - Every other failure keeps its current error.
  - `func SigsNeeded(st *State, kind Kind, body []byte) (int, error)`:
    the distinct signers the entry needs on `st`, the count `apply` would
    demand, read through the trial path that `CheckProposal` uses.
  - `proto.CoSignResult{Index uint64; Have, Need uint8}`, the
    `TypeCoSignEntry` response. It replaces `proto.Index` there only
    (`AppendLog` keeps `Index`). The decoder refuses `Have` or `Need`
    above `MaxSigs`, and `Index` 0 with `Have` ≥ `Need`:
    - `Index` 0: still pending with `Have` of `Need` signatures;
    - non-zero: the log index it was appended at.
  - `func (s *Store) UpdatePending(id [32]byte, entry []byte) error`
    rewrites the entry bytes atomically (`writeAtomic`), keeping
    `Created` and `Proposer`. `ErrNotFound` if the entry is gone.
  - `coSignEntry`:
    - the signature is added and the signers are sorted;
    - the same admin co-signing twice → `CodeSameSigner`;
    - `MaxSigs` reached without passing → `CodeRefused`;
    - then `appendEntry`.
    - A refusal whose error is a `*SigsError` with `Have` < `Need`
      stores the entry with the new signature (`UpdatePending`) and
      answers `CoSignResult{0, Have, Need}`.
    - Any other refusal is returned as today.
  - `client.PendingChange` gains `Signers [][32]byte` (sorted, the
    proposer included) and `Need int` (`SigsNeeded` on the verified
    state, never the server's word).
  - `CheckCoSign` refuses an admin who already signed (`ErrSameAdmin`).
    It accepts an `Apply` refusal that is a `*SigsError` with `Have` + 1
    ≤ `Need`, and refuses any other.
  - `func (c *Client) CoSign(ctx, pc) (proto.CoSignResult, error)`.
  - The agent's `opTeamCosign` details gain, ahead of the existing lines:
    - "signatures: H of N with yours";
    - "signed by: " plus each signer's fingerprint, then quoted names
      at the end.
    - These lines enter the `shown` digest, so a co-signature that lands
      between the preview and the run gives `ErrConflict`.
  - CLI:
    - `team cosign` prints "Co-signed: H of N signatures; N−H more admins
      must co-sign" or "Applied at log index I";
    - `team pending` shows "signatures H/N" per change.

- [ ] **Step 1: Write the failing tests**
  - teamlog `TestSigsError`:
    - a 2-signature kind with the proposer alone → `*SigsError{Have 1,
      Need 2}`, and `errors.Is(err, ErrRule)`;
    - a bad, unsorted or ineligible signature → not a `*SigsError`;
    - `SigsNeeded` is 2 for a scope create, and 3 for a group add in a
      scope whose sensitive `k` is 3.
  - store `TestUpdatePending`: the rewrite survives `Open`; `Created` is
    kept; a missing id → `ErrNotFound`.
  - server `TestCoSignThree`, with a group add needing 3 of 4 admins
    (`fx`):
    - after the first co-sign: `CoSignResult{0, 2, 3}`, the log
      unchanged, and `TypePending` shows 2 signatures;
    - the same co-signer again → `CodeSameSigner`;
    - the third admin → appended, and `Index` = the new log size;
    - a witness replay accepts the head.
  - server `TestCoSignTwoUnchanged`: every existing 2-signature kind is
    appended at the first co-signature, and the existing
    `TestProposeCoSign`, `TestPendingRules` and
    `TestPendingIneligibleCoSigner` pass unchanged (apart from the
    response type).
  - server `TestCoSignThreeRefusedWithTwo`: with 2 signatures, a forged
    `AppendLog` of the entry → `CodeRefused` ("needs 3 distinct
    signers, has 2").
  - client `TestCoSignPartial`:
    - `Pending` reports `Signers` and `Need` from the verified state;
    - a server that claims `Need` 2 for a `k` = 3 add changes nothing;
    - a second admin's `CoSign` returns pending, and a third returns
      applied.
  - agent `TestCosignPreviewSignatures`:
    - the team-preview Details hold "signatures: 2 of 3 with yours" and
      the signer lines;
    - a co-signature added between the preview and the run → the run
      with `shown` gets `ErrConflict`, and nothing is signed.
  - CLI `TestTeamCosignPartial`: stub `teamDial`; the fake answers
    `team-preview` and then `{"applied":false,"have":2,"need":3}`; the
    output contains "Co-signed: 2 of 3 signatures".
  - `FuzzUnmarshalCoSignResult`.
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./internal/cli/`
  and see the new tests fail.
- [ ] **Step 3: Implement.** The pending entry keeps its id
  (`EntryHash(kind, body)` does not cover the signatures).
  `PendingList` already carries the entry with its signatures, so it
  does not change.
- [ ] **Step 4: Run** `go build ./... && go vet ./... && go test ./...`,
  `go test -race` (WSL) on the server and the client, and 30 s of
  `FuzzUnmarshalCoSignResult`, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent internal/cli
  git commit -m "feat(team): pending log entries collect co-signatures until their rule passes" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 3: Group keys and wraps (`internal/team/groupkey`)

**Files:**
- Create: `internal/team/groupkey/groupkey.go`
- Modify: `internal/team/identity/identity.go`, adding `OpenSeed`, which
  `Identity.Open` now calls
- Test:
  - `internal/team/groupkey/groupkey_test.go`;
  - `internal/team/groupkey/fuzz_test.go`;
  - `internal/team/identity/identity_test.go` (`TestOpenSeed`).

**Interfaces:**
- Consumes:
  - from Task 1: `st.Group`, `st.InGroup` and `st.GroupMembers`;
  - `identity.SealTo`, `xwing.NewKeyFromSeed` and `wire.Sign`.
- Produces:
  - `func identity.OpenSeed(seed []byte, info string, sealed []byte) ([]byte, error)`.
  - `const DomainKey = "group/key"`, `DomainWrap = "group/wrap"`;
    `ClassMember uint8 = 1`, `ClassTop uint8 = 2`.
  - `type Key struct{ TeamID, GroupID [16]byte; Rekey uint32; Class uint8; Public []byte; Generator [32]byte }`
    with `Marshal`, `UnmarshalKey`, `func (k Key) Hash() [32]byte`
    (SHA-256 of "coffer group key\x00" ‖ body) and `MaxSignedKey`.
  - `type Wrap struct{ TeamID, GroupID [16]byte; Rekey uint32; KeyHash [32]byte; Member, Wrapper [32]byte; Sealed []byte }`
    with `Marshal`, `UnmarshalWrap` and `MaxSignedWrap`.
    - `Sealed` = `SealTo(member.Enc, info, seed)`;
    - info = "coffer group wrap\x00" ‖ team ‖ group ‖ U32(rekey) ‖
      keyHash ‖ member.
  - `type Private struct` (unexported seed) with:
    - `func (p *Private) Key() Key`;
    - `func (p *Private) Open(info string, sealed []byte) ([]byte, error)`;
    - `func (p *Private) Wipe()`.
  - `func New(st *teamlog.State, group [16]byte, me *identity.Identity, rnd io.Reader) (wire.Signed, *Private, error)`:
    `me` must be a current member. It uses `Class` = `ClassMember` and
    `Rekey` = the state's.
  - `func NewWrap(p *Private, me *identity.Identity, member identity.Public) (wire.Signed, error)`.
  - `func VerifyKey(st *teamlog.State, s wire.Signed) (Key, error)`:
    - the domain and a strict body;
    - the signer is the generator and a current member of a live group of
      st's team;
    - `Rekey` ≤ the group's;
    - `Class` 1 (2: `ErrNotImplemented`; anything else: `ErrMalformed`);
    - the public key is 1216 bytes and accepts an encapsulation.
  - `func VerifyWrap(st *teamlog.State, k Key, s wire.Signed) (Wrap, error)`:
    the signer is the wrapper and a current member, the member is a
    current member, and the team, group, rekey and `KeyHash` are `k`'s.
  - `func OpenWrap(k Key, w Wrap, me *identity.Identity) (*Private, error)`:
    `w.Member` must be `me`. It opens the seed, derives the public key and
    compares it with `k.Public` (`ErrKeyMismatch`), wiping on every error.
  - Errors: `ErrMalformed`, `ErrNotMember`, `ErrKeyMismatch`,
    `ErrNotImplemented` and `ErrStale` (a `Rekey` above the state's).
  - The wipe hook (PF3-8): `var wipe = secmem.Wipe`, package-local. Every
    wipe in groupkey goes through it, and tests swap it for a recorder.
  - P3-4 as used here: `VerifyKey` accepts a `Rekey` at or below the
    group's. Callers demand the current one for new approvals and jobs
    (Task 8 `GroupKey`, Task 7 `putGroupKey`), and accept an older
    complete one only to open grants made or re-wrapped at it (Task 8
    `useGrant`).

- [ ] **Step 1: Write the failing tests**
  - `TestOpenSeed`: `OpenSeed(id.EncSeed, …)` equals `id.Open`; a wrong
    seed → `ErrOpen`.
  - `TestKeyRoundTrip`: `New` → `VerifyKey` OK; `NewWrap` to two members
    → `VerifyWrap` and `OpenWrap` give the same public key; `Open`
    decrypts a `SealTo(k.Public, …)`.
  - `TestVerifyKeyRefuses`, one case each:
    - the signer is not in the group, or was removed (state after
      removal);
    - `Rekey` above the state's → `ErrStale`;
    - another team or group;
    - `Class` 2 → `ErrNotImplemented`, and 3 → `ErrMalformed`;
    - a 1215-byte public key;
    - a deleted group.
  - `TestWrapMismatch`: a member signs a wrap whose seed is not the key's
    → `OpenWrap` returns `ErrKeyMismatch`, and the seed buffer is wiped
    (the `wipe` hook records each slice passed to it, and the test checks
    that the opened seed's slice is among them and is all zero).
  - `TestWrapForNonMember`: `VerifyWrap` with `Member` outside the group →
    `ErrNotMember`.
  - Fuzz: `FuzzUnmarshalKey` and `FuzzUnmarshalWrap`.
- [ ] **Step 2: Run** `go test ./internal/team/groupkey/ ./internal/team/identity/`
  and see them fail.
- [ ] **Step 3: Implement.** The seed is read with `io.ReadFull(rnd, 32)`.
  HKDF info strings are built with fixed-width fields only, so each
  concatenation parses one way.
- [ ] **Step 4: Run** the tests, `go vet ./...` and 30 s of each fuzz
  target, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/groupkey internal/team/identity
  git commit -m "feat(team): group key records and member wraps" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 4: Group grants in `items` (format change, all callers)

**Files:**
- Modify:
  - `internal/team/items/grant.go`:
    - `Approval` and `Request` fields;
    - `checkApproval` (the group branch);
    - `ValidPending` (the group fields in `Grant`);
    - `commonPart` (unchanged code; the new fields are covered).
  - Callers that construct requests and approvals:
    - `internal/team/client/client.go` (`Request` gains `group`);
    - `internal/agent/team.go` (passes the zero group).
- Create: `internal/team/items/group.go`
- Test:
  - `internal/team/items/group_test.go`;
  - `internal/team/items/fuzz_test.go` (`FuzzUnmarshalRewrap`, seeds);
  - `internal/team/items/malicious_test.go` (group cases).

**Interfaces:**
- Consumes: from Task 3, `groupkey.Key`, `Private`, `VerifyKey`, `ClassMember`.
- Produces:
  - `Request` gains `Group [16]byte`, where zero means a personal
    request. `VerifyRequest` additionally requires a non-zero group to be
    live in st with the requester as a member (`ErrNotInGroup`).
  - `Approval` gains `Group [16]byte`, `GroupRekey uint32` and
    `GroupKeyHash [32]byte`. `Grant` gains the same three fields.
  - `func GroupKeyClass(tier Tier) (uint8, error)`: standard and
    sensitive → `groupkey.ClassMember`; top → `ErrNotImplemented` (the
    P3-1 seam).
  - `func ApproveGroup(ver Version, def ShareDef, rec ShareRecord, approver *identity.Identity, gk groupkey.Key, app Approval) (wire.Signed, error)`:
    - `ShareToGrantee` = `SealTo(gk.Public, groupShareInfo, x‖y)`;
    - `groupShareInfo` = label("coffer team group share\x00", ctx,
      grantID, group, U32(epoch), U32(rekey), keyHash);
    - `app.Grantee` must be set by the caller to the requester's key id.
      `ApproveGroup` computes `GrantID` = `GrantIDFor(TeamID, RequestID,
      ItemID, app.Grantee, V)` itself, as `Approve` does.
  - `DomainRewrap = "item/rewrap"`.
  - `type Rewrap struct{ TeamID, GrantID, ItemID [16]byte; V uint64; Approver [32]byte; Group [16]byte; Rekey uint32; KeyHash [32]byte; Rewrapper [32]byte; Sealed []byte }`
    with `Marshal`, `UnmarshalRewrap` and `MaxSignedRewrap`.
    - `Sealed` = `SealTo(to.Public, rewrapInfo, x‖y)`;
    - `rewrapInfo` = label("coffer team group rewrap\x00", ctx, grantID,
      approver, U32(rekey), keyHash).
  - `func NewRewraps(ver Version, g Grant, from *groupkey.Private, fromRewraps []Rewrap, to groupkey.Key, me *identity.Identity) ([]wire.Signed, error)`:
    one per approval. Each share is opened from the approval, or from the
    matching re-wrap when `from`'s rekey is above `g.GroupRekey`, sealed
    to `to`, signed, and wiped.
  - `func VerifyRewrap(st *teamlog.State, g Grant, to groupkey.Key, s wire.Signed) (Rewrap, error)`:
    the signer is the re-wrapper and a current member, and the fields are
    `g`'s and `to`'s, with an approver of `g`.
  - `func GroupGrantKey(ver Version, g Grant, gp *groupkey.Private, rewraps []Rewrap) ([]byte, error)`:
    - with `gp.Key().Rekey == g.GroupRekey`, it opens the approvals'
      shares;
    - otherwise it needs exactly one re-wrap per approval, all at
      `gp`'s rekey and key hash (`ErrOpen` for a mix);
    - then the same combine as `GrantKey`. The caller wipes the result.
  - `func combine(shares [][]byte) ([]byte, error)` (PF3-8), unexported
    and created here. It is extracted from `GrantKey`, which now calls
    it: `shamir.Combine` with the `ErrSharesCorrupt` wrap (P2-20). Its
    comment, and `GrantKey`'s "the only code that combines", name
    `GrantKey` and `GroupGrantKey` as its two callers.
  - `func CheckGroupApprovable(st *teamlog.State, scope string, tier Tier, group [16]byte, need int) error`
    (PF3-6):
    - `CheckApprovable` first;
    - then the group must be live and in `scope` (`ErrNoGrant`);
    - then the scope's admins outside the group must number at least
      `need` = max(policy `k`, the epoch's `K`) (`ErrGroupNoApprovers`,
      P3-15).
  - `checkApproval` group branch (non-zero `Group`):
    - the group is live in st, and its scope is `ver.Scope` (`ErrNoGrant`);
    - `GroupKeyClass(ver.Tier)`;
    - rights `use` only (`ErrNoGrant`);
    - the approver is not in the group (`ErrApproverInGroup`);
    - `inScope(st, ver.Scope, app.Grantee)` is **not** checked (PF3-4):
      the requester was checked at the first approval and need not stay
      in the scope or the group (P3-6). The personal branch keeps the
      check. Releases check the releasing member (Task 6 `fetchW`);
    - `GroupRekey` ≤ the group's `Rekey`.

    A personal approval (zero `Group`) must have a zero `GroupRekey` and
    `GroupKeyHash`.
  - New errors: `ErrApproverInGroup`, `ErrGroupNoApprovers` and
    `ErrNotInGroup`.

- [ ] **Step 1: Write the failing tests** (`group_test.go`, with a
  two-scope world and a group `ops/oncall` of members M1, M2):
  - `TestGroupGrantOpens`, for `k` ∈ {1,2}: approvals sealed to the group
    key; M1's `OpenWrap` plus `GroupGrantKey` plus `W` opens; so does
    M2's.
  - `TestApproverInGroup`:
    - an approval by an admin in the group → `ErrApproverInGroup`;
    - a valid grant becomes `ErrApproverInGroup` from `ValidGrant` after
      a state in which the approver joined the group.
  - `TestGroupGrantOtherScope`: a group of `dev` on an item of `ops` →
    `ErrNoGrant`.
  - `TestGroupTop`: `GroupKeyClass(TierTop)` → `ErrNotImplemented`; an
    approval on a top version → `ErrNotImplemented`.
  - `TestGroupEditRefused`: rights edit → `ErrNoGrant`.
  - `TestRewrapChain`: re-key 0 → 1 → 2 (a member removed each time):
    - `NewRewraps` from 0 to 1 and then from 1 to 2;
    - a member at rekey 2 opens with the rekey-2 re-wraps alone;
    - the removed member's rekey-0 key opens nothing at rekey 2;
    - a mix of rekey-1 and rekey-2 re-wraps → `ErrOpen`.
  - `TestRewrapVerify`: a re-wrapper outside the group, another grant id,
    a non-approver, or the wrong key hash → refused.
  - `TestCorruptRewrap`: a member's re-wrap carrying random bytes →
    `OpenVersion` returns `ErrSharesCorrupt` (P2-17 attribution: the
    re-wrapper's key id is in the `Rewrap`).
  - `TestCheckGroupApprovable`:
    - 3 admins, 2 of them in the group, need 2 → `ErrGroupNoApprovers`;
    - with 1 in the group → OK;
    - policy `k` 2 but epoch `K` 3 (need 3), with 1 in the group →
      `ErrGroupNoApprovers`.
  - `TestGroupGrantRequesterLeftScope` (PF3-4): the requester M1 is
    removed from `ops` after the grant completes. `ValidGrant` still
    accepts the group grant, and M2 still opens it. A personal grant to
    M1 fails with `ErrNotMember`, as today.
  - `TestGrantKeyUsesCombine`: the existing `GrantKey` tests pass
    unchanged after the extraction (run, no new assertion needed), and
    a duplicate-x share set → `ErrSharesCorrupt` from both `GrantKey`
    and `GroupGrantKey`.
  - `TestPersonalApprovalGroupFieldsZero`: a personal approval with a
    non-zero `GroupRekey` → `ErrNoGrant`.
  - `TestMaliciousClientGroup` (`malicious_test.go`):
    - a scope admin outside the group, with its own share and `W`, and
      every approval (which an admin can read through `GetGrant`), cannot
      open;
    - a removed member with its old wrap and the current re-wraps cannot
      open.
  - Fuzz: `FuzzUnmarshalRewrap`, and seeds for group approvals and
    requests in the existing approval and request fuzzers.
- [ ] **Step 2: Run** `go test ./internal/team/items/` and see them fail.
- [ ] **Step 3: Implement**, then update every caller. `client.Request`
  becomes `Request(ctx, item, group [16]byte, want, reason)`. The agent
  passes the zero group until Task 9.
- [ ] **Step 4: Run** `go build ./... && go vet ./... && go test ./...`
  and see it green.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent
  git commit -m "feat(team): group approvals, re-wraps and group grant keys" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 5: Protocol messages and storage for groups

**Files:**
- Create:
  - `internal/team/proto/groups.go`;
  - `internal/team/store/groups.go`.
- Modify:
  - `internal/team/proto/proto.go`: types, `maxBody`, codes,
    `GrantView` (rewraps) and `PendingGrant` (group).
  - `internal/team/store/store.go`: `Grant` and `grantMeta` gain the
    group, the encoders, and `index` (calls `indexGroups`).
- Test:
  - `internal/team/proto/groups_fuzz_test.go`;
  - `internal/team/proto/proto_test.go` (`TestGroupListsFitFrame`);
  - `internal/team/store/groups_test.go`.

**Interfaces:**
- Consumes: Tasks 3–4 (the `Max…` sizes of the signed objects).
- Produces:
  - proto types:
    - `TypeGroupGrants uint16 = 32`: body `GroupGrantsReq{After [16]byte}`
      (`maxBody` 16; the ids after `After`, ascending; zero means from the
      start); response `GroupGrantList{IDs [][16]byte; More bool}`;
    - `TypeGetGroupKey uint16 = 33`: `GroupKeyReq{Group [16]byte; Rekey uint32}`,
      where `LatestRekey = 0xffffffff` asks for the latest complete key;
      response `GroupKeyView{Key []byte; Complete bool; Wrap []byte}`
      (the caller's wrap, empty if none);
    - `TypeGroupJobs uint16 = 34`: empty body; response `GroupJobList{Jobs []GroupJob}`,
      where `GroupJob{Kind uint8 /*1 key, 2 wrap*/; Group [16]byte; Rekey uint32; From uint32; Missing [][32]byte}`.
      `From` is the latest complete earlier rekey, or `NoRekey` =
      0xffffffff;
    - `TypePutGroupKey uint16 = 35`: `Blob` of a signed `groupkey.Key`;
    - `TypePutGroupWraps uint16 = 36`: `WrapList{Group [16]byte; Rekey uint32; Wraps [][]byte}`;
    - `TypePutRewraps uint16 = 37`: `RewrapList{Grant [16]byte; Rekey uint32; Rewraps [][]byte}`.
  - Each type has its decoder, `maxBody` entry and `Marshal`.
  - Constants: `MaxGroupGrants = 4096`, `MaxWrapBatch = 256` and
    `MaxGroupJobs = 64`.
  - Codes: `CodeGroupKeyPending uint16 = 28` and `CodeGroupChanged uint16 = 29`.
    `CodeGroupChanged` is added to `Retryable`.
  - `GrantView` gains `RewrapRekey uint32; Rewraps [][]byte`.
    `PendingGrant` gains `Group [16]byte`.
  - store:
    - `Grant` gains `Group [16]byte; GroupRekey uint32`, and
      `encodeGrantMeta` / `decodeGrantMeta` carry them;
    - `type GroupKeyRec struct{ Rekey uint32; KeyHash [32]byte; Signed []byte; Generator [32]byte; Started int64; Complete bool }`;
    - `func (s *Store) PutGroupKey(group [16]byte, rec GroupKeyRec) error`
      returns `ErrExists` if an attempt is stored at that rekey and not
      abandoned. The store keeps no clock: the server decides when an
      attempt is too old and calls `AbandonGroupKey` (Task 7);
    - `func (s *Store) GroupKey(group [16]byte, rekey uint32) (GroupKeyRec, error)`;
    - `func (s *Store) LatestGroupKey(group [16]byte) (GroupKeyRec, error)`
      returns the latest complete key;
    - `func (s *Store) PutGroupWraps(group [16]byte, rekey uint32, keyHash [32]byte, wraps map[[32]byte][]byte) (added int, err error)`:
      the first wrap per member wins, and each call writes one atomic file
      (P3-13);
    - `func (s *Store) GroupWrap(group [16]byte, rekey uint32, member [32]byte) ([]byte, error)`;
    - `func (s *Store) GroupWrapped(group [16]byte, rekey uint32) map[[32]byte]bool`;
    - `func (s *Store) PutRewraps(grant [16]byte, rekey uint32, signed [][]byte) error`
      (`ErrExists` on a second write);
    - `func (s *Store) Rewraps(grant [16]byte, rekey uint32) ([][]byte, error)`;
    - `func (s *Store) CompleteGroupKey(group [16]byte, rekey uint32) error`
      drops the older rekeys' keys, wraps and re-wraps;
    - `func (s *Store) AbandonGroupKey(group [16]byte, rekey uint32) error`;
    - `func (s *Store) DropGroup(group [16]byte) error` drops the group's
      keys, wraps and re-wraps, never a grant (PF3-5: the server drops
      grants itself, through `s.dropGrant`);
    - `func (s *Store) GroupKeys() []GroupKeyRef`, where `GroupKeyRef{Group [16]byte; Rec GroupKeyRec}`
      covers every stored attempt and is used by tick;
    - `func (s *Store) GroupGrants(group [16]byte) []Grant` returns
      complete grants' metadata.

- [ ] **Step 1: Write the failing tests**
  - `TestGroupListsFitFrame`: a `WrapList` of `MaxWrapBatch` wraps at
    `groupkey.MaxSignedWrap`, a `RewrapList` of `items.MaxShares` re-wraps,
    a `GroupGrantList` of `MaxGroupGrants`, and a `GrantView` with
    `MaxShares` approvals plus as many re-wraps. Each is ≤ `MaxFrame` −
    32 KiB.
  - `TestGroupMessagesRoundTrip`, and strictness tests: unsorted
    `GroupGrantList` ids, a job kind other than 1 or 2, a `Missing` list
    over `MaxWrapBatch`, and trailing bytes.
  - store `TestGroupKeyLifecycle`:
    - put an attempt, then a second attempt at the same rekey →
      `ErrExists`;
    - abandon, then a new attempt is accepted;
    - wraps: the first write per member wins;
    - complete, then the older rekeys are gone and `LatestGroupKey` is
      the new one;
    - reopen the store (`Open`), and every index is the same.
  - `TestGroupWrapsCrash`: a kill point (`testHook`) during a wrap batch →
    after `Open`, the batch is either all present or absent.
  - `TestGrantMetaGroup`: a grant with a group round-trips through `Open`.
  - Fuzz, one target per new decoder (PF3-8):
    - `FuzzUnmarshalGroupGrantsReq`;
    - `FuzzUnmarshalGroupGrantList`;
    - `FuzzUnmarshalGroupKeyReq`;
    - `FuzzUnmarshalGroupKeyView`;
    - `FuzzUnmarshalGroupJobList`;
    - `FuzzUnmarshalWrapList`;
    - `FuzzUnmarshalRewrapList`.

    `PutGroupKey`'s body reuses `Blob` and its existing fuzzer. Add
    seeds with the new fields to the existing `GrantView` and
    `PendingGrant` fuzzers and to `TestRoundTrips`.
- [ ] **Step 2: Run** `go test ./internal/team/proto/ ./internal/team/store/`
  and see them fail.
- [ ] **Step 3: Implement.** The layout is
  `groups/<gid>/<rekey>/{key,complete,w-NNNNNN}` and
  `grants/<id>/rw-<rekey>`, each file written with `writeAtomic`.
  - New read caps (`maxSmallFile`, 64 KiB, is too small for them):
    - `maxGroupKeyFile` = 4 + 32 + 4 + `groupkey.MaxSignedKey` + 32 + 8;
    - `maxWrapBatchFile` = 4 + `proto.MaxWrapBatch`·(32 + 4 +
      `groupkey.MaxSignedWrap`), about 360 KiB;
    - `maxRewrapFile` = 4 + `items.MaxShares`·(4 + `items.MaxSignedRewrap`).
  - `maxGrantMeta` grows by 16 + 4 (group id and rekey).
- [ ] **Step 4: Run** the tests, `go build ./...`, `go test -race` (WSL)
  on `internal/team/store`, and 30 s of each fuzz target, and see them
  pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/proto internal/team/store
  git commit -m "feat(team): protocol messages and storage for group keys, wraps and re-wraps" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 6: Server: group requests, approvals and releases

**Files:**
- Modify `internal/team/server/ops.go`:
  - `itemErr` (new mappings);
  - `postRequest` (group checks);
  - `checkRequest` (requester in the group);
  - `postApproval` (group rekey and key checks);
  - `pendingStale` (a group rekey moved, or the group was deleted);
  - `completeGrant` (`MailGrant` to the requester only, as today);
  - `completeReady` and `unreadyMark` (PF3-5);
  - `getGrant` (visibility for group members, plus re-wraps);
  - `revoke` (the requester or the scope's admins; its queue-and-deliver
    block becomes `revokeGrant`);
  - `fetchW` (the group branch).
- Modify `internal/team/server/server.go`: `allowed[classMember]` gains
  types 32 and 33 only (PF3-8; Task 7 adds 34–37 with their handlers).
- Create `internal/team/server/groups.go`: `groupGrants`, `getGroupKey`
  and `currentGroupKey`.
- Test:
  - `internal/team/server/groups_test.go`, on the package's own `fx`
    fixture (`newFx`, `f.team`, `f.apply(mkEntry(...))`, `f.setPolicy`,
    `f.putItem`, `f.storeRequest`, `f.mkApprovalFor`; see `k2()` in
    grants_test.go), with the group entries applied through the log;
  - `internal/team/server/export_test.go` (`PutGroupKeyForTest`).

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces:
  - `itemErr` mappings:
    - `ErrApproverInGroup` → `CodeSelfApproval`, with the message "an
      approver may not be in the grantee group";
    - `ErrGroupNoApprovers` → `CodeStuck`;
    - `ErrNotInGroup` → `CodeNotMember`.
  - `func (s *Server) currentGroupKey(group [16]byte) (store.GroupKeyRec, groupkey.Key, *proto.Error)`:
    the complete key at the group's current `Rekey` in `s.cur`, or else
    `CodeGroupKeyPending`.
  - `postRequest` for a group request: `VerifyRequest`'s `ErrNotInGroup`
    → `CodeNotMember` (through `itemErr`). A group whose scope is not the
    item's scope → `CodeRefused` ("the group is not of the item's
    scope"), checked in `postRequest` against the item's current version.
  - `postApproval` for a group approval, after the existing steps:
    1. `CheckGroupApprovable(..., need)` with need = max(policy `k`, the
       stored epoch def's `K`) (PF3-6);
    2. `app.GroupRekey` must be the current rekey (`CodeGroupChanged`);
    3. `app.GroupKeyHash` must be the complete key's hash
       (`CodeGroupChanged`), or else `CodeGroupKeyPending`.
  - `completeGrant` for a group grant repeats steps 2 and 3 against
    `s.cur` and the current complete key.
  - `completeReady` (PF3-5):
    - `unreadyMark` gains `gkey uint32`: the group's latest complete
      rekey, `proto.NoRekey` when there is none, and 0 for a personal
      grant;
    - `CodeGroupKeyPending` and `CodeGroupChanged` are never cached, as
      `CodeFull` and `CodeNotFound` are not;
    - every pending-grant drop in this task (`pendingStale`, `revoke`)
      goes through `s.dropGrant`.
  - `func (s *Server) revokeGrant(g store.Grant) *proto.Error`: the
    `store.Revoke`, `QueueOut(MailRevoked)`, `deliver` and `DropOut`
    sequence that `revoke` runs today, moved into one helper.
    `revoke` calls it, and Task 7's P3-19 revocation calls it.
  - `fetchW` for a group grant (PF3-4): one body, with only the identity
    check branching. A personal grant keeps `g.Grantee == ss.id`. A group
    grant needs the caller to be a member of the grant's scope and of
    its group in `s.cur`, otherwise `CodeNoGrant`. `W` is sealed to the
    caller, and the release records the caller.
  - `pendingGrants` fills `PendingGrant.Group`.
  - `getGrant` returns a complete group grant to any current member of
    the group. With `RewrapRekey` = the latest complete rekey when that is
    above the grant's `GroupRekey`, it also returns the re-wraps at that
    rekey.
  - `groupGrants`: the caller's live groups' complete, unrevoked,
    unexpired grant ids on the current version, ascending after the
    request's `After`, at most `GroupGrantsPage`, with `More`.
    `var GroupGrantsPage = proto.MaxGroupGrants` is exported, as
    `InviteKeyLife` is, so that loopback client tests (Task 8) can lower
    it. Values above `MaxGroupGrants` are treated as `MaxGroupGrants`.
  - `getGroupKey`:
    - the key record goes to group members and to the admins of the
      group's scope;
    - the wrap goes to its member only;
    - anyone else gets `CodeNotFound`.

- [ ] **Step 1: Write the failing tests** (`groups_test.go`):
  - `TestGroupGrantFlow`:
    - M1 requests for `oncall`, and A approves;
    - M2, who did not request, gets the id from `GroupGrants`, reads it
      with `GetGrant`, and `FetchW` releases `W` sealed to M2;
    - the release records M2;
    - the requester got exactly one `MailGrant`, and M2 got none.
  - `TestGroupRequestNotMember`: a request for a group the requester is
    not in → `CodeNotMember`.
  - `TestGroupRequestOtherScope`: a `dev` group on an `ops` item →
    `CodeRefused`.
  - `TestGroupRequesterLeftScope` (PF3-4): after the grant completes, M1
    (the requester) is removed from `ops`. M1's `FetchW` → `CodeNoGrant`,
    and M2's `FetchW` still releases `W`.
  - `TestGroupUnreadyClearedByKey` (PF3-5): the group's key is made
    incomplete with `PutGroupKeyForTest`, and `completeReady` refuses a
    pending group grant (`CodeGroupKeyPending`). It is not marked
    (`completeReadHook` counts a read at every tick). After the key
    completes, with no log entry, the next tick completes the grant.
  - `TestUnreadyGrantNotRetried` and `TestUnreadyGrantRecreated` pass
    unchanged (personal grants: `gkey` 0).
  - `TestGroupApprovalByMemberRefused` → `CodeSelfApproval`.
  - `TestGroupApprovalNoKey`: a group whose current rekey has no complete
    key → `CodeGroupKeyPending`.
  - `TestGroupPendingDroppedOnRemoval`:
    - `k` = 2, A approves, then M2 is removed from the group;
    - B's joining approval → `CodeGroupChanged`;
    - tick drops the pending grant.
  - `TestRemovedMemberRefusedAtOnce`: the removal entry is appended, and
    M2's next `FetchW` and `GetGrant` → `CodeNoGrant` / `CodeNotFound`,
    before any re-key.
  - `TestGroupSharedUses`: `Uses` 1; M1 fetches, then M2 → `CodeExhausted`.
  - `TestGroupGrantRevoke`:
    - the requester or an admin may revoke, and another member gets
      `CodeNotAdmin`;
    - after revocation, `GroupGrants` omits it.
  - `TestGroupDeletedGrantsStop`: after `group delete`, `FetchW` →
    `CodeNoGrant`, and `GroupGrants` is empty.
  - `TestGetGroupKeyVisibility`:
    - an outsider → `CodeNotFound`;
    - an admin gets the key with no wrap;
    - a member gets its own wrap only.
- [ ] **Step 2: Run** `go test ./internal/team/server/` and see them fail.
- [ ] **Step 3: Implement.** Tests use the `fx` helpers named under
  Files, plus a test-only `PutGroupKeyForTest(t, s, group, rekey,
  complete bool)` in `export_test.go`. It installs a key record and
  stays for tests that do not need a real re-key.
- [ ] **Step 4: Run** `go test ./internal/team/...` and `go test -race`
  (WSL) on `internal/team/server`, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team
  git commit -m "feat(team): server group requests, approvals and per-member releases" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 7: Server: re-key and wrap jobs

**Files:**
- Modify:
  - `internal/team/server/groups.go`: `groupJobs`, `putGroupKey`,
    `putGroupWraps`, `putRewraps`, `checkGroupKeyDone` and `tickGroups`.
  - `internal/team/server/server.go`:
    - `tickLocked` calls `tickGroups`;
    - `load` re-checks the complete flags;
    - `allowed[classMember]` gains types 34–37, with their dispatch
      (PF3-8).
  - `internal/team/server/ops.go`: `appendEntry` calls `tickGroups` after
    a group-changing entry.
- Test: `internal/team/server/rekey_test.go` (the `fx` fixture)

**Interfaces:**
- Consumes: Tasks 3–6.
- Produces:
  - `const GroupKeyLife = time.Hour`.
  - `putGroupKey`:
    - `groupkey.VerifyKey` against `s.cur`, with `Rekey` = the group's
      current one;
    - the signer is the session;
    - P3-9's eligibility (`From`);
    - `store.PutGroupKey`, where `ErrExists` → `CodeConflict`.
  - `putGroupWraps`: every wrap passes `VerifyWrap` against the stored key
    at that rekey, and the wrapper is the session. It is the frozen
    generator while the key is incomplete; afterwards, any member holding
    a wrap at that rekey.
  - `putRewraps`:
    - the session is the frozen generator;
    - the grant is a complete live grant of the group;
    - one re-wrap per approval passes `VerifyRewrap`.
  - `checkGroupKeyDone(group [16]byte, rekey uint32, now time.Time)`
    applies P3-9 and calls `CompleteGroupKey`.
  - `tickGroups(now)`:
    - abandons attempts older than `GroupKeyLife`;
    - applies P3-19: for a group at whose current rekey there is no
      complete key, and with no current member holding a wrap of the
      latest complete key, it revokes the live grants through Task 6's
      `revokeGrant` (no second copy of the queue-and-deliver code);
    - for a group deleted in `s.cur`: drops its pending grants through
      `s.dropGrant` (PF3-5), then runs `store.DropGroup`;
    - abandons an incomplete attempt whose rekey is no longer current;
    - re-runs `checkGroupKeyDone`.
  - `groupJobs` lists, for the caller and in group id order (at most
    `MaxGroupJobs`):
    - key jobs: the caller is a member, there is no complete key at the
      current rekey, no live attempt by another member, and the P3-9 `From`
      rule holds;
    - wrap jobs: the caller holds a wrap at the latest key of the group
      (complete, or its own attempt), and current members lack one.
      `Missing` holds at most `MaxWrapBatch` of them.

- [ ] **Step 1: Write the failing tests** (`rekey_test.go`, driving the
  server with real `groupkey` and `items` objects from test members):
  - `TestFirstKey`: a group of 2 → a key job for both. M1 posts the key and
    the wraps, the key completes, and M2's `PutGroupKey` → `CodeConflict`.
  - `TestRekeyAfterRemoval`:
    - two live grants, then M3 is removed;
    - M1 gets a key job with `From` = 0;
    - the key alone and the wraps alone do not complete it;
    - the re-wraps of both grants complete it;
    - the rekey-0 wraps and re-wraps are gone from the store.
  - `TestWrapJobForNewMember`: M4 is added → a wrap job listing M4 for M1
    and M2; M2 posts → M4's `GetGroupKey` returns its wrap.
  - `TestRekeyAbandoned`: M1 posts a key and goes silent; after
    `GroupKeyLife`, tick abandons it, and M2 gets the key job.
  - `TestRekeyRacesUse`:
    - during M1's incomplete re-key, M2's `GetGrant` returns the approvals
      with `RewrapRekey` of the latest **complete** key, and its
      `GetGroupKey(LatestRekey)` returns that key's wrap;
    - after completion, both move to the new rekey together.
  - `TestRekeyRefusesForeignWraps`: a wrap to a non-member, a wrap by a
    non-holder, or a re-wrap for another group's grant → `CodeRefused`.
  - `TestRekeyRestart`: the server restarts mid-attempt (`New` on the same
    directory) → the frozen generator, the wraps and the age are the
    same.
  - `TestRekeyAllHoldersRemoved` (P3-19):
    - one entry removes M1 and M2 and adds M5 and M6;
    - no holder of the rekey-0 key remains;
    - tick revokes the group's live grants, and each requester's outbox
      holds `MailRevoked`;
    - M5 gets a key job with `From` = `NoRekey`, and the key completes
      with wraps alone.
  - `TestTwoRemovalsBeforeRekey`: two removal entries in a row (rekey
    0 → 2) → the key job is for rekey 2, and `From` = 0.
  - `TestDeletedGroupDropsPending`: a pending group grant, then
    `group delete` → tick drops it, and `s.unready` no longer holds its
    id.
  - `TestGroupJobTypesAllowed`: before this task a member's type-34 call
    was refused as not allowed; now each of 34–37 reaches its handler
    (a malformed body → `CodeMalformed`, not a closed session).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/team/server/` and `go test -race`
  (WSL), and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/server
  git commit -m "feat(team): server group re-key and wrap jobs" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 8: Client: group grants at sync and use, approvals, background jobs

**Files:**
- Modify:
  - `internal/team/client/client.go`:
    - `Sync` (pulls `GroupGrants`);
    - `revalidate` (group rules);
    - `useGrant` (group branch);
    - `PendingRequest`, `PrepareApprove` and `BuildApproval` (group key);
    - `serverErr` (new codes).

    (`Request` already gained its `group` parameter in Task 4. This task
    does not change its signature.)
  - `internal/team/client/cache.go`: `Grant` gains `Group [16]byte`.
  - `internal/team/client/governance.go`: `Describe` (bounded) and
    `DescribeFields` for the group kinds (PF3-3).
  - `internal/agent/team.go`: `loadGrant` and `teamPersistLocked` carry
    `Grant.Group` (PF3-7: the same commit as the field). A cached grant
    item that does not decode is dropped (P3-2).
- Create: `internal/team/client/groups.go` (`GroupKey`, `GroupJobs`, and
  the package-local wipe hook `var wipeSeed = secmem.Wipe` that every
  group seed and share wipe goes through, PF3-8)
- Test:
  - `internal/team/client/groups_test.go`;
  - `internal/team/client/groupjobs_test.go`;
  - `internal/team/client/governance_test.go` (`TestDescribeGroups`);
  - `internal/agent/team_threshold_test.go` (`TestLoadGrantOldFormatDropped`,
    extended) and `internal/agent/team_groups_test.go` (new,
    `TestLoadGrantGroupRoundTrip`).

**Interfaces:**
- Consumes: Tasks 1–7.
- Produces:
  - Errors: `ErrGroupKeyPending` (from `CodeGroupKeyPending`) and
    `ErrGroupChanged` (from `CodeGroupChanged`, retryable).
  - `func (c *Client) GroupKey(ctx context.Context, group [16]byte) (groupkey.Key, error)`:
    the latest complete key, verified with `VerifyKey` against the
    verified state. Its `Rekey` must be the group's current one, or else
    `ErrGroupKeyPending`.
  - `PendingRequest` gains `Group *teamlog.Group` and
    `GroupKey *groupkey.Key`.
    - `PrepareApprove` fills them for a group request.
    - It refuses, before any prompt and in this order: an approver in
      the group (`items.ErrApproverInGroup`), then
      `CheckGroupApprovable(..., need)` with need = max(policy `k`, the
      served def's `K`) (PF3-6), then a requester outside the group.
    - The server's refusal of an approver in the group arrives as
      `CodeSelfApproval`, so `ErrSelfApproval`. The specific
      `ErrApproverInGroup` comes only from this client-side check.
  - `BuildApproval` calls `ApproveGroup` when `pr.GroupKey` is set.
  - `Sync`, when the member is in at least one group in the verified
    state:
    1. `GroupGrants`, paged with `After` until `More` is false;
    2. for each id not cached, `GetGrant`, the version, and `ValidGrant`
       (group rules) → added to `Granted` (at most `MaxMail` per sync);
    3. cached group grants absent from the full paged list →
       `Removed`. If paging stops early (an error or a lock), nothing is
       removed in that sync.
  - `revalidate` drops group grants whose group is gone or no longer
    holds this member (`Removed`). A grant with an approver now in the
    group goes into both `Removed` and `Rerequest` (`Rerequest` stays a
    subset of `Removed`). The `SyncResult.Rerequest` comment gains "or
    an approver joined the grantee group (P3-6)".
  - `useGrant` group branch:
    1. `GetGrant` for the re-wraps;
    2. `GetGroupKey` at the shares' rekey;
    3. `OpenWrap` and `GroupGrantKey` inside `Keys.With`, with the
       group `Private` wiped before `With` returns;
    4. `FetchW` as before.

    `ErrSharesCorrupt` names the re-wrapper or the approvers, as P2-17
    does.
  - `func (c *Client) GroupJobs(ctx context.Context) (GroupJobResult, error)`
    with `GroupJobResult{Keys, Wraps []GroupJobDone}`, where
    `GroupJobDone{Group [16]byte; Rekey uint32; Wrapped, Rewrapped int}`:
    - each job is checked against the verified state first (a non-member
      in `Missing`, or a rekey that is not the state's → skipped until the
      next sync);
    - a key job: fetch the `From` wrap, then `groupkey.New`, then wraps
      to every member in batches of `MaxWrapBatch`, then the group's
      grants (`GroupGrants` and `GetGrant`), then `NewRewraps` per grant;
    - crypto runs inside `Keys.With`, and network calls run outside it,
      as `Reshare` does;
    - `c.life` is checked between batches, and the call returns
      `ErrLocked` when locked.
  - `Describe` texts (PF3-3), pinned:
    - create: `create group "oncall" in scope "ops"`;
    - members: `group ops/oncall: add "Ann", "Bob"; remove "Carl"
      (re-keys the group)`. Each list shows at most 8 names, then
      "+N more" (e.g. 1024 adds: 8 names, then "+1016 more");
    - delete: `delete group ops/oncall (its grants stop)`.
  - `DescribeFields` for kinds 13–15 (PF3-3). Fixed labels, checked
    values first, and chosen text quoted after them:
    - create: "change: create a group", `scope: "ops"`,
      "group id: <32 hex>", `group name: "oncall"`;
    - delete: "change: delete a group", scope, group id, group name,
      "effect: every grant of the group stops at once";
    - members: "change: group membership", scope, group id, "signatures
      needed: N" (`teamlog.SigsNeeded` on `st`; "(not checked: no
      verified state)" without one), "effect: re-keys the group" when
      anything is removed. Then, per added key: "add member
      fingerprint: …"; per removed key: "remove member fingerprint: …".
      Then the group name and every member name, quoted, in the same
      order;
    - an id that `st` does not know: "group id: <hex> (not a group known
      here)".

- [ ] **Step 1: Write the failing tests** (loopback fixture: admins A
  and B, members M1–M3):
  - `TestGroupEndToEndClient`:
    - create the group and add M1 and M2;
    - M1's `GroupJobs` makes the key;
    - M1 requests and A approves;
    - M2's `Sync` lists the grant and `Use` returns the secret, with no
      mail to M2.
  - `TestGroupGrantsPaging`: `server.GroupGrantsPage` is set to 2,
    and there are 5 grants. All 5 are cached. A revoked one is removed
    only after a full pass, and a pass cut short by a lock removes
    nothing.
  - `TestRemovedMemberDropsCache`: M2 used it (parts cached); M2 is
    removed; M2's next `Sync` puts the grant in `Removed` and wipes its
    parts.
  - `TestUseDuringRekey` (`-race`): M1's `GroupJobs` is paused by a fake
    `Conn` after the key and half the wraps. M2's `Use` meanwhile succeeds
    through the old rekey. After the job finishes, M3, added after the
    re-key, uses it through the re-wraps.
  - `TestApproveRefusedInGroup`: A joins the group, and `PrepareApprove`
    → `ErrApproverInGroup` with no I/O after the request fetch.
  - `TestGroupJobsRefuseForeign`: a fake `Conn` lists a wrap job whose
    `Missing` holds a non-member → nothing is posted.
  - `TestGroupJobsLockMidJob`: a lock during the wrap batches →
    `ErrLocked`. Every seed slice that `wipeSeed` recorded is all zero,
    and the count of recorded slices equals the count of seeds opened.
  - `TestRerequestApproverJoined`: the approver joins the group, and
    `Sync` lists the grant in both `Removed` and `Rerequest`.
  - `TestDescribeGroups`: the three pinned `Describe` texts above,
    including the 1024-add "+1016 more" form. The `DescribeFields` lines
    for each kind equal the expected slices exactly. Two runs over the
    same entry and state give identical lines.
  - `TestLoadGrantGroupRoundTrip` (agent): a cached group grant persists
    through `teamPersistLocked` and comes back through `loadGrant` with
    its `Group`. `TestLoadGrantOldFormatDropped` gains a pre-P3-2 grant
    item, which is dropped.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go build ./... && go vet ./...`,
  `go test ./internal/team/... ./internal/agent/` and `go test -race`
  (WSL) on the client, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent
  git commit -m "feat(team): client group grants, group approvals and background group-key jobs" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 9: Agent: group proposals, requests, approvals, background jobs

**Files:**
- Modify:
  - `internal/agent/team.go`:
    - `opTeamPropose` (changes `group-create`, `group-delete`,
      `group-members`);
    - `opTeamRequest` (Arg `group`);
    - `opTeamApprove` (the prompt names the group, and refusals come
      before the prompt);
    - new `opTeamGroups`;
    - `teamTick` (calls `teamGroupJobs` after `teamReshare`);
    - new `teamGroupJobs`;
    - `GrantInfo` and `RequestInfo` (`Group`);
    - `TeamStatus.Rerequest`'s comment ("or an approver joined the
      grantee group");
    - `teamOps()` (#7's op map, which replaced the `handleTeam` map)
      gains `team-groups`. `team-groups` has no prompt, so it is not in
      `previewOps`.

    (`loadGrant` and `teamPersistLocked` were done in Task 8, PF3-7.)
  - `internal/audit/audit.go`: `KindTeamGroupKey = "team-group-key"`.
- Test: `internal/agent/team_groups_test.go` (created in Task 8; extended here)

**Interfaces:**
- Consumes: Tasks 2 and 8 (`DescribeFields`, `SigsNeeded`, the
  multi-signature `CoSign`).
- Produces:
  - op `team-propose`:
    - `group-create`: Args `scope`, `group` (the name) and `id` (32 hex
      digits, drawn by the CLI, PF3-2). A missing, malformed or zero `id`
      → `badRequest`. A tombstoned id is refused by `CheckProposal`
      before the prompt.
    - `group-delete`: Args `scope` and `group`.
    - `group-members`: Args `scope`, `group`, and `add` / `remove`
      (comma-separated member names or key-id hex, resolved with
      `memberKey`). More than `MaxGroupBatch` → `badRequest` ("split the
      list").
    - Each `build` closes over values resolved once, before the first
      `build` call. `teamlog.CheckProposal` runs before the prompt, as for
      every change.
    - The prompt is #7's `teamConfirm` with `DescribeFields` plus
      "in words: " + `Describe` (unchanged code path).
  - op `team-request`: Arg `group` (a name in the item's scope; empty
    means personal). No presence prompt and no preview (PF3-9).
  - op `team-approve` for a group request (PF3-3):
    - reason: `approve: give group "oncall" (scope "ops", N members
      now), requested by "M1" (fingerprint F), use access for D, …`;
    - details, ahead of the existing lines: "group id: <hex>", "group
      members now: N", "group key: rekey R, hash <64 hex>", "uses:
      shared by every member of the group", "requester's fingerprint:
      F". The existing chosen-text lines follow, with "group name: %q"
      added. There is no clock-dependent text (#7).
    - `ErrApproverInGroup`, `ErrGroupNoApprovers` and
      `ErrGroupKeyPending` are refused before the prompt. In a
      team-preview run that refusal is audited once, as every
      pre-prompt refusal is (#7 `teamRefuse`).
  - op `team-groups`: Args `scope` (optional). It does no I/O except an
    optional `GroupKey` per group when `keys` = "1".
    - Data: `[]GroupInfo{ID, Scope, Name string; Members []string; Rekey uint32; Member bool; Approvers int; NeedK int; KeyReady *bool}`.
    - `Approvers` is the number of scope admins outside the group.
      `NeedK` is the highest policy `k` of the scope's tiers: no epoch is
      known here (PF3-6), and the CLI says so.
  - `GrantInfo.Group` and `RequestInfo.Group` hold "scope/name", or "".
  - `func (s *Server) teamGroupJobs(ts *teamSession)`: runs through the
    loop that `teamReshare` uses (lock check, `teamCommit`, audit),
    factored into one shared helper that both call, so the loop is not
    written twice. Each job is audited as `KindTeamGroupKey`, with
    Action "key" or "wrap" and Method "group G rekey R: N wraps, M
    re-wraps".

- [ ] **Step 1: Write the failing tests**
  - `TestAgentGroupPropose`: `group-create` (with `id`), then
    `group-members`, return pending changes whose `Change` is
    `Describe`'s pinned text. After `team-cosign`, `team-groups` shows
    them.
  - `TestAgentGroupCreatePreviewStable` (PF3-2): two `team-preview` runs
    of `group-create` with the same args give the same digest, and their
    Details contain "group id: <the Arg's hex>". The real run with that
    `shown` proposes. Without `id` → `badRequest`, and nothing is
    proposed.
  - `TestAgentGroupMembersPreview`: the preview Details of a
    `group-members` change equal `DescribeFields`' lines, plus "in
    words: …".
  - `TestAgentGroupAddThreeSigners` (PF3-1): in a `k` = 3 scope, A
    proposes adding M3, B co-signs (pending, "2 of 3"), and C co-signs
    (applied). `team-groups` then lists M3.
  - `TestAgentGroupRequestApprove`:
    - M1 runs `team-request` with `group`;
    - A's team-preview Details hold the group id, "group members now:
      2", the rekey and key-hash lines, and "uses: shared by every member
      of the group";
    - the real run with that `shown` approves;
    - M2's `team-get` returns the secret after `team-sync`.
  - `TestAgentApproveInGroupNoPrompt`: A is in the group → refused, the
    prompt counter is unchanged, and the audit records one refusal.
  - `TestAgentBackgroundGroupKey`: after group creation, the members'
    `teamLoop` ticks (short interval) make the key. The audit holds
    `team-group-key` events.
  - `TestAgentGroupMembersBatchCap`: 1025 names → `badRequest`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/agent/` and `go test -race`
  (WSL), and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/agent internal/audit
  git commit -m "feat(agent): group proposals, group requests and approvals, background group keys" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 10: CLI: `team group …`, `team groups`, `request --group`

**Files:**
- Modify `internal/cli/team.go`:
  - `teamSubs`: `group create`, `group delete`, `group add`,
    `group remove`, `groups`;
  - new `teamGroupPropose` and `teamPrintGroups`;
  - `teamRequest` (`--group`);
  - `teamPrintGrants` and `teamPrintRequests` (the group column);
  - `printRerequest` (new wording, PF3-8).
- Test: `internal/cli/team_test.go`

**Interfaces:**
- Consumes: the agent ops from Task 9.
- Produces:
  - `coffer team group create SCOPE/NAME` draws the 16-byte id once with
    `crypto/rand` and sends it as Arg `id` (PF3-2). `shownAgent` clones
    the args, so the preview and the real run carry the same id.
    `group delete SCOPE/NAME` (the help says "its grants stop at once").
  - `coffer team group add SCOPE/NAME MEMBER...` and
    `group remove SCOPE/NAME MEMBER...` (the help says "removing re-keys
    the group in the background; members must be in SCOPE; adding needs
    as many admins as the scope's highest k"). Each prints "Proposed: …"
    and the cosign hint, as `teamPropose` does.
  - All three go through `teamConnect` → `shownAgent` (`team-propose` is
    in `shownOps`), so the preview is printed before the prompt with no
    new code.
  - `coffer team groups [SCOPE] [--keys]` prints, per group:
    - name, "rekey N", members (count and names), whether you are in
      it, and the admins outside it;
    - "key ready" or "re-keying" with `--keys`;
    - a warning line when there are fewer admins outside it than
      `NeedK` ("counted against the policy k; an older version's k may
      be higher").
  - `coffer team request SCOPE/NAME --for DUR --group NAME [--reason R]`.
    No preview is printed, because requests raise no prompt (PF3-9).
  - `team grants` and `team requests` show "group ops/oncall" where
    there is one.
  - `printRerequest`: "Grants that no longer hold (a stricter policy
    needs more approvals, or an approver joined the grantee group);
    request access again (`coffer team request`):".
  - All printed server text goes through `clean`.

- [ ] **Step 1: Write the failing tests.** Every test swaps `teamDial`
  (`teamConnect` is a function that wraps it) for a `fakeTeam`.
  `f.data["team-preview"]` answers the preview of each `shownOps` op.
  - `TestTeamGroupArgs`:
    - `ops/oncall` parses to scope `ops`, group `oncall`;
    - a missing member list → usage error;
    - `group create` sends a 32-hex `id`, and the `team-preview` call and
      the `team-propose` call carry the same `id` (`f.previews`,
      `f.last`);
    - `group add ops/oncall ann bob` sends `add` = "ann,bob".
  - `TestTeamGroupsOutput`: a fake `[]GroupInfo` with two groups prints
    each name, "rekey 1", "2 members: ann, bob", "you are in it", "1
    admin outside it", "key ready", and for the second group the warning
    line.
  - `TestTeamRequestGroup`: `--group oncall` sends Arg `group` =
    "oncall", and no `team-preview` call is made.
  - `TestTeamGrantsGroupColumn`: a grant with `Group` "ops/oncall"
    prints "group ops/oncall", and one without prints no group text.
  - `TestTeamUsageListsGroups`: the usage lists `group create`, `group
    delete`, `group add`, `group remove` and `groups`.
  - `TestPrintRerequestWording`: the new line is printed exactly.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement** with the existing `teamFlags`, `parse`,
  `teamDo` and `clean` helpers.
- [ ] **Step 4: Run** `go test ./internal/cli/` and see it pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/cli
  git commit -m "feat(cli): team groups, group membership proposals and group requests" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 11: Access-rule property, adversary harnesses and the large group

**Files:**
- Modify:
  - `internal/team/items/property_test.go` (groups);
  - `internal/team/items/collude_test.go` (groups).
- Create: `internal/team/client/group_scale_test.go` and
  `internal/team/client/groupkey_swap_test.go`
- Modify: `internal/team/server/servertest/servertest.go`
  (`FromEntries`, test-only)

**Interfaces:**
- Consumes: everything above. Only test code changes. Each bug found is
  fixed in its owning package with its own unit test, and noted in the
  commit message.

- [ ] **Step 1: Write the tests**
  - `TestAccessRuleProperty`, extended. In a share of the 200 seeded
    cases, the grantee is a random group of random members, with random
    removals (and re-keys) after the grant. Assert that `D_v` is
    recoverable exactly when the opener:
    - holds `W`;
    - is a member at the latest rekey (holds that rekey's wrap);
    - holds ≥ `k` shares of one epoch, from approvals or from re-wraps of
      one rekey.

    A removed member's old wrap plus the new re-wraps never opens.
  - `TestServerPlusOneAdminGroup` (`collude_test.go`): the server's
    storage (every `W`, approval, wrap and re-wrap) plus one scope admin
    outside the group:
    - `k` = 1: it opens ("not held", as §6.3's `k` = 1 row);
    - `k` ≥ 2: it fails.
  - `TestServerSwapsGroupKey` (`internal/team/client/groupkey_swap_test.go`,
    with a fake `Conn`): the server serves a key record signed by
    itself, or by a removed member, to an approver → `client.GroupKey`
    refuses it, and `PrepareApprove` posts nothing.
  - `TestRekeyTenThousand` (`group_scale_test.go`, skipped under
    `-short`):
    - The setup does not go through invites (R43 gates each admission):
      - the test builds the log itself: genesis, a scope, 10 000
        `MemberAdd` entries and 10 `GroupMembers` entries, signed by the
        fixture's admins;
      - it checks the log with `teamlog.Replay`;
      - a new test helper `servertest.FromEntries(t, clk, entries)`
        writes it to a fresh store with `store.AppendLog`, publishes a
        head co-signed by the fixture's witness, and starts the server
        on that store.
    - The group has 10 000 members, 5 live grants at `k` = 2, and one
      removal;
    - the re-key job completes;
    - assert every frame sent is ≤ `MaxFrame`, the wrap frames are ≤ 40,
      and one sampled member opens a grant through the re-wraps;
    - log the wall time as the evidence row for Task 12.
- [ ] **Step 2: Run** `go test ./internal/team/items/ ./internal/team/client/`
  and fix anything that fails in its owning package.
- [ ] **Step 3: Run** `go test -run TestRekeyTenThousand -count=1 ./internal/team/client/`
  (without `-short`) and `go test -race` (WSL) on `internal/team/client`,
  and see them pass.
- [ ] **Step 4: Commit**
  ```bash
  git add internal/team
  git commit -m "test(team): group access-rule property, server-plus-admin and 10 000-member re-key" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 12: End to end with a group, docs and the full gate

**Files:**
- Modify:
  - `e2e/team_test.go`: new `TestTeamGroupE2E`, reusing `govern`,
    `joinTeam`, `admitBoth`, `requestAt`, `mustGet` and `mustRefuse`.
  - `docs/security/known-limitations.md`, new sections:
    - §80 "Groups: what the server and clients check": an enforcement
      table in the §54 style, with the class of each rule:
      - approver not in the group: server-enforced and client-checked;
        cryptographically, an approver in the group is one of the `k`;
      - removal: server refusal at once, client drop at the next contact;
        against the server host, **not held** for the versions granted
        while the member was in the group (P3-16);
      - adding members needs `k` admins (P3-20): cryptographic, since
        every client and witness checks the signatures. Pending changes
        collect co-signatures until the count is met (PF3-1);
      - a requester who leaves the scope does not end a group grant
        (PF3-4); each release checks the releasing member;
    - §81 "Group keys are made by members" (P3-4, P3-18): a member can
      leak the key (as they can leak the secret), and a re-key waits for
      a member's agent;
    - §82 "Removing a member from a group": what they keep (`D_v` of
      versions they opened, cached parts until the next sync, the old key
      and every share sealed to it). With the server host, they can open
      the versions granted to the group while they were in it; the remedy
      is `coffer team edit`. There is no rotation flag until plan 6
      (P3-16). A whole-group rotation revokes the live grants (P3-19);
    - §83 "Group grant terms" (P3-7);
    - §84 "Smaller group limits": batch sizes, `MaxGroupGrants`,
      `GroupKeyLife`, the measured 10 000-member re-key, and `MaxSigs`
      (16): a scope whose `k` is above 16 cannot add group members
      (Task 1, fails closed).
  - `docs/security/verification-status.md`: rows for the group property
    test, harnesses, fuzz targets, the 10 000-member re-key, the
    benchmark, the e2e and the race run.
  - `docs/superpowers/specs/2026-12-13-team-sharing-design.md`:
    - a new §20 "Plan 3 resolutions: groups", a table of P3-1 to P3-20
      and PF3-1 to PF3-9 in the §19 style;
    - §16 notes that groups shipped before item 6;
    - §6.3 gains the group row of P3-4 (decided 2026-12-15, so it is
      added unconditionally). The row: a member outside the group cannot
      open a group grant (cryptographic); an admin outside the group
      cannot (as the admin rows); a removed member plus the server host
      can open the versions granted while they were in (not held).
  - `docs/superpowers/plans/2026-12-14-team-sharing-2-threshold.md`: the
    series table is replaced with this plan's renumbered table (P3-1).
- Test: `e2e/team_test.go`

**Interfaces:**
- Consumes: the CLI from Task 10 and the binaries.

- [ ] **Step 1: Write the failing e2e test** `TestTeamGroupE2E`. It uses
  real `coffer` and `coffer-server` processes, a witness and loopback,
  dummy secrets only (§16), and presence by the test hook. Steps:
  1. found a team (A, B), create scope `ops`, and admit members M1, M2
     and M3 to `ops`;
  2. `team group create ops/oncall` (A proposes, B co-signs; the output
     of each shows the printed preview with the group id), then
     `team group add ops/oncall M1 M2`;
  3. within 3 short sync intervals, `team groups --keys` on M1 shows
     "rekey 0" and "key ready";
  4. A creates the personal item `db` and runs
     `team add ops/db --tier sensitive --from db`, as
     `TestTeamEndToEnd` does. M1 runs
     `team request ops/db --for 1h --reason r --group oncall`. A runs
     `team approve REQ --for 30m --unlimited --reason ok`, and the
     printed preview names the group;
  5. M2 runs `team sync`, then `team get ops/db --force`, and gets the
     value. M2 never requested;
  6. `team group remove ops/oncall M2` (proposed and co-signed). M2's
     `team get` is refused at once. After the re-key, `team groups --keys`
     shows rekey 1 and "key ready";
  7. `team group add ops/oncall M3`. M3's `team get` returns the value,
     which proves the wrap catch-up and the re-wraps;
  8. B is a team admin outside the group. `team scope delete ops` is
     refused while the group lives ("still has groups");
  9. (PF3-1) A third admin C joins. A sets `ops` sensitive `k` to 3 (B
     co-signs). `team group add ops/oncall M2` proposed by A and
     co-signed by B prints "Co-signed: 2 of 3 signatures", and M2 is not
     yet a member. C's co-sign applies it.
- [ ] **Step 2: Run** `go test -tags e2e,testhooks ./e2e/ -run TeamGroup`
  and see it fail.
- [ ] **Step 3: Fix what it finds** (in the owning package, with a unit
  test for each bug), and write the docs.
- [ ] **Step 3b: Fix stale plan numbers.** Search `docs/`, code
  comments and CLI text for "plan 3", "plan 4" and "plans 3 and 4", and
  update each to the renumbered series. Known places:
  - spec §6.5 ("Until security keys exist (plan 3)");
  - the title of known-limitations §57 ("weakening needs plan 3");
  - plan 2's P2-4 text.
- [ ] **Step 4: Run the full gate:**
  - `go vet ./...`, `go test -count=1 ./...` and
    `go test -count=1 -tags e2e,testhooks ./...` on Windows;
  - `GOOS=linux` and `GOOS=darwin` builds with `CGO_ENABLED=0`;
  - WSL: `go test -race -count=1 ./...` and the e2e with `-race`;
  - 60 s of every fuzz target added in Tasks 1–5 (Task 2's
    `FuzzUnmarshalCoSignResult` included).

  All green.
- [ ] **Step 5: Commit**
  ```bash
  git add e2e docs
  git commit -m "test(team): group end to end; group docs, auditor notes and spec resolutions" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

---

## Self-review

- **Spec coverage:**

  | Spec | Where |
  |---|---|
  | §6.2 group grants (every member, the same access) | T4, T6, T8 (P3-6, P3-7) |
  | §6.3 approvers not in the grantee group | T4, T6, T8, T9 (P3-6) |
  | §6.4 step 2 "for a group, the group key"; `top` | T4 (`ApproveGroup`); `top` refused, seam `GroupKeyClass` (P3-1) |
  | §9.1 group rows (2 admins of the group's scope) | T1; `k` signers for adds collected by T2 (P3-20, PF3-1) |
  | §9.3 "the groups it is in" | T1 (`GroupsOf` on the verified state; clients replay in full) |
  | §9.4 removal takes the member out of groups and re-keys them | T1 (implicit removal, `Rekey`), T7, T8 |
  | §10.6 one key pair per group, wrapped to each member; one share per approver; re-key and re-wrap; background; cost bounded by the group | T3, T4, T7, T8, T9 (P3-4, P3-9, P3-14) |
  | §2 goal 12, §14 10 000-member group | T1 benchmark, T5 frame caps, T11 `TestRekeyTenThousand` |
  | §14 property, harnesses, e2e, race | T11, T12 |
  | §19 epochs, `k`-of-N, re-share, policies | T4 (Need, epoch in `commonPart`), T6 (pending stale), P3-15, P3-20 |
  | §13 and auditor docs | T12 |

- **Type consistency:** these names are each defined in one task and used
  unchanged in later ones:
  - `Group`, `Rekey`, `MaxGroupBatch` (T1);
  - `SigsError`, `SigsNeeded`, `CoSignResult`, `UpdatePending`,
    `PendingChange.Signers` / `Need` (T2);
  - `combine` and `revokeGrant` (T4, T6); `GroupGrantsPage` (T6);
    the wipe hooks `groupkey.wipe` (T3) and `client.wipeSeed` (T8);
  - `groupkey.Key`, `Wrap`, `Private`, `ClassMember` / `ClassTop` (T3);
  - `Rewrap`, `ApproveGroup`, `GroupGrantKey`, `GroupKeyClass`,
    `CheckGroupApprovable` and `ErrApproverInGroup` /
    `ErrGroupNoApprovers` / `ErrNotInGroup` (T4);
  - `GroupKeyRec`, `GroupJob`, `GroupKeyView`, `WrapList`, `RewrapList`,
    `GroupGrantsReq`, `GroupGrantList`, `MaxWrapBatch` / `MaxGroupGrants` / `MaxGroupJobs`,
    and `CodeGroupKeyPending` (28) / `CodeGroupChanged` (29) (T5);
  - `GroupJobs` and `GroupJobResult` (T8);
  - `KindTeamGroupKey` (T9).

  The proto types are 32–37, the log kinds 13–15 and the codes 28–29.
- **Proportion:** the plan holds signatures, test names and pinned
  values. There are no code bodies; the only code blocks are commit
  commands.
