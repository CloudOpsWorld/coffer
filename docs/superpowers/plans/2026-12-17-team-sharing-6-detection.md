# Team sharing, plan 6 of 7: detection — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The team can see what happens to its items (spec §11, §16
item 9). The server keeps a tamper-evident chain of every authenticated
action, which the witnesses co-sign and the members check with receipts.
It raises signed, capped alerts for the §11.2 rules and for decoys. It
flags item versions for rotation when someone leaves. Admins can export
a signed audit report. The emergency stop needs security keys, so it is
refused until plan 4, behind a seam.

**Architecture:**
- **Shard chain.** The new network-free package `internal/team/chain`
  defines the chain record and its leaf hash. The one server keeps one
  chain (P6-2), stored one file per record, like the team log. Each
  chain's size and root ride in the team log's `TreeHead` (P6-3), so the
  witnesses' existing co-signature, freshness and handover rules cover
  it. Witnesses check that the chain only grows; they never see records.
- **Receipts.** `PostAudit` and `GetVersion` return the chain index of
  their record. The member's client checks at sync that each record is
  in the co-signed chain (P6-6). That makes an omitted record visible to
  the person it concerns (N12).
- **Alerts.** The server signs each alert with its node key and mails it
  to the admins of the scope (P6-8). Thresholds and decoy marks are
  **settings**: records signed by 2 admins and held by the server, not
  team-log entries, so members and witness operators do not learn them
  (P6-9, P6-13, P6-14).
- **Groups.** The signed version gains a commitment to `a_v`. A use
  checks it before fetching `W_v`, and a key job checks re-wrapped
  shares against it before re-wrapping them onward. A bad wrap or
  re-wrap is reported and alerted (P6-15).
- **Rotation lists.** At a removal the server writes flags before it
  appends the entry, and `team rotate-list` shows the flags that are not
  resolved yet (P6-16).

**Tech Stack:**
- Go 1.25.4 and the standard library (`crypto/sha256`, `crypto/ed25519`,
  `net/netip`, `time`).
- The repository's `internal/team/{merkle,wire,identity,teamlog,items,groupkey,proto,store,server,client,transport,witness}`,
  `internal/secmem`, `internal/audit`, `internal/agent` and `internal/cli`.
- No new modules.

**Spec:** `docs/superpowers/specs/2026-12-13-team-sharing-design.md`. Read
§9.1, §9.3, §9.4, §10.2, §10.6, §11, §13, §16, §17, §19, §20 and **§21**
before any task. §21 holds this plan's rulings P6-1 to P6-23 and was
committed with this plan. Plans 2 and 3 bind
(`docs/superpowers/plans/2026-12-14-team-sharing-2-threshold.md`,
`docs/superpowers/plans/2026-12-15-team-sharing-3-groups.md`), as do
plan 1's R1–R43 (in `team-sharing-rulings.md` in the main checkout; it is
not committed), unless a P6 ruling replaces one.

**The plan series (P3-1):**

| Plan | Scope |
|---|---|
| 1, 2, 3 (merged) | Core slice; `k` ≥ 2; groups |
| 4 | Security keys, top-tier keys, the `top` tier, weakening a policy; **the emergency stop and the `top` alert (P6-1, P6-17)** |
| 5 | Lock sets; sharing and must-lock; opt-in escrow and admin opening; their audit events (P6-19) |
| **6 (this)** | Detection (spec §16 item 9), without security keys |
| 7 | Scale-out: shards, a chain per shard, standbys, TPM-sealed server keys (P6-20), the §14 scale test |

## Rulings

The pre-flight scan (`.superpowers/sdd/2026-12-17-team-sharing-6-detection/preflight.md`,
findings F1–F28, all accepted) is folded into the tasks below; each
change names its finding.

The rulings are spec §21 (P6-1 to P6-21). The plan applies them and does
not restate them. Two more rulings, made while writing the plan, cover
only how the plan is carried out (added to spec §21 by the final review):

- **Ruling P6-22 (pending settings in memory):** a setting that waits for
  its second signature is kept in the server's memory only. A restart
  drops it, and the admins sign again. — The setting changes nothing
  until it is complete, so losing it is safe. — Cost: one more signature
  after a server restart.
- **Ruling P6-23 (history at load):** the server rebuilds its per-member
  release history (P6-10), its chain indexes and its decoy and threshold
  settings from the store at load. Alert cooldowns and refusal counts
  are not persisted (P6-8, P6-12). — Small, and derived from durable
  records. — Cost: a restart can repeat one alert per key.

### Plan 6 deferrals

Every place that defers something to plan 6, and what this plan does
with it:

| Deferred to plan 6 | Where | Handled by |
|---|---|---|
| Detection at upload and alerts for a malicious member's junk wraps and re-wraps (T7-3) | known-limitations §81, §44 row, status row 81; spec §20 T7-3 | **Task 9.** Detection at upload is impossible, because the server cannot open a wrap (P6-15). Recipients and key jobs detect, report and alert instead. |
| A commitment to `a_v` so re-wraps can be checked without `W_v` (T8-3a) | known-limitations §81; spec §20 T8-3a | **Task 9** (`Version.ACommit`, P6-15) |
| Provenance beyond one hop (T8-3a) | spec §20 T8-3a | **Moot (P6-15):** every hop is checked against the commitment, so garbage never travels |
| An audit record of unchecked onward re-wraps (T8-3a) | known-limitations §81; spec §20 T8-3a | **Moot (P6-15):** there are no unchecked re-wraps left. Every version has a commitment, because the format changes in place (P3-2). |
| Rotation lists that flag versions a member removed from a group could open (P3-16) | known-limitations §82, §44 row, status row 82; spec §20 P3-16 | **Task 10** (P6-16: every version with a group grant overlapping 90 days) |
| Alerts and audit reports ("k admins collude") | known-limitations §44 | **Tasks 5–8** (alerts), **Task 11** (reports) |
| The emergency stop (ruling R12) | known-limitations §44, §53 | **Deferred again to plan 4 (P6-1):** it needs security keys. Task 10 adds the seam (log kinds 16/17 refused, and the CLI refuses before any prompt) and the stop's rotation list (`--released`). |
| Bulk rotation after an admin's removal (spec §6.5) | known-limitations §44 | **Task 10** flags the versions, including `K` = 1-era ones. **Re-versioning stays manual (P6-16):** the server has no plaintext. |
| A version proves its author, not its acceptance (N12, needs the shard chain) | known-limitations §53 | **Tasks 3–4:** a version record in the chain plus a client receipt. This is detection, not gating (P6-6). |
| TPM sealing of the node and storage keys ("plan 6" in plan 1's old numbering) | plan 1 Task 7; known-limitations §42 | **Deferred to plan 7 (P6-20):** it is not detection, tests may not use a real TPM, and swtpm is still pending. |
| §11.1 events: share, accept, opt-in, admin open | spec §11.1 | **Plan 5 (P6-19):** those features do not exist yet |
| The `top`-item-used alert | spec §11.2 | **Plan 4 (P6-17):** rule 6 is reserved and never raised |
| A shard chain per shard, and standby copies | spec §10.6, §11.1 | **Plan 7 (P6-2):** one chain on the one server. `TreeHead.Chains` is a list, which is the seam. |

## Global Constraints

- Go 1.25.4, module `coffer`.
- standard library plus vendored golang.org/x/{crypto,sys,term} only, no
  new dependencies (NIS2 / ISO 27001).
- network code only in internal/team/{transport,server,client (dial
  only),witness} and cmd/coffer-server. The new `internal/team/chain` is
  network-free (`nonet_test.go` needs no change).
- tests never trigger a real Windows Hello, security-key or TPM prompt;
  presence goes through the existing test hook.
- The suite is slow: no new unit or package test may run for more than
  10 s on the reference PC, and there are no new scale tests. The one
  new e2e test (Task 12) is exempt, with a budget of 3 minutes. Tests drive time
  through `Config.Now`, never through sleeps.
- The detection e2e reuses `e2e/team_test.go`'s harness (`newTeamServer`,
  `newWitness`, `govern`, `joinTeam`, `admitBoth`, `requestAt`,
  `mustGet`, `mustRefuse`).
- `go test -race` in WSL for every package is part of done (the
  `race2.sh` pattern: clone into WSL, `GOTOOLCHAIN=local`,
  `CGO_ENABLED=1`).
- Windows CRLF checkout.
- spec §16: dummy secrets only in team trials until the external crypto
  review and pen test.
- Carried from plans 2 and 3 unchanged:
  - TLS 1.3 only, `X25519MLKEM768` only, ALPN `coffer/1`, no HTTP;
  - signed objects: `"coffer-team-v1" ‖ domain ‖ body`, canonical binary
    encoding, Ed25519 with the algorithm byte;
  - X-Wing plus HKDF-SHA-256 plus AES-256-GCM for every seal;
  - the §9.1 rules exactly as the spec's table (as amended by §21);
  - the lock-safety rules: wipe before I/O, no network I/O under `s.mu`,
    secrets only through `withSecret` / `Keys.With`;
  - every decoder bounded and strict, with a `Fuzz…` target for each
    network decoder;
  - a task that changes a format updates every caller in the same commit
    and ends with `go build ./...` green;
  - no code combines shares into `a_v` outside `items.GrantKey`,
    `items.GroupGrantKey` and (new, P6-15) the check inside
    `items.NewRewraps`. Each wipes `a_v` before it returns;
  - wording: never "unbreakable" or "untraceable";
  - every task ends with `go vet ./...` and `go test ./...` green on
    Windows;
  - commit with explicit paths only (never `git add -A`), with the
    trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
    Never commit `.superpowers/` or `team-sharing-rulings.md`.
- **Added by this plan:**
  - Pinned numbers (P6-21):
    - log kinds 16 (`emergency-stop`) and 17 (`emergency-resume`);
    - request types 38 `TypeChainProofs`, 39 `TypeChainRecords`,
      40 `TypeDeny`, 41 `TypePostSetting`, 42 `TypeSettings`,
      43 `TypeReportBad` and 44 `TypeRotateList`;
    - mail kind 8 `MailAlert`;
    - no new error code;
    - domains `team/alert`, `team/setting`, `team/bad-report`,
      `team/report`, `team/report-page` (Task 11 fix round 1) and
      `item/deny`;
    - audit kind `team-alert`.
  - Alert rule ids, in the order of spec §11.2 and then this plan's own
    rules:

    | Id | Name |
    |---|---|
    | 1 | `request-burst` |
    | 2 | `off-hours` |
    | 3 | `late-use` |
    | 4 | `after-denial` |
    | 5 | `refused-connections` |
    | 6 | `top-use` (reserved, P6-17) |
    | 7 | `stuck-tier` |
    | 8 | `witness-alarm` (reserved: `MailAlarm` carries it, P6-8) |
    | 9 | `decoy` |
    | 10 | `bad-wrap` |
    | 11 | `setting-changed` |
    | 12 | `alert-batch-lost` (Task 8 fix round 3: the latest alert batch file lost or changed at load) |
  - Every new request type is registered in the same commit as its
    handler: a cap in `proto.maxBody` (a type missing there is unknown,
    and the server closes the session silently) and an entry in the
    server's `allowed` class map. Each task's Produces pins both.
  - A chain record is written before the response to the action it
    records. If the write fails, the action is refused (P6-4).
  - Alert text is facts the server knows: ids, key ids, scope names,
    counts and times. It never contains an item name, which the server
    does not know.
  - Detection never tips off its subject. A decoy's responses are
    byte-for-byte those of a normal item, and no alert or setting is
    ever mailed to a member who is not an admin of its scope (P6-13).
  - Every new presence prompt (signing a setting) goes through
    `teamConfirm` with `details`, one checked value per line ahead of
    quoted text, and no clock-dependent text.

## Review Focus

1. **A false alarm after a server restart.** The chain is rebuilt from
   disk at load. A witness that co-signed the chain before the restart
   must see the same chain grow, not an alarm, because a witness alarm
   stops it for good (§43). The same holds for a crash between a record's
   write and its response. Tests: Task 2 `TestWitnessChainAcrossRestart`,
   Task 3 `TestChainCrashBetweenRecordAndResponse`.
2. **An alert flood, then the real act.** A member who sends 10 000
   requests, or one source knocking a million times, must give each
   admin at most one alert per (rule, scope, subject, item, source) per hour for
   the rate rules, and never more than 256 waiting. An insider who fills
   the quota on purpose (for example 300 requests for a known decoy) must
   not hide what they do next: at the cap the oldest waiting alert is
   evicted, never the new one, and every later alert carries the
   cumulative dropped count. Requests and approvals are still delivered,
   and an alert never evicts them at a full mailbox. Tests: Task 5
   `TestAlertDedupeAndCap`, `TestAlertFloodThenAct`,
   `TestAlertFullMailbox`, Task 7
   `TestRefusalFloodBounded`.
3. **A decoy tips off or leaks.** A member must not be able to tell a
   decoy from a normal item: not by listing, requesting, fetching or the
   errors, and not by any mail or setting it can read. Tests: Task 8
   `TestDecoyNoTipOff`, `TestDecoyHiddenFromLists`,
   `TestDecoySettingsAdminsOnly`.
4. **False "missing record" warnings while the chain lags.** A receipt
   whose record the newest co-signed head does not cover yet is pending,
   not missing, until `ReceiptGrace` (15 minutes) has passed. A server
   that is merely slow or offline must not make a member's status say
   the server dropped a record. Tests: Task 4 `TestReceiptPendingNotMissing`,
   `TestReceiptOfflineNotMissing`.
5. **A false report of a bad wrap.** A malicious member reports a good
   wrap. The alert must name the reporter and the signer and blame
   neither. The re-key attempt must not be abandoned, and nobody's access
   may change. Test: Task 9 `TestFalseBadReport`.

---

### Task 1: The chain record and its store

**Files:**
- Create:
  - `internal/team/chain/chain.go`: `Record`, `Kind`, `Ref`, `Filter`
    and the codec;
  - `internal/team/store/chain.go`: append, read and the leaf index.
- Modify: `internal/team/store/store.go`: `Open` and `index` load the
  chain.
- Test:
  - `internal/team/chain/chain_test.go` and `fuzz_test.go` (new);
  - `internal/team/store/chain_test.go` (new).

**Interfaces:**
- Consumes: `merkle.LeafHash`, `wire.Enc` / `wire.Dec`, the store's
  `writeAtomic`, `num`, `testHook`.
- Produces:
  - `type Kind uint8`, with `KindVersion` 1, `KindRequest` 2,
    `KindApproval` 3, `KindGrant` 4 (a grant completed), `KindRelease` 5,
    `KindRevoke` 6, `KindDeny` 7, `KindEvent` 8 (a member's signed audit
    event), `KindGroupKey` 9, `KindWraps` 10, `KindRewraps` 11,
    `KindSetting` 12, `KindAlert` 13, `KindFlag` 14, `KindBadReport` 15.
    `func (k Kind) String() string` gives the lower-case name
    ("version", …, "bad-report").
  - `type Record struct{ Kind Kind; Time int64; Actor, Subject [32]byte; Scope string; Item [16]byte; V uint64; Grant [16]byte; Group [16]byte; Digest [32]byte; Body []byte }`.
    `Actor` is the member who acted, or the server's node key id for the
    server's own records (alerts, flags). `Subject` is the member the
    action was about (the requester or grantee), or zero. `Digest` is the SHA-256 of the
    signed object the action carried. `Body` is that object itself when
    it is at most `MaxBody`, and empty otherwise.
  - `const MaxBody = 16 << 10`, `MaxRecord = MaxBody + 1024`,
    `MaxRefs = 256`, `MaxScope = 128` (the same as `teamlog`'s scope
    cap).
  - `func (r Record) Marshal() []byte`: it starts with the 15-byte label
    `"coffer-chain-v1"`, so no chain leaf can equal a log leaf.
  - `func Unmarshal(b []byte) (Record, error)`: strict and bounded. It
    refuses an unknown kind, a scope above `MaxScope`, a body above
    `MaxBody`, and trailing bytes.
  - `func LeafHash(rec []byte) [32]byte` = `merkle.LeafHash(rec)`.
  - `type Ref struct{ Shard [32]byte; Size uint64; Root [32]byte }`,
    with `Marshal` / `UnmarshalRef` (72 bytes).
  - `type Flag struct{ Item [16]byte; V uint64; Scope string; Reason uint8; Member [32]byte; Time int64 }`
    with `Marshal` / `UnmarshalFlag`, and the reasons `FlagReleased` 1,
    `FlagAdminReleased` 2, `FlagAdminK1` 3, `FlagGroupGrant` 4 (used by
    Task 10). It lives here, not in `store` or `proto`: `store` imports
    `proto`, so `proto` cannot name a store type (F10). Both `store` and
    `proto` import `chain`.
  - `type Filter struct{ By uint8; Item [16]byte; Member [32]byte; Scope string; Since int64 }`,
    with `ByItem` 1, `ByMember` 2, `ByScope` 3,
    `func (f Filter) Match(r Record) bool`, and `Marshal` /
    `UnmarshalFilter`.
  - Store: `func (s *Store) AppendChain(rec []byte) (uint64, error)`
    returns the record's index. Also `func (s *Store) ChainLen() uint64`,
    `func (s *Store) ChainRecord(i uint64) ([]byte, error)` and
    `func (s *Store) ChainLeaves() [][32]byte` (a copy). The files are
    `chain/<num(i)>`, one per record.

- [ ] **Step 1: Write the failing tests**
  - `TestRecordRoundTrip`: every kind round-trips, and the encoding
    starts with `"coffer-chain-v1"`.
  - `TestLeafDomainSeparation` (F20): for every log kind 1–17, the first
    byte of `teamlog.Entry.Marshal()` (its kind) differs from the
    label's first byte `'c'` (0x63), so no chain record encoding can
    equal a log entry encoding and no chain leaf equals a log leaf.
  - `TestFlagRoundTrip`, and `FuzzUnmarshalFlag`.
  - `TestRecordRefuses`: kind 0 and kind 16, a 129-byte scope, a
    16 KiB + 1 body, and one trailing byte all give an error.
  - `TestFilterMatch`: `ByItem`, `ByMember` (on `Actor` or `Subject`, so a
    person's report holds the approvals and revocations done to them) and
    `ByScope`,
    each with `Since` before and after the record's `Time`.
  - `FuzzUnmarshalRecord`, `FuzzUnmarshalFilter`: no panic, and what is
    accepted re-marshals to the same bytes.
  - Store `TestChainAppendReload`: append 3 records, close, open. Then
    `ChainLen` = 3, the records read back byte for byte, and
    `ChainLeaves` equals their leaf hashes.
  - Store `TestChainAtomic`: kill points through `testHook` after the
    temp write, the fsync and the rename. A re-opened store holds either
    the whole record or none.
  - Store `TestChainCorruptRefused`: a record file changed on disk so
    that it no longer decodes makes `Open` fail with `ErrCorrupt`. It is
    never skipped. (A change that still decodes is caught by the head
    check of Task 2, F12.)
- [ ] **Step 2: Run** `go test ./internal/team/chain/ ./internal/team/store/`
  and see them fail.
- [ ] **Step 3: Implement.** The store reads `chain/` in index order at
  `Open`, as it does the log, and refuses a gap.
- [ ] **Step 4: Run** the same packages, plus
  `go test -fuzz=FuzzUnmarshalRecord -fuzztime=30s ./internal/team/chain/`,
  and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/chain internal/team/store/chain.go internal/team/store/chain_test.go internal/team/store/store.go
  git commit -m "feat(team): shard chain records and their store" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 2: Chain references in tree heads, checked by witnesses and clients

**Files:**
- Modify:
  - `internal/team/teamlog/head.go`: `TreeHead.Chains`, the codec,
    `checkHeadChain`, and `CheckChainGrowth`;
  - `internal/team/proto/proto.go` and the new `internal/team/proto/chain.go`:
    `TypeChainProofs` (38), `ChainProofsReq` and `ChainProofs`;
  - `internal/team/server/server.go`: the candidate head carries the
    server's chain reference; `s.chainLeaves` is loaded;
  - `internal/team/server/chain.go` (new): `chainProofs` (consistency
    only in this task);
  - `internal/team/witness/witness.go`: `cosign` checks the chains;
  - `internal/team/client/client.go`: head acceptance calls
    `CheckChainGrowth` against the last accepted head;
  - `internal/team/store/store.go` and `internal/team/store/chain.go`:
    `Open` checks the chain against the stored head (F12).
- Test:
  - `internal/team/teamlog/head_test.go` and `fuzz_test.go`;
  - `internal/team/server/export_test.go`: the test-only append hook
    (F11);
  - `internal/team/store/chain_test.go`;
  - `internal/team/proto/proto_test.go` and the new `chain_fuzz_test.go`;
  - `internal/team/witness/witness_test.go`;
  - `internal/team/client/client_test.go`;
  - `internal/team/server/restart_test.go`.

**Interfaces:**
- Consumes: `chain.Ref`, `chain.MaxRefs` and the store's `ChainLeaves`
  (Task 1); `merkle.ConsistencyProof` / `VerifyConsistency`.
- Produces:
  - `TreeHead.Chains []chain.Ref`. Refs are strictly ascending by
    `Shard`, at most `chain.MaxRefs`, and encoded after `Time` as a U16
    count plus the refs. This is a format change in place with no
    migration (P2-1, P6-3): invite codes and stored heads from earlier
    builds no longer decode, and testers re-create their teams.
  - `checkHeadChain` also refuses a head whose ref `Shard` is not a known
    chain id of the team: today only `chain.LogChainID(team)`
    (`CheckChainIDs`; spec §21 P6-2 as amended).
  - `func CheckChainGrowth(prev, next TreeHead) error`: every shard in
    `prev` is in `next` with `Size` ≥ the old size, and an equal size has
    an equal root. A shard may appear; a shard may never disappear.
    Errors wrap `ErrHead`.
  - `proto.ChainProofsReq{Shard [32]byte; Size, OldSize uint64; Indices []uint64}`
    (at most `MaxProofIndices`) and
    `proto.ChainProofs{Consistency [][32]byte; Records []ChainLeaf}`,
    where `ChainLeaf{Index uint64; Leaf []byte; Proof [][32]byte}`. Both
    decoders are strict, with each leaf capped at `chain.MaxRecord` and
    the response at `MaxFrame`.
  - Server: `func (s *Server) chainRef() chain.Ref` returns
    `{Shard: chain.LogChainID(team), Size, Root}` of the current chain
    (spec §21 P6-2: the id depends on the team, not the node key). A candidate
    head carries `[]chain.Ref{s.chainRef()}`.
    `TypeChainProofs` is allowed for members and witnesses, with the
    `maxBody` cap `32 + 8 + 8 + 4 + MaxProofIndices*8`. In this task, a
    request with `Indices` gets `CodeRefused`. While a handover is
    pending, an outgoing witness's `Size` is capped at the chain size of
    the handover candidate, as R31 caps its log reads.
  - Store (F12): at `Open`, when the stored published head (`Head()`)
    has a chain ref, the store computes `merkle.Root` of its first
    `ref.Size` records and compares it with `ref.Root`. A shorter chain or
    a different root fails `Open` with `ErrCorrupt`, before any witness
    can see the changed chain and raise its permanent alarm.
  - Test hook (F11): `func (s *Server) AppendChainForTest(r chain.Record) uint64`
    in `server/export_test.go` appends to the store and to
    `s.chainLeaves` under `s.mu`. Task 2's server and witness tests use
    it; Task 3's `record` replaces it in production paths.

- [ ] **Step 1: Write the failing tests**
  - store `TestChainHeadMismatchRefused` (F12): a record file rewritten
    with another valid record (it still decodes) makes `Open` fail with
    `ErrCorrupt` when the stored head's chain ref covers it; a record
    past the head's size is not checked here.
  - teamlog `TestTreeHeadChains`: round trip with 0, 1 and 256 refs.
    Unsorted or duplicate refs and 257 refs are refused.
    `CheckChainGrowth` accepts growth and a new shard. It refuses a
    shrink, a different root at the same size, and a missing shard.
  - teamlog `TestHeadChainNotANode`: a head whose ref shard is not a known
    chain id of the team (`chain.LogChainID`, spec §21 P6-2) is refused by
    `CheckHead`.
  - `FuzzUnmarshalTreeHead` (new in `teamlog/fuzz_test.go`, F13),
    `FuzzUnmarshalChainProofs`, `FuzzUnmarshalChainProofsReq`.
  - witness `TestWitnessChainGrows` (records appended with
    `AppendChainForTest`): the chain grows 0 → 2 → 5 between
    candidates. The witness fetches a consistency proof and co-signs
    each.
  - witness `TestWitnessChainForkAlarms`: a server fixture rewrites
    record 1 after the witness co-signed size 2. At size 3 the witness
    raises the alarm "chain fork". A head with the chain shrunk to 1
    raises "chain rollback".
  - witness `TestWitnessChainAcrossRestart` (Review Focus 1): the
    witness co-signs at chain size 4, the server is closed and opened
    again from its directory, and the next candidate (size 4, then 6)
    is co-signed with no alarm.
  - client `TestClientRefusesChainShrink`: a server fixture that
    publishes a later head whose chain is shorter than the accepted one
    is refused (`ErrHead`). The client keeps its old anchor and audits
    `team-sync` refused.
  - server `TestCandidateCarriesChain`: after 3 records, the next
    candidate's `Chains[0]` equals `{chain.LogChainID(team), 3,
    merkle.Root(leaves)}` (spec §21 P6-2).
- [ ] **Step 2: Run** `go test ./internal/team/...` and see them fail.
- [ ] **Step 3: Implement.**
  - The witness keeps the chain refs of the head it last co-signed. For
    each shard that grew, it calls `TypeChainProofs{Shard, Size,
    OldSize}` and checks `VerifyConsistency`. It raises the alarm
    through the existing `alarmf` path.
  - Chain growth alone does not make a new candidate (P6-3).
  - The server computes the chain root from `s.chainLeaves` when it
    makes a candidate. Proofs are computed outside `s.mu` on a snapshot,
    as `getProofs` does.
- [ ] **Step 4: Run** `go test ./internal/team/... ./cmd/... ./e2e/`
  (the existing team e2e tests must still pass with the new head
  format) and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/teamlog internal/team/proto internal/team/server internal/team/witness internal/team/client internal/team/store/store.go internal/team/store/chain.go internal/team/store/chain_test.go
  git commit -m "feat(team): tree heads carry the shard chain; witnesses check it only grows" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 3: The server records every authenticated action

**Files:**
- Modify:
  - `internal/team/server/chain.go`: `record`, the indexes, inclusion
    proofs with access control;
  - `internal/team/server/ops.go`: `putVersion`, `postRequest`,
    `postApproval`, `completeGrant`, `fetchW`, `revokeGrant` (gains its
    actor, F26), `revoke` and `postAudit`, and `getVersion`;
  - `internal/team/server/server.go`: `handleLocked`'s dispatch returns
    the new `PostAudit` and `PutVersion` responses (F16);
  - `internal/team/server/groups.go`: `putGroupKey`, `putGroupWraps`,
    `putRewraps`, and `tickGroups`' call of `revokeGrant`;
  - `internal/team/proto/proto.go`: the `GetVersion` response becomes
    `VersionResp`, and the `PostAudit` and `PutVersion` responses become
    `Index`;
  - `internal/team/client/client.go`: every caller of the changed
    responses.
- Test: `internal/team/server/chain_test.go` (new) and
  `internal/team/proto/proto_test.go`.

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `func (s *Server) record(r chain.Record) (uint64, *proto.Error)`,
    called under `s.mu`. It stamps `Time` with `s.now()`, appends to
    the store and to `s.chainLeaves`, and updates the indexes
    (`byItem`, `byMember` on `Actor` and `Subject`, `byScope`:
    `map[…][]uint64`, rebuilt at
    load). A store error gives `CodeInternal`.
  - What each action records, written before its response (P6-4):

    | Action | Kind | Fields |
    |---|---|---|
    | accepted version | `KindVersion` | `Actor` = author, `Scope`, `Item`, `V`, `Digest` of the signed version (no body) |
    | stored request | `KindRequest` | `Actor` and `Subject` = requester, scope, item, version, the signed request as `Body` |
    | approval | `KindApproval` | `Actor` = approver, `Subject` = grantee, grant, the signed approval as `Body` (digest only if over `MaxBody`) |
    | grant completed | `KindGrant` | `Actor` = node id, `Subject` = grantee, grant, `Group` |
    | `W_v` released | `KindRelease` | `Actor` and `Subject` = releasing member, grant, item, version, group |
    | revocation | `KindRevoke` | `Actor` = the revoker (the node id for server revocations), `Subject` = grantee, grant |
    | member audit event | `KindEvent` | member, `Body` = the signed event |
    | group key, wraps, re-wraps | `KindGroupKey` / `KindWraps` / `KindRewraps` | signer, group, scope, `Digest` of the upload |

    `fetchW` records after `RecordRelease` and before sealing. If the
    record fails, `W` is not sent. The use stays counted (fail closed).
  - `revokeGrant(g store.Grant, actor [32]byte)` (F26): the `revoke`
    handler passes the caller, `tickGroups` (P3-19) and every other
    server-side revocation pass `s.nodeID`.
  - `proto.VersionResp{Signed []byte; Chain uint64}` (strict decoder),
    with `Chain` the index of that version's `KindVersion` record.
    `PostAudit` and `PutVersion` answer `proto.Index{Index}`.
  - `TypeChainProofs` with `Indices`: each index is served with its leaf
    and proof only when the caller may read it (P6-7 as amended, F2):
    - a member: records whose `Actor` or `Subject` it is, and `KindVersion` records of
      items of its scopes, **except** `KindAlert`, `KindSetting`,
      `KindFlag` and another member's `KindBadReport`, which only admins
      of their scope (team admins for scope "") read, even when they
      name the member. Task 8 narrows `KindVersion` (spec §21 P6-7 as
      amended): a member who is not an admin of the scope reads a
      version record only if it wrote it, or it fetched or requested
      that version (its own `KindFetch` or `KindRequest` record); no one
      reads a `KindAlertBatch` (P6-8 as amended);
    - a scope admin: every record whose `Scope` it administers;
    - a team admin: every record;
    - a witness: none (`CodeRefused` for the whole request).

    `func (s *Server) canRead(id [32]byte, r chain.Record) bool` holds
    this rule, for Tasks 8 and 11. An index the caller may not read, or
    that does not exist, is **left out of `Records`**; it is never a
    request error (F27). The answer lists the indices it holds.

- [ ] **Step 1: Write the failing tests** (the `fx` fixture)
  - `TestChainRecordsActions`: one flow (version, request, approval,
    complete, release, revoke, audit event) leaves records of exactly
    these kinds, in this order. Each has its actor, item, version and
    grant. The digests match the signed objects.
  - `TestChainRecordFailRefuses`: on an unlimited grant (`Uses` 0, F28),
    a store hook fails `AppendChain` during `fetchW`. The caller gets
    `CodeInternal` and no sealed `W`. The grant's use count rose by one.
    A retry after the hook clears works.
  - `TestRevokeActor` (F26): a scope admin's revocation records that
    admin as `Actor`; a P3-19 revocation by `tickGroups` records
    `s.nodeID`.
  - `TestChainCrashBetweenRecordAndResponse` (Review Focus 1): a hook
    stops the server after the release record. Reopened, the chain holds
    the record, `Releases` holds the release, and the next candidate
    head's chain covers it.
  - `TestChainProofsAccess`: member M reads its own event record and the
    version record of its scope's item, in one request that also asks
    for another member's event, an index past the end and a version of
    another scope: those three are left out of `Records` and the
    request succeeds (F27). An alert, setting and flag record naming M
    are left out too (F2). A scope admin reads every record of its
    scope. A witness gets `CodeRefused`.
  - `TestVersionRespChain`: `GetVersion` returns the index of the
    version's record, and `chain.Unmarshal` of that leaf has `KindVersion`
    with the same item and version.
  - `TestChainIndexesReload`: after a reopen, the three indexes equal
    those built live.
  - proto `FuzzUnmarshalVersionResp`.
- [ ] **Step 2: Run** `go test ./internal/team/server/ ./internal/team/proto/`
  and see them fail.
- [ ] **Step 3: Implement**, updating every caller of `GetVersion`,
  `PostAudit` and `PutVersion` in `internal/team/client` in this commit.
- [ ] **Step 4: Run** `go build ./... && go test ./internal/team/... ./internal/agent/`
  and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/server internal/team/proto internal/team/client
  git commit -m "feat(team): the server records every authenticated action in its chain" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 4: Client receipts and the membership audit

**Files:**
- Create: `internal/team/client/receipts.go`.
- Modify:
  - `internal/team/client/client.go`: `PostAudit`, `GetVersion` and
    `Sync`;
  - `internal/team/client/codec.go`: the receipts encoding;
  - `internal/agent/team.go`: persist the receipts with the inbox, audit
    missing records and membership changes, and add the status fields;
  - `internal/cli/team.go`: `teamPrintStatus`.
- Test: `internal/team/client/receipts_test.go` (new),
  `internal/agent/team_test.go` and `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 3's indexes and `TypeChainProofs`.
- Produces:
  - `type Receipt struct{ Index uint64; Kind chain.Kind; Digest [32]byte; Item [16]byte; V uint64; Made int64 }`.
  - `const MaxReceipts = 4096` (the oldest is dropped beyond it, and the
    drop is reported once). `const ReceiptGrace = 15 * time.Minute`.
  - `func EncodeReceipts([]Receipt) []byte` and
    `func DecodeReceipts([]byte) ([]Receipt, error)`.
    `func (c *Client) Receipts() []Receipt`,
    `func (c *Client) SetReceipts([]Receipt)`.
  - `PostAudit` adds a `KindEvent` receipt whose digest is that of its
    signed event. `GetVersion` adds a `KindVersion` receipt once per
    (item, version).
  - In `Sync`, after the head is accepted:
    `func (c *Client) checkReceipts(ctx context.Context, s *session, ref chain.Ref, now time.Time) (confirmed int, missing []Receipt, err error)`.
    It asks for at most 64 indices per call, only those below
    `ref.Size`. A receipt is confirmed when its leaf decodes, its kind,
    actor (or item and version) and digest match, and its proof verifies
    against `ref.Root`.
  - A receipt is **missing** in either case:
    - a covered index is answered with another record or a failed
      proof, or is left out of the answer (F27);
    - it is not covered more than `ReceiptGrace` after `Made`, by a head
      the client accepted as fresh.

    An offline or failed sync changes nothing (Review Focus 4). A sync
    that applies a log entry taking this member out of a scope drops its
    receipts for that scope's items before checking (F27): the server
    may no longer show them, and that is not a missing record.
  - `SyncResult` gains `Confirmed int`, `Missing []Receipt` and
    `Changes []string`. `Changes` is one line per applied log entry that
    added or removed this member's scope membership, group membership,
    scope-admin or team-admin role (for example "added to group
    ops/oncall").
  - Agent: each missing receipt is audited as `audit.KindTeamSync` with
    Decision `chain-missing` and its index, kind and item. Each line of
    `Changes` is audited as `audit.KindTeamLog` with Action `applied`.
    `team-status` Data gains `receipts_pending` and `receipts_missing`
    (missing since the last unlock).
  - CLI `team status` prints "chain: N records pending, M missing
    (the server did not keep a record of your actions: tell your team
    admins)". The second clause is printed only when M > 0.

- [ ] **Step 1: Write the failing tests**
  - `TestReceiptConfirmed`: a posted event and a fetched version are
    confirmed at the first sync whose head covers them, and leave the
    list.
  - `TestReceiptPendingNotMissing` (Review Focus 4): the head does not
    cover the index yet, and 14 minutes have passed. The receipt is
    pending, with no audit. At 16 minutes it is missing.
  - `TestReceiptOfflineNotMissing`: the server is unreachable for an hour,
    so no head is accepted. Nothing is missing. The first sync after
    that confirms the receipt.
  - `TestReceiptForgedRecord`: a server fixture answers the index with
    another member's record, with a valid leaf and a wrong proof, or
    leaves the covered index out. The receipt is missing in each case.
  - `TestReceiptsScopeLeft` (F27): M leaves scope `ops` with a
    pending `ops` version receipt; the sync that applies the removal
    drops it, and nothing is missing.
  - `TestReceiptsBounded`: 4097 receipts keep the newest 4096, and the
    drop is reported once.
  - `FuzzDecodeReceipts`.
  - Agent `TestAgentReceiptsPersist`: receipts survive lock and unlock.
    A missing one is audited once, not at every sync.
  - Agent `TestAgentMembershipChangeAudited`: being added to a group
    writes one `team-log` `applied` event.
  - CLI `TestTeamStatusChain`: the stubbed agent's fields print the
    line above.
- [ ] **Step 2: Run** `go test ./internal/team/client/ ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/client internal/agent/team.go internal/agent/team_test.go internal/cli/team.go internal/cli/team_test.go
  git commit -m "feat(team): members check their own records in the chain; membership changes audited" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 5: Alerts: signing, delivery, caps, and the stuck-tier rule

**Files:**
- Create:
  - `internal/team/proto/alert.go`: `Alert`, the rule ids, `MailAlert`;
  - `internal/team/server/alerts.go`: `raise`, dedupe, recipients;
  - `internal/team/client/alerts.go`: `VerifyAlert`.
- Modify:
  - `internal/team/proto/proto.go`: `CriticalMail` includes `MailAlert`;
  - `internal/team/store/store.go`: `EvictOldestFrom`, and
    `DeliverFrom`'s full-mailbox rule for `MailAlert` (F7, F8);
  - `internal/team/server/ops.go`: `appendEntry` raises `stuck-tier`;
  - `internal/team/client/client.go`: `processMail`;
  - `internal/team/client/codec.go`: `Inbox.Alerts`;
  - `internal/audit/audit.go`: `KindTeamAlert`;
  - `internal/agent/team.go`: audit at receipt, and op `team-alerts`;
  - `internal/cli/team.go`: `team alerts [--clear]`.
- Test: `internal/team/proto/alert_test.go` and `alert_fuzz_test.go`,
  `internal/team/store/store_test.go`,
  `internal/team/server/alerts_test.go`,
  `internal/team/client/alerts_test.go`, `internal/agent/team_test.go`
  and `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 3's `record`.
- Produces:
  - `const MailAlert uint8 = 8`, `const DomainAlert = "team/alert"`, and
    `MaxBodyAlert = 2 << 10`.
  - `type Alert struct{ TeamID [16]byte; Rule uint8; Time int64; Scope string; Subject [32]byte; Item [16]byte; Grant [16]byte; Group [16]byte; Source string; Count, Suppressed, Dropped uint32; Note string; Chain uint64 }`.
    `Source` holds a source address (rule 5), at most 64 bytes. `Note` is
    at most 256 bytes and passes the `validText` rules. `Chain` is the
    alert's own `KindAlert` record. It has `Marshal` and a strict
    `UnmarshalAlert`.
  - The rule constants `RuleRequestBurst` 1 … `RuleSettingChanged` 11 (then `RuleAlertBatchLost` 12, `RuleLast`)
    (Global Constraints), and `func RuleName(r uint8) string`.
  - Server constants: `AlertCooldown = time.Hour`, `MaxHeldAlerts = 256`.
  - `func (s *Server) raise(a proto.Alert, cooldown bool)`, under `s.mu`:
    - With `cooldown` (the rate rules 1–5), it keys the alert on
      (`Rule`, `Scope`, `Subject`, `Item`, `Source`): `Source` is in the
      key so each refusing source gets its own alert (F5); the key table
      is bounded by the 4096-source refusal table and by the members. Within `AlertCooldown` of the
      last alert with that key, it only counts the alert into
      `Suppressed`, which the next alert carries. Rules 7, 9, 10 and 11
      pass `false`: they are events, each raised once.
    - It records a `KindAlert` record, whose `Body` is the alert signed
      with `Dropped` 0. If that record fails, the failure is logged and
      the alert is still delivered: the action that triggered it is
      already recorded (F22). `raise` returns nothing.
    - It signs **one body per recipient** with `cfg.NodeKey` under
      `DomainAlert` (F6), because `Dropped` differs per admin, and
      delivers it with `DeliverFrom(admin, s.nodeID, MailAlert, …,
      critical true)`. An admin already holding `MaxHeldAlerts` from the
      node (`HeldFrom(admin, s.nodeID)`) first loses its oldest waiting
      alert
      (`func (s *Store) EvictOldestFrom(member, sender [32]byte, kind uint8) (bool, error)`),
      never a request or approval and never the new alert.
    - `Dropped` is the **cumulative** number of alerts evicted or not
      delivered for that admin since the server started (F6); it is kept
      in memory and every later alert to that admin carries it.
    - At a full mailbox (`MaxMailbox`), a `MailAlert` evicts only the
      oldest `MailAlert` from the node; if the admin holds none, the
      alert is not delivered and counts in `Dropped`. It never evicts a
      request, approval or other mail (F7, P6-8). Other critical kinds
      keep their existing rule.
    - Every alert stays in the chain, so `team report --scope` shows the
      dropped ones.
    - Recipients (`func (s *Server) alertRecipients(scope string) [][32]byte`):
      the scope's admins plus the team admins, or the team admins alone
      for `Scope` "".
    - A delivery failure is logged. The alert is not retried.
  - `stuck-tier`: `appendEntry` compares `old.Stuck()` with `ns.Stuck()`
    **after `AppendLog` succeeds** (F22: no alert for an entry that was
    not appended) and raises one alert per newly stuck (scope, tier), with
    `Note` "tier sensitive: 1 admin, needs 2".
  - Client: `func (c *Client) VerifyAlert(body []byte) (Alert, error)`.
    The signer must be the key of a node of the verified state with role
    `RoleLog` or `RoleShard`, the domain must be `DomainAlert`, and the
    team must match. `Alert` resolves the subject's name and fingerprint
    and the item's name where known. `Inbox.Alerts [][]byte`, with
    `MaxInboxAlerts = 256`. `SyncResult.Alerts []Alert`.
  - Audit: `audit.KindTeamAlert = "team-alert"` for each verified alert
    (Method: rule, scope, subject fingerprint, item id, count), and
    Decision `refused` for one that does not verify.
  - Agent op `team-alerts`: Data `{"alerts": [...]}` from the inbox,
    newest first. With Arg `clear` it empties `Inbox.Alerts` after
    returning them.
  - CLI `team alerts [--clear]` prints one block per alert: time (UTC),
    rule name, scope, subject name and fingerprint, item, count and
    suppressed, and note.

- [ ] **Step 1: Write the failing tests**
  - proto `TestAlertRoundTrip` and refusals (a 65-byte source, a 257-byte
    note, a control character in the note), plus `FuzzUnmarshalAlert`.
  - server `TestAlertDedupeAndCap` (Review Focus 2): 10 000 `raise`
    calls with one rate-rule key give one delivered alert per admin. The
    next one, an hour later, carries `Suppressed` 9 999. With 300
    distinct keys, each admin holds 256 alerts, the newest 256. A
    member's request to that admin is still delivered (`HeldFrom` counts
    per sender).
  - server `TestAlertFloodThenAct` (Review Focus 2): 300 event alerts
    (`cooldown` false) fill the quota, then one `request-burst` alert is
    raised. Each admin holds 256 alerts, the `request-burst` one among
    them, with `Dropped` 45 (cumulative, F6). Two admins with different
    eviction counts get bodies with different `Dropped`, each with a
    valid signature. The chain holds all 301, each with `Dropped` 0.
  - store `TestAlertFullMailbox` (F7): a mailbox at `MaxMailbox` (lowered
    in the test) of requests only: an alert is not delivered and no
    request is evicted; with one older alert held, that alert is evicted
    instead.
  - server `TestAlertRecordFailStillDelivered` (F22): a store hook fails
    the `KindAlert` record; the alert is still delivered and the
    failure logged.
  - server `TestStuckTierNotAlertedOnFailedAppend` (F22): a hook fails
    `AppendLog` for a removal that would make a tier stuck; no alert.
  - server `TestAlertRecipients`: a scope alert reaches the scope's
    admins and the team admins, and never a plain member. A scope-less
    alert reaches only the team admins.
  - server `TestStuckTierAlert`: an admin removal that makes `ops`
    sensitive stuck raises one `stuck-tier` alert to `ops`'s admins. A
    second removal that leaves it stuck raises none.
  - client `TestVerifyAlert`: accepted when signed by the node. Refused
    when signed by a member, when the node is not in the node set, for
    another team, or with a bad signature (audited `refused`).
  - agent `TestAgentAlerts`: an alert in the mail reaches the inbox and
    the audit, and `team-alerts clear` empties the inbox.
  - CLI `TestTeamAlertsPrint`.
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/audit/ ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.** Signing happens under `s.mu`. It is one
  Ed25519 signature, never network I/O.
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/proto internal/team/server internal/team/client internal/team/store/store.go internal/team/store/store_test.go internal/audit/audit.go internal/agent/team.go internal/agent/team_test.go internal/cli/team.go internal/cli/team_test.go
  git commit -m "feat(team): signed, capped alerts to scope admins; stuck tiers alerted" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 6: Settings signed by two admins, and alert thresholds

**Files:**
- Create:
  - `internal/team/proto/setting.go`: `Setting`, `RuleSetting`,
    `DefaultRules`, `CheckRules`, and the setting messages;
  - `internal/team/store/settings.go`;
  - `internal/team/server/settings.go`;
  - `internal/team/client/settings.go`.
- Modify: `internal/team/proto/proto.go` (`maxBody` for 41–42, F16),
  `internal/team/server/server.go` (types 41–42 in `allowed` and the
  dispatch, and `load`), `internal/agent/team.go` and
  `internal/cli/team.go`.
- Test: `internal/team/proto/setting_test.go` and
  `setting_fuzz_test.go`, `internal/team/store/settings_test.go`,
  `internal/team/server/settings_test.go`,
  `internal/team/client/settings_test.go`,
  `internal/agent/team_preview_test.go` and
  `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 5's `raise`.
- Produces:
  - `const DomainSetting = "team/setting"`, `SettingDecoy uint8 = 1`,
    `SettingAlertRules uint8 = 2`.
  - `type Setting struct{ TeamID [16]byte; Kind uint8; Seq uint64; Scope string; Item [16]byte; Decoy bool; Rules []RuleSetting }`
    and `type RuleSetting struct{ Rule uint8; N uint32; Window uint32; Share, Part uint8 }`
    (`Window` in seconds; `Share` and `Part` in percent). Both have
    strict codecs. A decoy setting has no rules. An alert-rules setting
    has no scope, no item, and every tunable rule exactly once, sorted.
  - `func DefaultRules() []RuleSetting` and
    `func CheckRules(rs []RuleSetting) error`. The pinned defaults and
    bounds (P6-9; a field not listed is 0 and must be 0):

    | Rule | Field | Default | Bounds |
    |---|---|---|---|
    | 1 `request-burst` | `N` requests by one member, in `Window` | 20 in 1 h | `N` 3–500; `Window` 10 min–24 h |
    | 2 `off-hours` | `N` releases of history needed; `Share` %: a release whose UTC hour and the 2 hours around it hold less than `Share` % of the member's releases in 30 days | 20; 2 % | `N` 10–1000; `Share` 1–20 |
    | 3 `late-use` | `N` uses at least; `Share` % of them in the last `Part` % of the grant's window | 5; 80 %; 10 % | `N` 2–100; `Share` 50–100; `Part` 5–50 |
    | 4 `after-denial` | a request after `N` denials of that member for that item in `Window` | 2 in 7 days | `N` 1–10; `Window` 1 h–30 days |
    | 5 `refused-connections` | `N` refused connections from one source in `Window` | 50 in 10 min | `N` 10–100 000; `Window` 1 min–24 h |

    Rules 6–11 have no thresholds. There is no way to turn a rule off.
  - **Tightening only (P6-9).** `func MoreSensitive(cur, next RuleSetting) bool`
    is true when no field of `next` is less sensitive than in `cur`:
    `N` lower or equal for every rule; `Window` longer or equal for
    rules 1, 4 and 5; `Share` higher or equal for rule 2, lower or equal
    for rule 3; `Part` higher or equal for rule 3. A setting with any
    rule that is less sensitive is refused by the server
    (`CodeNotImplemented`, "loosening an alert threshold needs security
    keys (plan 4)") and by the agent before its prompt. Plan 4 lifts
    this as it lifts P2-4.
  - Messages:
    - `TypePostSetting` (41): a `Blob` of a signed `Setting`, capped at
      `4 + MaxBodySetting` (`MaxBodySetting = 2 << 10`). The response is
      `SettingResult{Applied bool; Have, Need uint8}`.
    - `TypeSettings` (42): `SettingsReq{Kind uint8; Scope string}`,
      capped at `1 + 4 + 128`. The response is
      `SettingList{Entries []SettingEntry}`, where
      `SettingEntry{Body []byte; Sigs []wire.Signed; Pending bool}`.
    - Both are allowed for members only.
  - The server rule (P6-14):
    - `Seq` must be the current sequence plus one for its target (per
      item for decoys, one sequence for the rules).
    - The signers needed are 2 distinct admins of the item's scope
      (decoy) or 2 team admins (rules), checked on the server's current
      state.
    - The same body signed by another eligible admin counts toward
      `Need`. A different body at the same `Seq` gets `CodeRefused`
      "another change is waiting: see coffer team alerts rules" (F21:
      not `CodeConflict`, which is retryable and reads "changed during
      confirmation").
    - A pending setting lives `PendingLife` and is kept in memory (P6-22).
    - On apply, the store keeps the body and its signatures
      (`store.PutSetting(kind uint8, target [16]byte, body []byte, sigs [][]byte) error`,
      one file per applied setting, the latest per target in an index),
      and a `KindSetting` record is written.
    - An applied rules setting raises `setting-changed` to the team
      admins. Its `Note` lists each changed field, old → new.
  - `SettingsReq` access: rules go to team admins, decoys of a scope to
    the scope's admins. Anyone else gets an empty list (never
    `CodeNotAdmin`, which would show that settings exist).
  - `s.rules map[uint8]proto.RuleSetting` holds the defaults until a
    rules setting applies. It is rebuilt at `load` (P6-23).
  - Client:
    - `func (c *Client) SignSetting(ctx context.Context, st proto.Setting) (proto.SettingResult, error)`;
    - `func (c *Client) Settings(ctx context.Context, kind uint8, scope string) ([]VerifiedSetting, error)`.
      Each entry is checked against the verified state: 2 distinct
      eligible signers, valid signatures, and the team id. One that fails
      is returned marked `Unverified`, with the reason.
  - Agent ops:
    - `team-alert-rules` lists the applied and pending rules, each
      verified;
    - `team-alert-rules-set`, with Args `rule`, `n`, `window`, `share`
      and `part`, builds the next setting from the verified current one.
      Two admins who run the same command build the same body. It raises
      a presence prompt with the details "change: alert thresholds",
      "rule: request-burst", "n: 20 → 10", "window: 3600 s", "seq: N",
      one per line.
  - CLI:
    - `team alerts rules` prints every rule with its values, "(default)"
      where nothing was set, and any pending change with "signed H of 2";
    - `team alerts rules set RULE [--n N] [--window DUR] [--share P] [--part P]`
      prints "Signed: 1 of 2 signatures (a second team admin runs the
      same command)" or "Applied".

- [ ] **Step 1: Write the failing tests**
  - proto `TestMoreSensitive`: for each rule, each field moved one step
    each way gives the right answer; a change that tightens one field
    and loosens another is refused.
  - server `TestLooseningRefused`: a rules setting that raises `N` of
    `request-burst` gets `CodeNotImplemented`, even with 2 team admins.
  - agent `TestAgentLooseningRefusedBeforePrompt`: 0 prompts.
  - proto `TestCheckRules`: the defaults pass. Each bound ±1 is checked.
    A missing rule, a duplicate rule, rule 6 and a non-zero field that
    the table does not list are each refused. Plus `FuzzUnmarshalSetting`,
    `FuzzUnmarshalSettingList`, `FuzzUnmarshalSettingsReq` and
    `FuzzUnmarshalSettingResult` (F14).
  - server `TestSettingTwoAdmins`:
    - one team admin's rules setting is pending (1 of 2);
    - the same admin again stays at 1 of 2;
    - a second team admin applies it;
    - a scope admin who is not a team admin is refused;
    - a different body at the same `Seq` gets `CodeRefused` with "another
      change is waiting", and the client does not retry (F21);
    - an old `Seq` replayed is refused.
  - server `TestSettingPendingExpires`: after `PendingLife` the pending
    setting is gone. After a restart it is gone too (P6-22).
  - server `TestSettingsReload`: applied rules survive a restart.
  - server `TestSettingChangedAlert`: applying the rules alerts every
    team admin, with the changed fields in the note.
  - server `TestSettingsAdminsOnly`: a plain member's `TypeSettings` for
    rules and for a scope's decoys answers an empty list.
  - client `TestSettingsVerified`: a stored entry whose second signature
    is by a non-admin comes back `Unverified`.
  - agent `TestAgentAlertRulesSetPrompt`: one prompt with the details
    above. Two agents produce byte-equal bodies.
  - CLI `TestTeamAlertRules`.
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/proto internal/team/store internal/team/server internal/team/client internal/agent internal/cli
  git commit -m "feat(team): two-admin settings held by the server; tunable alert thresholds" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 7: The behaviour rules, denials on the server, refused connections

**Files:**
- Create:
  - `internal/team/server/detect.go`: rules 1–5;
  - `internal/team/items/deny.go`.
- Modify:
  - `internal/team/proto/proto.go`: `TypeDeny` (40) and its `maxBody`;
  - `internal/team/store/store.go`: `EachGrant` (moved here from Task 10,
    F9);
  - `internal/team/server/ops.go`: `postRequest` → `noteRequest`,
    `fetchW` → `noteRelease`, and the new `deny`;
  - `internal/team/server/server.go`: `allowed` and the dispatch for 40,
    `RotationWindow` (moved here from Task 10, F9), `load` builds the
    release history, and `tickLocked` flushes refusals;
  - `internal/team/transport/listen.go`: `ListenOptions.OnRefuse`;
  - `cmd/coffer-server/main.go`: `serve` passes `srv.NoteRefusal`;
  - `internal/team/client/client.go`: `Deny`;
  - `internal/agent/team.go`: `opTeamDeny` tells the server;
  - `internal/cli/team.go`: the deny output (F15).
- Test: `internal/team/server/detect_test.go`,
  `internal/team/items/deny_test.go` and `fuzz_test.go`
  (`FuzzSignedObjects` gains `Deny`, F14),
  `internal/team/store/store_test.go` (`TestEachGrant`),
  `internal/cli/team_test.go` (`TestTeamDenyNotTold`),
  `internal/team/transport/transport_test.go`,
  `internal/team/transport/silence_test.go`,
  `internal/agent/team_test.go` and `cmd/coffer-server/main_test.go`.

**Interfaces:**
- Consumes: Task 5's `raise` and Task 6's `s.rules`.
- Produces:
  - `func (s *Store) EachGrant(f func(Grant) bool)` (complete and pending,
    from the in-memory grant index) and, in `server`,
    `const RotationWindow = 90 * 24 * time.Hour` (F9). Task 10 consumes
    both.
  - `type Deny struct{ TeamID, RequestID, ItemID [16]byte; Scope string; Requester [32]byte }`,
    with `const DomainDeny = "item/deny"`,
    `func NewDeny(id *identity.Identity, d Deny) (wire.Signed, error)` and
    `func VerifyDeny(st *teamlog.State, s wire.Signed) (Deny, error)`.
    The signer must be an admin of `Scope`.
  - `TypeDeny` (40): a `Blob` of a signed `Deny`, capped at
    `4 + MaxBodyDeny` (`MaxBodyDeny = 1 << 10`), allowed for members
    only. The server checks the stored request (same id, item and
    requester), records `KindDeny`, and counts the denial once per
    (request, admin): one admin denying twice counts once, and two admins
    denying one request count twice. The request stays for the other
    admins.
  - `func (c *Client) Deny(ctx context.Context, pr PendingRequest) error`.
    `opTeamDeny` calls it after the local deny. Data `server` is `told`
    or `not told`, and the CLI prints "Request denied (the server was not
    told: offline)" for the second (P6-11).
  - Detection, all under `s.mu` and all using `s.now()` (P6-10):
    - `func (s *Server) noteRequest(member [32]byte, scope string, item [16]byte, now time.Time)`:
      - rule 1: a sliding count of the member's requests over `Window`.
        At `N` it raises `request-burst` (scope, subject, count).
      - rule 4: a request for an item with `N` or more of that member's
        denials within `Window` raises `after-denial`.
    - `func (s *Server) noteRelease(member [32]byte, g store.Grant, notBefore, notAfter, now time.Time)`:
      - rule 2: when the member has at least `N` releases in 30 days,
        and the releases in the release's UTC hour and the hours on
        either side are below `Share` % of them, it raises `off-hours`;
      - rule 3: once the grant has at least `N` uses and `Share` % of
        them fell in the last `Part` % of [notBefore, notAfter], it
        raises `late-use`, once per grant.
    - The history is `s.rel map[[32]byte][]relRec`, where
      `relRec{Grant, Item [16]byte; V uint64; Scope string; Time int64}`:
      every release of the last `RotationWindow` (90 days), pruned at
      tick. It is built at `load` from every complete grant's `Releases`
      (P6-23) and appended by `fetchW`. Rule 2 reads its last 30 days;
      Task 10's rotation lists read all of it, so neither walks the
      release files under `s.mu`.
  - Transport:
    - `type RefuseStage uint8`, with `RefuseKnock` 1, `RefuseTLS` 2 and
      `RefuseBind` 3;
    - `ListenOptions.OnRefuse func(src netip.Addr, stage RefuseStage)`.
      It is called in the connection's goroutine **after** the
      connection is closed, for a knock refused, a TLS handshake or peer
      check refused, or a failed bind. It is never called for rate or
      pending-cap closes. A nil callback is never called. It adds no
      byte to any response: §10.2's silence holds.
  - `func (s *Server) NoteRefusal(src netip.Addr, stage transport.RefuseStage)`
    takes its own mutex (`refMu`), never `s.mu`. It counts into a table
    of at most 4096 sources, evicting the oldest. `tickLocked` raises
    rule 5 for each source at `N` within `Window`, with `Scope` "",
    `Source` the address and `Count` the count, then resets that source.
  - `cmd/coffer-server serve` uses `transport.ListenWith(…,
    ListenOptions{OnRefuse: srv.NoteRefusal})`.

- [ ] **Step 1: Write the failing tests** (thresholds lowered through a
  rules setting, and time through `Config.Now`)
  - `TestRequestBurst`: the rules setting lowers `N` to 3 and leaves
    `Window` at its 1-hour default (a shorter window is a loosening,
    refused by Task 6; F1). 3 requests in 10 minutes raise one alert to
    `ops`'s admins. 2 requests do not.
  - `TestAfterDenial`: two admins deny M's request for `db`, then M
    requests `db` again and one `after-denial` alert names M and `db`. A
    request for another item raises nothing.
  - `TestDenyChecks`: a deny by a member who is not an admin, for an
    unknown request, or naming another requester is refused, and nothing
    is counted.
  - `TestOffHours`: 30 releases at 09:00–17:00 UTC over 30 days, then
    one at 03:00, raise `off-hours`. One at 10:00 raises nothing. With
    19 releases of history nothing is raised.
  - `TestOffHoursUsesServerTime`: an audit event whose claimed `Time` is
    03:00 changes nothing. Only the server's release times count.
  - `TestLateUse`: 5 uses of a 10-hour grant, 4 of them in its last hour,
    raise `late-use` once. A sixth late use raises nothing new.
  - `TestHistoryReload`: after a restart, `s.rel` equals the live one.
  - `TestDenialCountedOnce`: one admin's two denials of one request
    count 1; a second admin's denial makes 2.
  - transport `TestOnRefuseStages`: a bad knock, a TLS client with an
    unknown key, and a bad bind each call `OnRefuse` once with their
    stage, after close. A rate-limited connection does not call it.
  - silence `TestOnRefuseStaysSilent`: with a callback set, a garbage
    knock still reads 0 bytes and closes within its deadline.
  - `TestRefusalFloodBounded` (Review Focus 2, F5): 100 000 refusals
    from 5000 sources keep the table at 4096. Each source over `N` raises
    its own alert (the cooldown key holds `Source`). The test lowers the
    held-alert cap to 16: each team admin holds at most 16 alerts, and
    `Dropped` plus the held ones account for every raised alert. The
    work under `s.mu` is bounded structurally, not by a timing (T8-11,
    `refusalWorkHook`): a tick walks at most `MaxRefusalSources` due
    sources, an O(1) cooldown check each, and raises at most
    `MaxRefusalAlertsPerTick` alerts; one loose wall-clock sanity check
    (2 s) stays on the walk. Every source over `N` is accounted for:
    raised, still due in the table, or summed in the first tick's
    aggregate alert. (Amended in Task 13, ruling T13-1, to what was
    built.)
  - store `TestEachGrant`: lists complete and pending grants once each.
  - CLI `TestTeamDenyNotTold` (F15): with Data `server` `not told`, the
    CLI prints "Request denied (the server was not told: offline)".
  - agent `TestAgentDenyTellsServer`: with the server up, Data `server`
    is `told`. With it down, the deny still drops the request and says
    `not told`.
  - `cmd/coffer-server` `TestServeWiresRefusals`: a bad knock against a
    started `serve` is counted (an exported test hook reads the count).
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./cmd/coffer-server/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent/team.go internal/agent/team_test.go internal/cli/team.go internal/cli/team_test.go cmd/coffer-server
  git commit -m "feat(team): alert rules for request bursts, unusual hours, late uses, repeat requests and refused connections" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 8: Decoys

**Files:**
- Modify:
  - `internal/team/server/settings.go`: applying a decoy setting;
  - `internal/team/server/pending.go`: `listItems` (it lives there, F16);
  - `internal/team/proto/pending.go`: `ItemInfo.Decoy` and its codec
    (F16);
  - `internal/team/server/ops.go`: `postRequest`, `postApproval`,
    `fetchW` and `getVersion` call `noteDecoy`;
  - `internal/team/server/chain.go`: `canRead`'s version rule (P6-7 as
    amended: fetched, requested or written) and `KindFetch`;
  - `internal/team/server/batch.go` (fix round 1): alert batches;
  - `internal/team/client/settings.go`: `Decoys`;
  - `internal/agent/team.go`: ops `team-decoy-set` and `team-decoys`;
  - `internal/cli/team.go`: `team decoy mark|unmark SCOPE/NAME` and
    `team decoys [SCOPE]`.
- Test: `internal/team/server/decoy_test.go` (new),
  `internal/team/proto/proto_test.go` (`ItemInfo` round trip),
  `internal/team/client/settings_test.go`, `internal/agent/team_test.go`
  and `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 6's setting machinery and Task 5's `raise`.
- Produces:
  - `s.decoys map[[16]byte]bool`, rebuilt at load.
  - `func (s *Server) noteDecoy(caller [32]byte, item [16]byte, what string, now time.Time)`:
    for a decoy, when the caller is not an admin of the item's scope, it
    raises `decoy` (scope, subject = caller, item, `Note` = `what`:
    "request", "approval", "release" or "version fetch") with
    `raise(a, false)`: each request and each use is raised, never
    suppressed. (Amended by fix round 1, spec §21 P6-8: "raised at once"
    became "queued with the use's time and sent with the next alert
    batch", one fixed-size `KindAlertBatch` record per
    `AlertBatchInterval` whether or not it holds alerts; at load the
    decoy alerts of the use records past the last batch's high-water
    index are re-derived. Fix round 2: the record holds only high-water
    index ‖ carried ‖ SHA-256 of the batch, whose body is a server-only
    file written first; decoy alerts go first in every batch and never
    overflow; the batch's mail is sent after the server lock is
    released.)
  - Approvals (F4): approvers are always scope admins, so `postApproval`
    tests the **grantee** instead: it calls `noteDecoy(grantee, item,
    "approval", now)`, which raises when the grantee is not an admin of
    the scope (`Subject` = grantee). For a group grant the grantee is the
    requester.
  - Chain reads (F2, superseded by fix round 1, spec §21 P6-7): a
    member's first `GetVersion` of each version writes a `KindFetch`
    record for every item, and `canRead` lets a member who is not an
    admin of the scope read a `KindVersion` record only if it wrote,
    fetched or requested that version: the same rule for decoys and
    normal items, so its own fetch receipt confirms and nothing flips at
    an alert. `KindAlert` and `KindSetting` records stay admin-only
    (Task 3); `KindAlertBatch` is read by no one.
  - `listItems` leaves decoys out for every caller who is not an admin
    of the item's scope. For the scope's admins it includes them with
    `ItemInfo.Decoy` true (a format change of `ItemInfo`, every caller in
    this commit). A member never receives the flag, because it never
    receives the item (P6-13).
  - Agent and CLI: `team list` leaves out items with `Decoy` true (the
    normal list). `resolveItem` still finds them, so `team edit`,
    `team decoy unmark`, `team rotate-list` and request labels work for
    the scope's admins.
  - No other response changes. The code path, the status codes and the
    bytes are those of a normal item.
  - An applied decoy setting raises `setting-changed` to
    `alertRecipients(scope)`: the scope's admins and the team admins, who
    are admins of every scope. Never to a member.
  - Settings caps and classes are Task 6's.
  - Agent:
    - `team-decoy-set`, with Args `item` and `decoy` (true/false). It
      needs a scope admin and raises a presence prompt with the details
      "change: mark as decoy" or "change: unmark decoy", "scope: S",
      "item: <id>", "seq: N";
    - `team-decoys`, with Arg `scope`, lists the verified decoy settings
      of the scopes the caller administers, each with its item name where
      known.
  - CLI: `team decoy mark SCOPE/NAME` and `team decoy unmark SCOPE/NAME`
    ("a second admin of SCOPE runs the same command"), and
    `team decoys [SCOPE]`. `team decoy mark` warns, before its prompt,
    when the item has a version older than its decoy setting would be
    (members may already have listed it, and its leaving their list can
    tell them, F23): "members may have seen this item in their list; it
    will disappear from it".

- [ ] **Step 1: Write the failing tests**
  - `TestDecoyMarkTwoAdmins`: the mark applies with 2 admins of `ops`,
    stays pending with 1, and is refused from an admin of another
    scope.
  - `TestDecoyHiddenFromLists` (Review Focus 3): after the mark,
    `ListItems` for a member leaves the item out, and for a scope admin
    and a team admin includes it with `Decoy` true. After an unmark
    (Seq + 1, 2 admins) the member sees it again and the flag is false.
  - CLI `TestTeamListHidesDecoys`: `team list` on an admin leaves the
    decoy out, and `team edit ops/bait --from x` still resolves it.
  - `TestDecoyAlerts` (driving the server ops directly, F24): a
    member's request, an admin's approval of it (alert on the grantee,
    F4), a release and a `GetVersion` each raise one `decoy` alert
    (sent with the next alert batch, fix round 1) to `ops`'s admins,
    with no suppression. An admin of `ops`
    fetching the version, or approving a grant to another admin, raises
    none. (Through the client, `team request` also calls `GetVersion`,
    so it raises two.)
  - `TestDecoyNoTipOff` (Review Focus 3): the same request flow against a
    decoy and against a normal item gives the requester equal response
    types and codes, and equal mail kinds and counts. The requester's
    mailbox never holds a `MailAlert`. Chain (fix round 1): both flows
    grow the chain by records of the same kinds and sizes, with no alert
    record; the requester reads the version records of both items (it
    requested and fetched them), never another scope's.
  - CLI `TestTeamDecoyMarkWarns` (F23): marking an item with an existing
    version prints the warning before the prompt.
  - `TestDecoySettingsAdminsOnly` (Review Focus 3): a member's
    `TypeSettings` for `ops` decoys is empty, and the `setting-changed`
    alert reaches only `ops`'s admins.
  - agent `TestAgentDecoySetPrompt`: one prompt with the details above.
    A member who is not an admin is refused before the prompt.
  - CLI `TestTeamDecoys`.
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent internal/cli
  git commit -m "feat(team): decoy items marked by two admins, hidden from lists, alerted on any use" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 9: Bad wraps and re-wraps: the `a_v` commitment and reports

**Files:**
- Modify:
  - `internal/team/items/version.go`: `Version.ACommit`, `NewVersion`,
    the codec and `ACommitFor`;
  - `internal/team/items/grant.go`: `GrantKey` checks the commitment;
  - `internal/team/items/group.go`: `GroupGrantKey` and `NewRewraps`
    check it;
  - `internal/team/proto/report.go` (new): `BadReport` and
    `TypeReportBad` (43);
  - `internal/team/proto/proto.go`: `maxBody` for 43 (F16);
  - `internal/team/server/server.go`: `allowed` and the dispatch for 43
    (F16);
  - `internal/team/server/groups.go`: `reportBad`;
  - `internal/team/client/groupjobs.go` and `client.go`: report a bad
    wrap or re-wrap; use refuses before `FetchW`.
- Test:
  - `internal/team/items/version_test.go`, `group_test.go`,
    `malicious_test.go` and `property_test.go`;
  - `internal/team/proto/report_fuzz_test.go`;
  - `internal/team/server/groups_test.go`;
  - `internal/team/client/groupjobs_forge_test.go`.

**Interfaces:**
- Consumes: Task 5's `raise`; plan 3's `NewRewraps`, `GroupGrantKey`,
  `groupkey.OpenWrap`.
- Produces:
  - `Version.ACommit [32]byte`, encoded after `WSum`. This is a format
    change in place (P3-2): every caller of `UnmarshalVersion` and every
    fixture is updated in this commit.
  - `func ACommitFor(teamID, itemID [16]byte, v uint64, a []byte) [32]byte`
    = SHA-256(`"coffer-team a-commit"` ‖ team ‖ item ‖ v as U64 ‖ `a`).
    `NewVersion` sets it from the `a` it generates.
  - `GrantKey` and `GroupGrantKey` compare `ACommitFor(…, a)` with
    `ver.ACommit` in constant time (`subtle.ConstantTimeCompare`). They
    wipe `a` and return `ErrSharesCorrupt` on a mismatch. The client's
    use calls them **before** `FetchW`, so a bad set of shares costs no
    use. On a match, `a` is **wiped before the `FetchW` round trip**
    (wipe before I/O) and rebuilt inside `Keys.With` after `W` arrives,
    as the group path does today (M-1); the personal path gains the
    same order (F17). The error names the approvers, re-wrappers and the key's
    generator, as P2-17 and T8-3a do.
  - `NewRewraps` combines the shares it opens (from the `from` key and
    `fromRewraps`), checks them against `ver.ACommit`, and wipes `a`
    before sealing anything. This is the exposure T8-3a's open check
    already has for cached unlimited grants: a member of the group,
    inside `items`, wiped at once; §17's rule that no agent reconstructs
    `a_v` is about re-share jobs. A mismatch returns
    `*RewrapCorruptError{Signers [][32]byte}` (wrapping
    `ErrSharesCorrupt`). `Signers` lists the approvers whose shares were
    used and the re-wrappers of `fromRewraps`. No re-wrap is produced.
  - `proto.BadReport{TeamID [16]byte; What uint8; Group [16]byte; Rekey uint32; Grant [16]byte; Signers [][32]byte; Note string}`,
    where `What` is `BadWrap` 1 or `BadRewrap` 2, `Signers` holds at most
    `items.MaxShares + 1`, and `Note` at most 256 bytes. It is signed by
    the reporter under `DomainBadReport = "team/bad-report"`.
    `TypeReportBad` (43) carries a `Blob` of it, capped at
    `4 + MaxBodyBadReport` (`MaxBodyBadReport = 4 << 10`), allowed for
    members only.
  - The server checks that the reporter is a current member of the
    group and that each signer is in the team's key history. It records
    `KindBadReport` and raises `bad-wrap` to the scope's admins, with
    `Subject` = the reporter and `Note` "reported by <reporter id>;
    signers <ids>; blame not established". It never abandons the attempt
    on a report and changes no access (P6-15).
  - Client:
    - `OpenWrap`'s public-key mismatch on the member's own wrap sends a
      `BadWrap` report naming the wrap's signer and the key's generator,
      once per (group, re-key count);
    - a key job that gets `RewrapCorruptError` skips that grant,
      audits `team-group-key` refused, and sends a `BadRewrap` report
      with its `Signers`;
    - a report that fails to send is retried at the next job round, at
      most 16 waiting.

- [ ] **Step 1: Write the failing tests**
  - items `TestACommit`: a new version's commitment equals
    `ACommitFor` of its `a`. The codec round-trips. A version decoded
    with a flipped `ACommit` byte fails its signature check.
  - items `TestGrantKeyChecksCommit`: shares of another version of the
    same item give `ErrSharesCorrupt` from `GrantKey` with `a` wiped (a
    wipe hook records it).
  - items `TestNewRewrapsRefusesGarbage`: one re-wrap of junk from a
    member who left, at an older re-key count (the T8-3a case), gives
    `RewrapCorruptError` naming that member. No re-wrap is sealed and
    `a` is wiped.
  - items `TestAccessRuleProperty` (extended): every random grant that
    opens also passes the commitment check.
  - proto `FuzzUnmarshalBadReport`.
  - server `TestBadReportAlert`: a member's report raises `bad-wrap` to
    the scope's admins, naming the reporter and the signers. A report by
    a member outside the group is refused.
  - server `TestFalseBadReport` (Review Focus 5): a malicious member
    reports a good wrap. One alert names both and says "blame not
    established". The attempt is still in progress, its wraps are kept,
    the group's grants still open for the other members, and the
    reporter's own access is unchanged.
  - client `TestForgedRewrapReported` (in `groupjobs_forge_test.go`): a
    generator uploads junk re-wraps. The next key job by another member
    refuses to re-wrap that grant, sends one report, and the scope's
    admins get the alert. The junk never reaches the next re-key count
    (provenance beyond one hop is moot).
  - client `TestJunkWrapReported`: a newcomer's junk wrap is reported
    once, naming its signer.
  - client `TestUseCorruptBeforeFetch`: a grant with wrong shares fails
    at use with `ErrSharesCorrupt`, and the server's `Uses` is unchanged.
  - client `TestUseWipesBeforeFetch` (F17): a wipe hook shows the
    personal and the group use wipe `a` before `FetchW` is sent, and the
    use still opens the item.
- [ ] **Step 2: Run** `go test ./internal/team/...` and see them fail.
- [ ] **Step 3: Implement**, updating every fixture that builds a
  `Version` by hand.
- [ ] **Step 4: Run** `go build ./... && go test ./internal/team/... ./internal/agent/`
  and `go test -fuzz=FuzzSignedObjects -fuzztime=30s ./internal/team/items/`,
  and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team
  git commit -m "feat(team): a commitment to a_v; bad wraps and re-wraps refused onward, reported and alerted" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 10: Rotation lists, and the emergency stop's seam

**Files:**
- Create:
  - `internal/team/store/flags.go`;
  - `internal/team/server/rotation.go`;
  - `internal/team/proto/rotation.go`: `TypeRotateList` (44).
- Modify:
  - `internal/team/proto/proto.go`: `maxBody` for 44 (F16);
  - `internal/team/server/server.go`: `allowed` and the dispatch for 44
    (F16);
  - `internal/team/server/ops.go`: `appendEntry` writes the flags before
    `AppendLog`;
  - `internal/team/teamlog/entry.go` and `state.go`: kinds 16 and 17;
  - `internal/team/client/client.go`: `RotateList`;
  - `internal/agent/team.go`: op `team-rotate-list`, and the
    `emergency-stop` proposal kind;
  - `internal/cli/team.go`: `team rotate-list [SCOPE] [--all|--released]`
    and `team emergency-stop`.
- Test: `internal/team/store/flags_test.go`,
  `internal/team/server/rotation_test.go`,
  `internal/team/teamlog/state_test.go`,
  `internal/team/proto/rotation_fuzz_test.go`,
  `internal/agent/team_test.go` and `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 7's `s.rel`, `store.EachGrant` and `RotationWindow`
  (F9); Task 1's `chain.Flag` and its reasons (F10); `teamlog.State`
  before and after an entry; the `BornK` value the item list carries
  (plan 2 follow-up); Task 3's `record`.
- Produces:
  - The reasons, from `chain.Flag` (Task 1): `FlagReleased` 1 (the
    member obtained `W_v`), `FlagAdminReleased` 2, `FlagAdminK1` 3 (a
    current version of their scope with a `K` = 1 epoch) and
    `FlagGroupGrant` 4.
  - `func (s *Store) AddFlags(fs []chain.Flag) error` writes one atomic
    file per batch, and `func (s *Store) Flags() []chain.Flag`.
  - `func (s *Server) removalFlags(old, ns *teamlog.State, now time.Time) []chain.Flag`
    computes P6-16 for each key that left the team, an admin role, a
    group or a scope:
    - releases to them in `RotationWindow`, from Task 7's `s.rel` →
      `FlagReleased`, or `FlagAdminReleased` for an admin;
    - for an admin role lost, each current version of their scopes whose
      epoch-0 `K` is 1 → `FlagAdminK1`;
    - for a group left (explicitly or with its scope), each version of a
      complete grant to that group whose [created, notAfter] overlaps
      `RotationWindow`, from the store's in-memory grant index →
      `FlagGroupGrant`.

    No release file is read under `s.mu`.

    Duplicates are merged. `appendEntry` stores them with `AddFlags`
    **before** `AppendLog`: a failure refuses the entry (`CodeInternal`),
    and flags for an entry that then fails to append are harmless
    over-flags. One `KindFlag` record is written per batch.
  - `TypeRotateList` (44): `RotateListReq{Scope string; Released bool; All bool; After uint32}`,
    capped at `4 + 128 + 1 + 1 + 4`, allowed for members only.
    The response is
    `RotateList{Flags []FlagView; More bool}`, where
    `FlagView{chain.Flag; Current uint64}` and at most 1024 flags fit a
    page.
    A flag is resolved when `Current > V`; `All` includes resolved ones.
    With `Released`, the server lists every (item, version, member) with
    a release in `RotationWindow`, from `s.rel`, with Reason 0. Callers see only the scopes they administer (team admins:
    all). Anyone else gets an empty list.
  - teamlog: `KindEmergencyStop` 16 ("emergency-stop") and
    `KindEmergencyResume` 17 ("emergency-resume"), with body
    `EmergencyStop{Header}`. `apply` returns
    `errf(ErrNeedsKeyCheck, "%s needs two team admins' security keys", kind)`
    for both, and so does `CheckProposal` (P6-1).
  - Agent: the `emergency-stop` proposal is refused by `CheckProposal`
    before any prompt.
  - CLI `team emergency-stop` prints: "refused: the emergency stop needs
    two team admins' security keys, which this version does not support
    (plan 4). The versions released in the last 90 days: coffer team
    rotate-list --released". It exits with the existing refusal code.
  - CLI `team rotate-list` prints item (name where known, else id),
    version, scope, reason in words, member name and fingerprint, time,
    and "re-versioned" for resolved flags.

- [ ] **Step 1: Write the failing tests**
  - store `TestFlagsAddReload` and
    `TestCompleteGrantsNeverDropped`: revoke, group delete and scope
    delete leave a complete grant's releases readable (P6-16 retention).
  - server `TestRemovalFlagsMember`: M fetched `W` of `db` v1 and of
    `web` v2 (one of them 100 days ago). Removing M flags only the
    recent one.
  - server `TestRemovalFlagsAdminK1`: with `k` = 1, admin A writes `db`.
    `k` is raised to 2 and re-shared, then A is removed. `db`'s version
    is flagged `FlagAdminK1`, and a version written after the raise is
    not.
  - server `TestRemovalFlagsGroup`: grants to `ops/oncall` overlapping
    the window are flagged for a removed member whether or not they
    fetched. A grant that expired 91 days ago is not.
  - server `TestFlagsBeforeAppend`: a hook fails `AddFlags`. The removal
    is refused and the log is unchanged.
  - server `TestRotateListResolved`: after `team edit` writes v2, the v1
    flag is gone from the default list and present with `All`.
  - server `TestRotateListReleased`: lists releases of the last 90 days
    for the caller's scopes only. A plain member gets an empty list.
  - teamlog `TestEmergencyStopNeedsKeys`: `Apply` and `CheckProposal`
    of kinds 16 and 17 give `ErrNeedsKeyCheck`.
  - proto `FuzzUnmarshalRotateList` and `FuzzUnmarshalRotateListReq`
    (F14).
  - agent `TestEmergencyStopRefusedBeforePrompt`: the presence hook
    counts 0 prompts.
  - CLI `TestTeamRotateList`, `TestTeamEmergencyStopRefused`.
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages, and
  `go test ./internal/team/witness/` (the witness refuses the new kinds
  through `Apply`), and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent internal/cli
  git commit -m "feat(team): rotation lists at removals; the emergency stop refused until security keys" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 11: Signed audit reports

**Files:**
- Create:
  - `internal/team/proto/records.go`: `TypeChainRecords` (39);
  - `internal/team/client/report.go`.
- Modify: `internal/team/server/chain.go` (`chainRecords`),
  `internal/team/proto/proto.go` (`maxBody` for 39, F16),
  `internal/team/server/server.go` (`allowed` and the dispatch for 39,
  F16), `internal/agent/team.go` (ops `team-report` and
  `team-report-verify`) and `internal/cli/team.go` (`team report`).
- Test: `internal/team/server/chain_test.go`,
  `internal/team/client/report_test.go`,
  `internal/team/proto/records_fuzz_test.go`,
  `internal/agent/team_test.go` and `internal/cli/team_test.go`.

**Interfaces:**
- Consumes: Task 3's indexes and access rule; `chain.Filter`;
  the client's head acceptance and `witHist`.
- Produces:
  - `TypeChainRecords` (39): `ChainRecordsReq{Filter chain.Filter; After uint64}`,
    capped at the encoded filter's maximum plus 8, allowed for members
    only (the access rule then filters).
    The response is
    `ChainRecordList{Head []byte; Records []proto.ChainLeaf; More bool}`.
    `Head` is the published co-signed head (`MarshalCoSigned`). Each
    leaf's proof is against its chain ref. A page holds at most 256
    records or 512 KiB. Only records the caller may read (`canRead`,
    P6-7 as amended, F2) and that match the filter are returned, from
    the indexes.
  - `type ReportBody struct{ TeamID [16]byte; Filter chain.Filter; Made int64; Head []byte; Records []proto.ChainLeaf }`
    with a strict codec, signed under `DomainReport = "team/report"`.
    `const MaxReportRecords = 65536`, `MaxReportBytes = 8 << 20`.
  - `func (c *Client) Report(ctx context.Context, f chain.Filter) ([]byte, error)`
    pages through the records. All pages must name the same head, or it
    starts again, at most 3 times. It checks the head the way `Sync`
    does, and checks every proof. It signs with `Keys.Sign`. Beyond
    `MaxReportRecords` or `MaxReportBytes` it refuses: "too many records:
    narrow it with --since".
  - `func (c *Client) VerifyReport(b []byte) (VerifiedReport, error)`
    checks:
    - the signer is in the verified log's key history and was an admin;
    - the head's server signature is by a log node;
    - the witness signatures are by keys in `witHist`, at least the
      current quorum;
    - every inclusion proof, and that every record matches the filter.

    `VerifiedReport` holds the decoded `chain.Record`s with names
    resolved where known.
  - Agent ops:
    - `team-report`, with Args `by` (item, member or scope), `ref` and
      `since`. It refuses a caller who is neither a team admin nor an
      admin of some scope, before any request (F25: `VerifyReport` only
      accepts an admin's report). It returns the report bytes (base64 in
      Data). There is no presence prompt (it reads only what the admin
      may read), and it is audited as `team-log` with Method
      "report by=… ref=… records=N";
    - `team-report-verify` returns the decoded records.
  - CLI:
    - `team report (--item SCOPE/NAME | --member MEMBER | --scope SCOPE) [--since DUR] --out FILE`
      writes a new file readable only by the user, as `team invite`
      does, and prints "N records, head size S, signed by you";
    - `team report verify FILE` prints one line per record: time, kind,
      actor, scope, item, version and grant.

- [ ] **Step 1: Write the failing tests**
  - server `TestChainRecordsFilterAndAccess`: by item, member and scope.
    A scope admin gets only its scopes' records. A member asking by
    member for someone else gets an empty list. Paging returns every
    record exactly once.
  - client `TestReportRoundTrip`: a report of `ops/db` verifies, and
    lists the version, request, approval, grant, release and event
    records.
  - client `TestReportTampered`: one flipped byte in a record, a record
    removed, a proof cut short, the exporter's signature replaced, and a
    head with one witness signature fewer than the quorum each fail
    `VerifyReport`.
  - client `TestReportHeadMoves`: the head changes between pages, and
    the client starts again and succeeds.
  - client `TestReportTooLarge`: more than `MaxReportRecords` gives the
    "narrow it" error.
  - proto `FuzzUnmarshalChainRecordList`, `FuzzUnmarshalReportBody` and
    `FuzzUnmarshalChainRecordsReq` (F14).
  - agent `TestAgentReportNonAdminRefused` (F25): a plain member's
    `team-report` is refused with no request sent;
  - agent `TestAgentReportAudited`; CLI `TestTeamReportFiles` (the
    output file is created new and private, and verifying it prints the
    records).
- [ ] **Step 2: Run** `go test ./internal/team/... ./internal/agent/ ./internal/cli/`
  and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same packages and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent internal/cli
  git commit -m "feat(team): signed audit reports of an item, a member or a scope from the chain" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 12: End to end with detection

**Files:**
- Modify: `e2e/team_test.go`: the new `TestTeamDetectionE2E`.
- Test: `e2e/team_test.go`

**Interfaces:**
- Consumes: the CLI of Tasks 4–11 and the harness helpers named in
  Global Constraints.

- [ ] **Step 1: Write the failing e2e test** `TestTeamDetectionE2E`. It
  uses real `coffer` and `coffer-server` processes, a witness on
  loopback, dummy secrets only, presence by the test hook, and
  `COFFER_TEST_TEAM_SYNC=15s`. Its target is under 3 minutes. Steps:
  1. Found a team (A, B), create scope `ops`, and admit member M.
  2. A runs `team add ops/db` and `team add ops/bait` (sensitive),
     each from a personal item.
  3. A and B each run `team decoy mark ops/bait`. A prints "Signed: 1
     of 2", and B prints "Applied". `team list` on M and on A no longer
     shows `bait`, and `team decoys` on A shows it. A's
     `team edit ops/bait --from <item>` still works.
  4. M runs `team request <bait id> --for 1h --reason r`. The request
     looks normal to M. Within two syncs, A's `team alerts` shows **at
     least one** `decoy` alert naming M (the client's `GetVersion` and
     the request each raise one; F24).
  5. A runs `team alerts rules set request-burst --window 10m` and is
     refused before any prompt (a shorter window is a loosening, P6-9;
     F1). A and B each run `team alerts rules set request-burst --n 3`
     (the window stays 1 hour). M then requests `db` three times, and
     A's `team alerts` shows `request-burst`.
  6. A runs `team approve` for one `db` request, and M runs
     `team get ops/db --force`. After one more sync, M's `team status`
     shows "0 missing" and no pending receipts older than the head.
  7. A runs `team report --member M --out f`, then
     `team report verify f`. The output lists M's request and release
     records.
  8. A runs `team remove M` and B co-signs. A's `team rotate-list`
     lists `db` with reason "released to M", and
     `team rotate-list --released` lists it too.
  9. A runs `team emergency-stop` and is refused with the plan-4 text,
     with no prompt.
- [ ] **Step 2: Run** `go test -tags e2e,testhooks ./e2e/ -run TeamDetection`
  and see it fail.
- [ ] **Step 3: Fix what it finds** in the owning package, with a unit
  test for each bug. Each fix is its own commit, with its unit test,
  staged by explicit path (F18):
  ```bash
  git add <the fixed file> <its test file>
  git commit -m "fix(team): <what the e2e found>" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```
  Step 5's commit holds `e2e/team_test.go` only.
- [ ] **Step 4: Run** `go test -tags e2e,testhooks ./e2e/ -run Team` and
  see every team e2e test pass.
- [ ] **Step 5: Commit**
  ```bash
  git add e2e/team_test.go
  git commit -m "test(team): detection end to end: decoy, alerts, receipts, report, rotation list, stop refused" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 13: Docs, auditor notes and the full gate

**Files:**
- Modify:
  - `docs/security/known-limitations.md`. The status table gains rows
    85–89, and rows 81 and 82 change to "detection and alerts: plan 6
    (§85, §86)" and "rotation lists: plan 6 (§88)". The new sections:
    - §85 "The shard chain: what it proves" (P6-2 to P6-7, P6-18):
      - one chain on one server;
      - witnesses check only that it grows;
      - receipts detect an omitted record of your own action, never an
        action no member receipted;
      - reports prove inclusion, not completeness;
      - a failed record refuses the action;
      - the store grows for good;
    - §86 "Alerts" (P6-8 to P6-12):
      - server-enforced only, so a dishonest server can withhold them;
      - the thresholds table with defaults and bounds;
      - the cooldown and the caps, and that a restart can repeat an
        alert;
      - UTC hours;
      - source addresses kept in memory only;
      - the witness alarm path;
      - false bad-wrap reports;
      - alert records are chain records: a member who watches the chain
        size in tree heads can see records appear that it cannot read,
        for example after its own request of a decoy or a burst of
        requests (F3);
    - §87 "Decoys" (P6-13):
      - who sees the marks;
      - the server host can tell decoys;
      - responses do not tip off, but a decoy request adds records
        (its alert) visible as chain size in the next tree head (F3);
      - marking an existing item a decoy removes it from members' lists,
        which a member who listed it before can notice; `team decoy
        mark` warns, and new items make better decoys (F23);
      - a decoy found through the server's disk is not detected;
    - §88 "Rotation lists" (P6-16):
      - what each removal flags;
      - group over-flagging;
      - the 90-day window;
      - detection, not rotation: `coffer team edit` remains the remedy;
      - flags written before the entry;
    - §89 "Detection: not in this release" (P6-1, P6-17, P6-19, P6-20):
      - the emergency stop (plan 4), and what to do meanwhile: remove
        members, `rotate-list --released`, `team edit`;
      - the `top` alert;
      - per-shard chains;
      - plan 5's events;
      - TPM sealing.
  - The same file, existing sections:
    - §44's table: the "Not in this release" cells for alerts, reports,
      rotation lists and detection at upload point to §85–§88, and the
      emergency stop cell to §89;
    - §53: the N12 bullet becomes "detected by receipts (§85)", and the
      R12 bullet says the stop is refused until plan 4 (§89);
    - §81: "Detection and alerts are plan 6" becomes the P6-15 text, and
      the T8-3a bullet says the commitment closes it;
    - §82: "there is no rotation list until plan 6" becomes the P6-16
      text;
    - §42: TPM sealing points to plan 7 (P6-20);
    - the header list gains plan 6 (§85–§89).
  - `docs/security/verification-status.md`: rows under a new
    `<!-- stream: team plan 6 -->` marker, after the team plan 3 rows,
    for:
    - the chain (Tasks 1–3), receipts (Task 4), alerts and settings
      (Tasks 5–7), decoys (Task 8), the commitment and reports (Task 9),
      rotation lists (Task 10) and audit reports (Task 11);
    - the fuzz targets;
    - the e2e;
    - the race run.
  - `docs/superpowers/specs/2026-12-13-team-sharing-design.md`: only if
    the build changed a ruling. Amend §21, add the spec path to Step 4's
    `git add` (F19), and say so in the commit.
- Test: none new.

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the docs** above. Every number and name in them is
  copied from the code (constants, rule names, CLI text).
- [ ] **Step 2: Check the docs against the code**:
  `grep -n "plan 6" docs/security/known-limitations.md` finds no
  deferral left without its new status, and every § link resolves.
- [ ] **Step 3: Run the full gate:**
  - `go vet ./...`, `go test -count=1 ./...` and
    `go test -count=1 -tags e2e,testhooks ./...` on Windows;
  - `GOOS=linux` and `GOOS=darwin` builds with `CGO_ENABLED=0`;
  - WSL: `go test -race -count=1 -timeout 45m ./...` and the e2e with
    `-race`;
  - 60 s of each new fuzz target: `FuzzUnmarshalRecord`,
    `FuzzUnmarshalFilter`, `FuzzUnmarshalChainProofs`,
    `FuzzUnmarshalChainProofsReq`, `FuzzUnmarshalVersionResp`,
    `FuzzDecodeReceipts`, `FuzzUnmarshalAlert`,
    `FuzzUnmarshalSetting`, `FuzzUnmarshalSettingList`,
    `FuzzUnmarshalSettingsReq`, `FuzzUnmarshalSettingResult`,
    `FuzzUnmarshalBadReport`, `FuzzUnmarshalRotateList`,
    `FuzzUnmarshalRotateListReq`, `FuzzUnmarshalChainRecordsReq`,
    `FuzzUnmarshalFlag`, `FuzzUnmarshalChainRecordList`,
    `FuzzUnmarshalReportBody`, `FuzzUnmarshalTreeHead` (new in Task 2,
    F13), and the extended `FuzzSignedObjects` (with `Deny`, F14).

  All green. Record the results in verification-status.
- [ ] **Step 4: Commit**
  ```bash
  git add docs/security/known-limitations.md docs/security/verification-status.md
  # plus docs/superpowers/specs/2026-12-13-team-sharing-design.md if §21 was amended (F19)
  git commit -m "docs(team): detection limits, auditor notes and verification status" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

---

## Self-review

- **Spec coverage:**

  | Spec | Where |
  |---|---|
  | §11.1 local audit event types | existing kinds; membership change T4 (P6-19); share, accept, opt-in, admin open → plan 5 |
  | §11.1 the shard chain of every authenticated action, co-signed | T1–T3 (P6-2 to P6-5) |
  | §11.1 client entries sent to the shard, both sides | existing `PostAudit`, now recorded (T3) and receipted (T4) |
  | §11.1 signed reports of an item, a person or a scope | T11 (P6-18) |
  | §11.2 alerts to every admin of the scope; tunable by 2 team admins | T5, T6 (P6-8, P6-9) |
  | §11.2 rules 1–5 | T7 |
  | §11.2 rule 6 (`top` used) | reserved (P6-17) |
  | §11.2 rule 7 (stuck tier) | T5 |
  | §11.2 rule 8 (witness alarm) | the existing `MailAlarm` path (P6-8) |
  | §11.2 decoys | T6, T8 (P6-13) |
  | §11.3 emergency stop | refused until plan 4, with the seam and the 90-day list in T10 (P6-1) |
  | §9.1 decoy and stop rows | amended in §21; T8, T10 |
  | §9.3 shard chains co-signed like the log | T2 (P6-3) |
  | §9.4 rotation flags at removal | T10 (P6-16) |
  | §10.6 chain per shard | one chain now; `TreeHead.Chains` is a list (P6-2) |
  | §13 rows: alerts, audit reports, rotation | T5–T11; docs T13 |
  | §14 e2e "emergency stop" | its refusal, T12; the stop itself with plan 4 |
  | Deferrals to plan 6 | the table under Rulings |

- **Type consistency:** these names are each defined in one task and used
  unchanged in later ones:
  - `chain.Record` (with `Actor` and `Subject`), `chain.Kind` and its constants, `chain.Ref`,
    `chain.Filter`, `chain.Flag` and its reasons, `chain.MaxRefs`,
    `AppendChain`, `ChainLeaves` (T1);
  - `TreeHead.Chains`, `CheckChainGrowth`, `TypeChainProofs`,
    `ChainProofsReq`, `ChainProofs`, `ChainLeaf`, `chainRef`,
    `AppendChainForTest` (test only) (T2);
  - `record`, `canRead`, `VersionResp`, `revokeGrant(g, actor)` (T3);
  - `Receipt`, `MaxReceipts`, `ReceiptGrace`, `SyncResult.Missing` /
    `Changes` (T4);
  - `Alert`, `MailAlert`, `DomainAlert`, the `Rule…` ids, `raise`,
    `alertRecipients`, `AlertCooldown`, `MaxHeldAlerts`,
    `EvictOldestFrom`, `Alert.Dropped`, `KindTeamAlert` (T5);
  - `Setting`, `RuleSetting`, `DefaultRules`, `CheckRules`,
    `SettingResult`, `SettingEntry`, `MoreSensitive`, `s.rules` (T6);
  - `items.Deny`, `TypeDeny`, `noteRequest`, `noteRelease`,
    `RefuseStage`, `OnRefuse`, `NoteRefusal`, `s.rel` / `relRec`,
    `store.EachGrant`, `RotationWindow` (T7);
  - `s.decoys`, `noteDecoy`, `ItemInfo.Decoy` (T8);
  - `Version.ACommit`, `ACommitFor`, `RewrapCorruptError`, `BadReport`,
    `TypeReportBad` (T9);
  - `AddFlags`, `removalFlags`, `RotateListReq`,
    `FlagView`, `KindEmergencyStop` / `KindEmergencyResume` (T10);
  - `TypeChainRecords`, `ChainRecordList`, `ReportBody`,
    `VerifyReport` (T11).

  The request types are 38–44, the log kinds 16–17 and the mail kind 8.
- **Proportion:** the plan holds signatures, test names and pinned
  values. There are no code bodies; the only code blocks are commit
  commands.
