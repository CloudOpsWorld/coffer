# Team sharing, plan 2 of 6: threshold approvals (`k` ≥ 2) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `a_v` is split `k`-of-`N` with Shamir over GF(2^8). A grant
needs `k` distinct admins' approvals. Two team admins can strengthen the
§6.5 policy per scope and tier. Admin-set and `k` changes re-share current
versions in the background (Desmedt–Jajodia), and stuck tiers are
reported.

**Architecture:**
- A new stdlib-only package `internal/team/shamir` holds the field
  arithmetic, split, combine and the redistribution helpers.
- `items` stops embedding shares in the version. Each version gets **share
  records**: per-holder signed objects bound to an unsigned, canonical
  **share definition** (`ShareDef`) by its hash.
  - Epoch 0 is written by the author inside `PutVersion`.
  - Later epochs come from re-share jobs that admins' agents run in the
    background.
- A grant is a set of approvals under one derived `GrantID`. The server
  stores partial grants, refuses `W` for them, and notifies the grantee
  only when the grant is complete.
- Policy is a new team-log entry kind. `teamlog.State` answers the
  effective policy, admin counts and stuck tiers, and `items` reads them
  from the state.

**Tech Stack:**
- Go 1.25.4 and the standard library: `crypto/sha256`, `crypto/hkdf`,
  `crypto/aes`, `crypto/cipher`, `crypto/ed25519`, `io`.
- The repository's `internal/crypto/xwing` and `internal/secmem`.
- No new modules.

**Spec:** `docs/superpowers/specs/2026-12-13-team-sharing-design.md`. Read
§5.5, §6 (all), §9.1, §9.4, §13, §14 and §16–§18 before any task. Also
read plan 1 (`docs/superpowers/plans/2026-12-13-team-sharing-1-core-slice.md`)
and its rulings in `team-sharing-rulings.md` (R1–R43); they still bind
unless a P2 ruling below replaces one.

**The plan series** (as renumbered by plan 3, ruling P3-1; this plan was
written when groups came after security keys):

| Plan | Scope |
|---|---|
| 1 (merged) | Core slice with `k` = 1 |
| **2 (this, merged)** | `k` ≥ 2: Shamir, re-share, policies, stuck tiers |
| 3 | Groups (spec §16 item 7), without `top` |
| 4 | Security keys, top-tier keys, the `top` tier (with group `top` keys), weakening a policy |
| 5 | Lock sets; sharing and must-lock; opt-in escrow and admin opening |
| 6 | Detection: shard chains, alerts, decoys, emergency stop, rotation lists |
| 7 | Scale-out, and the §14 scale test as the design's tested target |

## Rulings

Each ruling: what was decided — why — what it costs if wrong. P2-1 to
P2-8 were made before planning; P2-9 onward are the planner's.

- **Ruling P2-1:** team wire, storage and signed-body formats change in
  place. There is no migration and no compatibility with plan-1 data. If
  `loadGrant` meets a grant item it cannot decode, it drops that item and
  does not fail. — No release or tag has shipped team sharing, and §16
  forbids real credentials before the external review. — Cost if wrong:
  testers re-create their test teams.
- **Ruling P2-2:** Shamir `k`-of-`N` over GF(2^8), byte by byte, in
  `internal/team/shamir`.
  - The package uses the standard library only.
  - Multiplication is the constant-time Russian-peasant/xtime loop over
    0x11B, with masks and no branches or table lookups on secret bytes.
  - x-coordinates are 1..255.
  - A share is x ‖ 32 bytes.
  - `k` = 1 is the degree-0 case, with one code path everywhere.

  — §6.3, and plan 1's "no new dependency". — Cost if wrong: a field or
  encoding change before release.
- **Ruling P2-3:** shares live apart from the version, in signed share
  records of an epoch.
  - Epoch 0 is written by the author with the version.
  - Later epochs come from redistribution.
  - Approvals name their epoch. All approvals of one grant name the same
    epoch.

  P2-12 fixes the types. — §6.5 needs re-sharing without a new version. —
  Cost if wrong: share sets are restructured before release.
- **Ruling P2-4:** policy is a new team-log entry, `KindPolicySet`, for a
  (scope, tier).
  - It has three fields: `k`, the ceiling in seconds (0 means until
    revoked, and only for standard) and reason-required.
  - The rule is 2 team admins.
  - Only strengthening is accepted. Any weakening returns
    `teamlog.ErrNeedsKeyCheck`, and `top` returns
    `teamlog.ErrNotImplemented`.
  - Allowed `k` is 1..N−1, where N is the scope's admin count at the
    entry.
  - "Security key required" and "lock-opening approvers" are plans 4 and 5
    (numbered as renumbered by plan 3, P3-1).

  `items` reads the policy from the state. The `ceiling` map arguments are
  removed. — §6.5, and plan 4 lifts weakening. — Cost if wrong: admins
  cannot lower a setting until plan 4.
- **Ruling P2-5:** a grant is a set of approvals under one GrantID, signed
  by distinct admins of the scope, none of whom is the grantee.
  - The approvals agree on every field except Approver, ShareToGrantee,
    ReasonC and NotAfter.
  - The effective NotAfter is the minimum.
  - The required count is max(policy `k` now, the epoch's `K`).
  - With fewer approvals the grant is pending. The server stores it,
    refuses `W` for it, and notifies the grantee only once it is complete.

  — §6.3 and §6.4 step 2. — Cost if wrong: approval flows change.
- **Ruling P2-6:** redistribution (Desmedt–Jajodia 1997) runs in admins'
  agents and never rebuilds `a_v`.
  - `K_old` current holders each send signed sub-shares sealed to each new
    holder.
  - Each new holder combines `K_old` of them into its new share, seals it
    to itself and posts it.
  - When every new holder has posted, the epoch is complete. The server
    then drops the sub-shares, and old epochs stop being offered.
  - `k` = 1 runs the same code: one sender, λ = 1, and the sub-share is
    `a_v`.
  - Bad sub-shares are a detectable denial of service (P2-17).

  — §6.5. — Cost if wrong: re-share jobs are redesigned.
- **Ruling P2-7:** `teamlog.Apply` refuses any admin removal, scope-admin
  removal or policy change that would leave any (scope, tier) with fewer
  than `k` admins.
  - Fewer than `k`+1 admins means the tier is **stuck**: server and
    clients refuse new approvals with `CodeStuck` / `ErrStuck`, and
    existing grants keep working.
  - Admins are told at sync and in `coffer team status` (P2-19).

  — §6.5 "There must always be someone to approve". — Cost if wrong: an
  admin cannot be removed until the team raises the admin count.
- **Ruling P2-8:** the §14 tests are tasks:
  - Shamir known-answer tests (KATs);
  - an access-rule property test;
  - a malicious-client harness;
  - policy-change tests;
  - an e2e test with `k` = 2;
  - fuzz targets for every new network decoder;
  - `-race` in the definition of done.

  — §14. — Cost: none.
- **Ruling P2-9 (server re-share gate):** `teamlog.Apply` cannot see item
  epochs, so `Server.appendEntry` also refuses
  (`CodeReshareFirst`, not retryable) any entry that would leave a current
  version's latest complete epoch with fewer than its `K` holders who are
  still admins of the scope.
  - Example: holders {A,B,C} with K = 2; D and E are added; A and B are
    removed before the re-share runs.
  - Clients do not repeat this check. They cannot see every item's epochs,
    and the check protects availability, not secrecy.

  — Without it a stalled re-share can strand a version for good. — Cost if
  wrong: an admin removal waits until pending re-shares finish. A
  malicious server can skip the gate, which costs only availability.
- **Ruling P2-10 (GrantID):**
  - GrantID = SHA-256("coffer team grant id\x00" ‖ team ‖ RequestID ‖
    ItemID ‖ requester key id ‖ U64(V))[:16].
  - The approval body carries RequestID, and `ValidGrant` checks the
    derivation with Grantee as the requester.
  - The server stores each request with all its envelopes when it is
    posted (7 days). The first approval must name a stored request whose
    requester is the grantee and whose item is the approval's item.
    `GrantView` returns that signed request with the caller's envelope,
    so a joining admin sees the member's own reason (§6.2) even when its
    inbox has lost the request.
  - A second admin who runs `team approve REQID` computes the same id,
    fetches the pending grant, and copies its NotBefore, Uses and Rights.
  - A pending grant is dropped at the earliest of: 7 days, its minimum
    NotAfter, or its epoch being superseded. Re-approving then reuses the
    id.

  — The approvers need a meeting point that needs no extra round trip. —
  Cost if wrong: two admins approving the same request at once on
  different versions make two grants. That is harmless.
- **Ruling P2-11 (notices and visibility):**
  - The grantee gets `MailGrant`, whose body is only the 16-byte grant id,
    once the grant is complete. Its client then fetches the approvals with
    `GetGrant`.
  - Partial approvals send no mail. Admins see them through the
    `PendingGrants` op, which `coffer team requests` shows.

  — k approvals with their envelopes exceed `MaxMailBody` (16 KiB). — Cost
  if wrong: one more round trip per grant.
- **Ruling P2-12 (share types):** see the sketch after this list.
  - `ShareDef` {team, item, V, VersionHash, Epoch, K, Holders[(key, x)]}
    is canonical and unsigned. Each `ShareRecord` binds to it by
    `DefHash`.
  - Each `ShareRecord` (domain `item/share`) holds one holder's x and its
    sealed share.
  - Epoch 0 records are signed by the version's author and travel inside
    `PutVersion` (stored atomically with the version). Records of epoch
    e > 0 are signed by their holder.
  - The share-set of P2-3 is {def, records}.
  - Approvers fetch only their own record (`GetShare`).

  — Per-holder records give a narrow fetch and a uniform check. A full
  holder list in every record would break the R26 frame budget. — Cost if
  wrong: the encoding changes before release.
- **Ruling P2-13 (deterministic definitions):**
  - Holders are the scope's admins (scope admins plus team admins) sorted
    by key id, with x = index + 1.
  - K is `st.Policy(scope, tier).K`.
  - The server never reuses an epoch number.
  - A state change in the middle of a job supersedes it: its sub-shares
    and records are deleted, and a new epoch number is used.

  — Every party must derive the same definition from the verified state. —
  Cost: none.
- **Ruling P2-14 (frozen senders):**
  - A sender must be a holder of the from-epoch and an admin of the scope
    now.
  - The server freezes the first `K_old` distinct senders whose
    sub-shares it accepted. A new holder combines exactly the frozen
    senders' sub-shares, and its record names
    `SendersHash`(sorted senders).
  - An epoch completes only when every new holder has posted the same
    `SendersHash`.

  — New holders that combine different sender sets land on different
  polynomials. — Cost: none.
- **Ruling P2-15:** an approval carries `Epoch`, `K` and `DefHash`.
  `ValidGrant` requires max(policy `k` now, `K`) approvals. Raising `k`
  therefore invalidates existing grants with fewer approvals. — The safe
  reading of P2-5. — Cost if wrong: members re-request after a `k` raise.
- **Ruling P2-16 (background re-share):**
  - The agent runs re-share jobs from `teamLoop` after each sync, only
    while the vault is unlocked, with no presence prompt.
  - Every sent or derived job is audited as `audit.KindTeamReshare`.
  - No I/O runs under `s.mu`, and all secrets are wiped.

  — It reveals no `a_v` and grants nobody access. It moves an admin's own
  share to the admins in the verified state, as R5 does for internal
  writes. — Cost if wrong: an extra prompt per job later.
- **Ruling P2-17 (corruption):** `items.OpenVersion` returns
  `ErrSharesCorrupt` when `W` matches `WSum` but the wrap key fails, which
  means the combined `a_v` is wrong.
  - The client reports the epoch and its frozen senders (`GetGrant`
    returns the server's per-epoch sender metadata).
  - Each new holder's derive audit event records each sender and the
    SHA-256 of the signed sub-share it used.
  - Recovery: an admin writes a fresh version from the credential's
    source (`coffer team edit`, with rotation if needed).

  — See "Spec issues" in the report: signatures attribute bytes, not
  badness. — Cost if wrong: weaker attribution until a verifiable scheme
  exists.
- **Ruling P2-18 (policy entry details):**
  - The scope must exist, and the tier is standard or sensitive.
  - Ceiling 0 is allowed only for standard; otherwise it is 60 s to 7 days
    for sensitive, or ≥ 60 s for standard.
  - An entry that changes nothing is refused (rule).
  - Deleting a scope drops its policies.

  — Keeps every policy meaningful. — Cost: none.
- **Ruling P2-19 (stuck surfaces):**
  - `SyncResult.Stuck` lists the stuck tiers of the scopes the member
    administers.
  - The agent audits a change in that set (`KindTeamSync`, Decision
    "stuck"), `coffer team sync` prints a one-line notice, and
    `coffer team status` lists every stuck tier.
  - Requests are still accepted while a tier is stuck. — The existing CLI
    surfaces. — Cost: none.
- **Ruling P2-20:** `GrantKey` combines every approval's share (at least
  `K`). If any share is bad, the result is `ErrSharesCorrupt` at open. —
  Simple and fail-closed. — Cost if wrong: one malicious approver blocks a
  grant it is part of, which it could do anyway by not approving.

Sketch for P2-12 (`ShareDef` and `ShareRecord`):

```go
type ShareDef struct {
	TeamID, ItemID [16]byte
	V              uint64
	VersionHash    [32]byte
	Epoch          uint32
	K              uint8
	Holders        []Holder
}

type ShareRecord struct {
	TeamID, ItemID [16]byte
	V              uint64
	Epoch          uint32
	DefHash        [32]byte
	Senders        [32]byte // 0 for epoch 0
	Holder         [32]byte
	X              uint8
	Sealed         []byte
}
```

## Global Constraints

- Dependencies: the Go standard library plus the vendored
  `golang.org/x/{crypto,sys,term}` only. No new module, no cgo in any new
  package.
- Network code only in `internal/team/...` and `cmd/coffer-server`. The
  personal vault, the agent socket, SSH and git paths open no connections.
  (`nonet_test.go`: only `internal/team/{transport,server,client (dial
  only),witness}` and `cmd/coffer-server`; `internal/team/shamir` and every
  other new code stay network-free, with no guard change.)
- No HTTP anywhere. TLS 1.3 only. `CurvePreferences` = `[]tls.CurveID{tls.X25519MLKEM768}` only. ALPN `coffer/1`.
- No certificate authorities and no system roots. Peer keys are checked
  against the verified team state.
- Every signed object is signed over `"coffer-team-v1" ‖ domain ‖ body`,
  where the domain is a fixed per-type string. Signed content uses the
  canonical binary encoding from Task 1, never JSON.
- Signatures: Ed25519, with an algorithm byte (1 = Ed25519) in every
  signed envelope.
- Encryption to a person: X-Wing (`internal/crypto/xwing`) plus HKDF-SHA-256
  and AES-256-GCM.
- Knock: exactly 96 bytes; ±90 s clock window; 180 s nonce cache; a 3 s read
  deadline; zero bytes sent on any rejection.
- Team log: RFC 9162 Merkle hashing (leaf = SHA-256(0x00‖data), node =
  SHA-256(0x01‖left‖right)).
- §9.1 signature rules, exactly as the spec's table.
- A team cannot be created without at least one witness, and the witness
  quorum is never below 1.
- **Item keys:**
  - `W_v` = AES-256-GCM(HKDF(`a_v`, info = "coffer team wrap" ‖ team-id ‖
    item-id ‖ v), `D_v`);
  - the content is AES-256-GCM under `D_v`, with AAD = team-id ‖ item-id ‖ v
    ‖ tier;
  - every edit creates a new version with new `D` and `a`.
- Grant validity, exactly as spec §6.3, with `k` from the effective policy
  (P2-4, P2-5, P2-15).
- Default policies (§6.5):
  - `standard`: `k` 1, until revoked;
  - `sensitive`: `k` 1, 7 days, reason required;
  - `top`: `k` 2, 24 hours, refused in this plan.

  Clients contact the server at least every 15 minutes while online.
- **Lock safety:** the agent's existing guarantee (known-limitations §41)
  extends to every team secret held in agent memory: identity private keys
  after unseal, `a_v`, `W_v`, `D_v`, the knock key and decrypted content.
  - A lock wipes them before any I/O.
  - No network I/O runs while `s.mu` is held.
  - Team secrets are reached only through the `withSecret` / source
    pattern, as in `internal/agent/wipe.go`.
- Every presence-gated operation goes through the existing `hw.Presence`
  prompt, with `hw.Prompt{Item, Requester, Reason}`.
- Real-hardware tests use only test-named keys and clean up afterwards. No
  test touches a user's real TPM or Windows Hello in a way that could cause
  lockout.
- Wording: never "unbreakable" or "untraceable"; state each guarantee with
  its assumption.
- Every task ends with `go vet ./...` and `go test ./...` green on Windows.
  Packages with concurrency also pass `go test -race` in WSL Ubuntu (see
  the `race2.sh` pattern: clone into WSL, `GOTOOLCHAIN=local`,
  `CGO_ENABLED=1`).
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  Never commit `.superpowers/`.
- **Added by this plan:**
  - Every decoder is bounded and strict (caps before allocation, canonical
    order, no trailing bytes). Every new decoder reachable from the network
    gets a `Fuzz…` target in its task.
  - Every new signed body has its own domain: `item/share`,
    `item/sub-share` and `teamlog/policy-set`. `item/version` and
    `item/approval` change their bodies in place (P2-1).
  - Every secret (`a_v`, shares, sub-shares, polynomial coefficients,
    Lagrange products) is wiped with `secmem.Wipe` before return.
  - GF(2^8) arithmetic on secrets uses no table lookup indexed by secret
    bytes and no branch on secret bytes.
  - No code path outside a grantee's `items.GrantKey` combines shares into
    `a_v`. Re-share code never calls `shamir.Combine`.
  - A task that changes a format updates every caller in the same commit
    and ends with `go build ./...` green.
  - R26 still holds. The largest `PutVersion` (version, def, `MaxShares`
    records, `W`, edit grant id) fits one frame with ≥ 32 KiB to spare.

## Review Focus

1. **Lock or restart in the middle of a re-share.**
   - A screen lock during a background job must wipe the shares and
     sub-shares at once.
   - A server restart in the middle of an epoch must neither offer a
     half-built epoch nor lose a frozen sender set.
   - The job resumes at the next sync.
   - Tests: Task 7 (`TestReshareRestart`) and Task 9 (`TestReshareLockMidJob`).
2. **The admin set changes while a grant is pending.** The second admin's
   approval of a pending grant whose epoch was superseded must get the
   retryable `CodeEpochChanged`. Then `team approve` again starts a fresh
   grant, and no half-grant is ever released. Tests: Task 5
   (`TestPendingGrantEpochSuperseded`) and Task 8.
3. **Approvers with different windows.**
   - The grant runs to the earliest NotAfter.
   - Each approval's own span must be within the ceiling.
   - A grant whose first approver's NotAfter has passed before the second
     approves is dropped, not completed. Test: Task 4
     (`TestValidGrantWindows`) and Task 5.
4. **Raising `k` while grants exist.** Grants with fewer approvals than
   the new `k` stop working everywhere: server `FetchW`, client cache and
   `team grants`. The member is told to re-request. Tests: Task 5
   (`TestRaiseKInvalidatesGrants`) and Task 11.
5. **Two admins approve the same request at the same moment.**
   - Both approvals are stored.
   - The grant completes exactly once.
   - The grantee gets exactly one `MailGrant`.

   Test: Task 5 (`TestConcurrentApprovals`, under `-race`).

---

### Task 1: Shamir over GF(2^8) with redistribution helpers

**Files:**
- Create: `internal/team/shamir/gf.go`, `internal/team/shamir/shamir.go`
- Test: `internal/team/shamir/gf_test.go`, `internal/team/shamir/shamir_test.go`

**Interfaces:**
- Consumes: `internal/secmem`.
- Produces:
  - `const SecretSize = 32`, `const ShareSize = 33` (a share is x ‖ y[32]).
  - `var ErrParams, ErrShares error`.
  - `func Split(secret []byte, k int, xs []byte, rnd io.Reader) ([][]byte, error)`:
    - `len(secret)` must be 32, with 1 ≤ `k` ≤ `len(xs)` ≤ 255, and the
      `xs` distinct and non-zero;
    - it reads exactly (`k`−1)·32 bytes with `io.ReadFull`. Coefficient
      `c` (1..`k`−1) of secret byte `j` is `rnd[(c−1)·32 + j]`;
    - it returns one share per x, in the order of `xs`;
    - it wipes the coefficients.
  - `func Combine(shares [][]byte) ([]byte, error)`: Lagrange interpolation
    at 0 over the given shares (at least 1, each 33 bytes, x distinct and
    non-zero). It returns 32 bytes, which the caller wipes.
  - `func Lagrange0(xs []byte) ([]byte, error)`: λ_i for interpolation at 0
    over `xs`.
  - `func SubShares(share []byte, k int, newXs []byte, rnd io.Reader) ([][]byte, error)`:
    `Split(share[1:], k, newXs, rnd)`. The old holder splits its own y.
  - `func CombineSubShares(senderXs []byte, subs [][]byte) ([]byte, error)`:
    - `subs[i]` is sender `i`'s sub-share for one recipient (33 bytes, the
      same x in all of them);
    - it returns that recipient's new share x ‖ Σ λ_i(`senderXs`) · y_i;
    - it refuses differing x's, duplicate or zero sender x's, and length
      mismatches.
  - Unexported: `func mul(a, b byte) byte` and `func inv(a byte) byte`
    (`a^254` by square-and-multiply with `mul`; `inv(0)` = 0, never called
    on 0 by this package).

- [ ] **Step 1: Write the failing tests**
  - `TestGFMulKAT`: `mul(0x57,0x83)==0xc1`, `mul(0x57,0x13)==0xfe` and
    `mul(0x83,0x02)==0x1d` (FIPS-197 §4.2).
  - `TestGFMulExhaustive`: for all 65 536 pairs, `mul` equals a test-only
    reference built from log/antilog tables with generator 0x03.
  - `TestGFInv`: `inv(0x53)==0xca`, and `mul(a, inv(a))==1` for every
    non-zero `a`.
  - `TestGFNoSecretBranches`: parse `gf.go` with `go/ast`. `mul` and `inv`
    may contain no `if`, `switch` or index expression, and only `for`
    loops with constant bounds.
  - `TestSplitKAT`: secret = bytes 0x00..0x1f, `k`=3, xs = {1,2,3,4,5}, rnd =
    bytes 0x80..0xbf. Then:
    - share 1 = `01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f`;
    - share 4 = `04d8cdf2e78c99a6b370655a4f24310e1b9386b9acc7d2edf83b2e11046f7a4550`;
    - SHA-256 of the five shares concatenated =
      `b1331519119a5e02f519eef46428e1004ca79a44bbd7da736b4e7645fb84aa85`.
  - `TestLagrangeKAT`: `Lagrange0({2,4,5}) == {0xd0,0x03,0xd2}`. ({1,2,3}
    gives all ones and must not be the only vector.)
  - `TestCombineKAT`: shares 2, 4 and 5 of `TestSplitKAT` combine to bytes
    0x00..0x1f.
  - `TestAnyKCombine`: for `n` ≤ 6 and every `k` ≤ `n`, every `k`-subset
    combines to the secret. For `n` = 10 and 255, test 50 random subsets.
  - `TestKMinusOneRevealsNothing`: for `k` = 2 (one share at x = 7) and
    `k` = 3 (shares at x = 7 and x = 200), brute-force every coefficient
    vector over one secret byte. For every candidate secret byte, each
    possible (`k`−1)-tuple of share bytes occurs exactly once.
  - `TestRedistribution`: for `k_old`, `k_new` ∈ {1,…,4}, an old holder
    set and a new holder set (different x's and sizes), `K_old` senders
    run `SubShares`, and each new holder runs `CombineSubShares`. Then:
    - any `k_new` new shares combine to the secret;
    - `k_new` − 1 new shares plus one old share do not, nor does a mix of
      `k_old` − 1 old shares plus one new share (for `k` ≥ 2);
    - `k_old` = `k_new` = 1 gives a new y equal to the secret.
  - `TestRefuses`: x = 0, duplicate x, `k` = 0, `k` > `n`, a 31- or
    33-byte secret, a short `rnd` (error, nothing returned), and mixed
    recipient x's in `CombineSubShares`.
- [ ] **Step 2: Run** `go test ./internal/team/shamir/` and see the tests fail.
- [ ] **Step 3: Implement** `gf.go`.
  - `mul` is the 8-round loop
    `p ^= a & -(b&1); hi := a >> 7; a = a<<1 ^ 0x1b & -hi; b >>= 1`.
  - `inv` is `a^254`.
- [ ] **Step 4: Implement** `shamir.go`. Polynomials are evaluated with
  Horner's rule using `mul`. `Lagrange0` uses `inv` of public x
  differences only.
- [ ] **Step 5: Run** `go test ./internal/team/shamir/ && go vet ./...` and
  see them pass.
- [ ] **Step 6: Commit**
  ```bash
  git add internal/team/shamir
  git commit -m "feat(team): Shamir over GF(2^8) with redistribution helpers" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 2: Policy entries, safety rules and stuck tiers in the team log

**Files:**
- Modify: `internal/team/teamlog/entry.go` (the kind, its name, the
  `PolicySet` body), `internal/team/teamlog/state.go` (`State.Policies`,
  `Clone`, `apply`, `policySet`, the removal checks in `scopeAdmin`,
  `teamAdmin` and `scope`, the lookups)
- Test: `internal/team/teamlog/policy_test.go` (new),
  `internal/team/teamlog/fuzz_test.go` (seed a `PolicySet` entry in
  `FuzzUnmarshalEntry`; add `FuzzPolicySetBody`)

**Interfaces:**
- Consumes: nothing new.
- Produces:
  - `KindPolicySet` (12, appended after `KindWitnessSet`); its name is
    `"policy-set"` and its domain `"teamlog/policy-set"`.
  - `const TierStandard uint8 = 1`, `TierSensitive = 2` and `TierTop = 3`,
    equal to the `items.Tier` values (Task 3 asserts this).
  - `type PolicySet struct{ Header; Scope string; Tier uint8; K uint8; Ceiling uint64 /*s; 0 = until revoked*/; ReasonRequired bool }`,
    with `Marshal` and `(*PolicySet).Unmarshal`. The bool is a U8 that
    must be 0 or 1.
  - `type Policy struct{ K uint8; Ceiling uint64; ReasonRequired bool }`.
  - `type PolicyKey struct{ Scope string; Tier uint8 }`.
  - `State.Policies map[PolicyKey]Policy` holds explicit entries only.
    `Clone` copies it.
  - `func DefaultPolicy(tier uint8) Policy`:
    - standard {1, 0, false};
    - sensitive {1, 604800, true};
    - top {2, 86400, true}.
  - `func (st *State) Policy(scope string, tier uint8) Policy` returns
    the explicit entry, or else the default.
  - `func (st *State) ScopeAdmins(scope string) [][32]byte`: the scope's
    admins plus the team admins, each a member, sorted by key id. This
    becomes the one definition used by `items` and the server.
  - `type StuckTier struct{ Scope string; Tier uint8; Admins, K int }`.
  - `func (st *State) Stuck() []StuckTier`: the (scope, standard or
    sensitive) pairs with `len(ScopeAdmins) < K+1`, sorted by scope and
    then tier.
  - `func (st *State) Approvable(scope string, tier uint8) bool`.
  - `var ErrNotImplemented = errors.New("teamlog: not implemented in this version")`.
  - `const SensitiveMaxCeiling = 7*24*3600` and `const MinCeiling = 60`.

- [ ] **Step 1: Write the failing tests** (`policy_test.go`, using the
  `world` helpers in `state_test.go`):
  - `TestPolicyDefaults`: `Policy` on a fresh scope returns
    `DefaultPolicy` for each tier.
  - `TestPolicySetStrengthen`: 2 team admins raise sensitive `k` to 2 on
    a scope with 3 admins, shorten its ceiling to 1 day, and add reason to
    standard. `Policy` reflects each change.
  - `TestPolicySetRules`:
    - one signature, or a scope admin who is not a team admin → `ErrRule`;
    - an unknown scope → `ErrRule`;
    - tier 3 → `ErrNotImplemented`;
    - tier 0 or 4 → `ErrRule`;
    - `k` = 0 → `ErrRule`;
    - `k` ≥ N (N = 3 admins, `k` = 3) → `ErrRule`;
    - ceiling 0 for sensitive, or 30 s, or 8 days for sensitive → `ErrRule`;
    - no change → `ErrRule`.
  - `TestPolicySetWeakening`: each of the following →
    `ErrNeedsKeyCheck`, and the state is unchanged:
    - lowering `k`;
    - lengthening a ceiling;
    - standard going from 1 day to 0;
    - dropping reason-required (on sensitive, or on standard after
      adding it).
  - `TestRemovalKeepsK`: with sensitive `k` = 2 on scope `ops` (admins: 2
    team admins + 1 scope admin), removing the scope admin is refused with
    `ErrRule`, naming the scope and tier. Removing a third team admin, when
    there are 4 team admins and `k` = 2 elsewhere, is accepted.
  - `TestStuck`: 4 admins, `k` = 3. Remove one admin (accepted: 3 ≥ `k`).
    Then `Stuck()` == [{ops, sensitive, 3, 3}] and
    `Approvable(ops, sensitive)` is false. Adding an admin clears it.
  - `TestScopeDeleteDropsPolicies` and `TestClonePolicies` (a changed
    clone leaves the original's policy alone).
  - `FuzzPolicySetBody`: `Unmarshal` never panics, and accepted bodies
    re-marshal to the same bytes.
- [ ] **Step 2: Run** `go test ./internal/team/teamlog/` and see them fail.
- [ ] **Step 3: Implement.**
  - `policySet` checks, in order:
    1. the header;
    2. `checkSigs` with `teamAdminKeys`, need 2;
    3. the scope exists;
    4. the tier (P2-18);
    5. the field ranges;
    6. strengthening against `st.Policy` (`ErrNeedsKeyCheck`);
    7. no-op;
    8. `K ≤ len(ScopeAdmins)−1`.
  - Then `scopeAdmin` removal, `teamAdmin` removal and `policySet` call
    `st.checkOpenable()` on the new state before returning. It refuses any
    scope × {standard, sensitive} with `len(ScopeAdmins) < Policy.K`.
  - Writes happen only after every check (the existing `apply` contract).
- [ ] **Step 4: Run** `go test ./internal/team/teamlog/`, plus
  `go test -fuzz=FuzzPolicySetBody -fuzztime=30s ./internal/team/teamlog/`,
  and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/teamlog
  git commit -m "feat(team): approval policy entries, k-safety rule and stuck tiers" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 3: Versions with separate share records (format change, all callers)

**Files:**
- Modify:
  - `internal/team/items/version.go`: `Version` loses `Shares`;
    `NewVersion`, `ShareOf`, `AcceptVersion`, `OpenVersion`;
    `scopeAdminSet` is replaced by `st.ScopeAdmins`.
  - `internal/team/items/grant.go`: `Approve` takes the def and record;
    `ShareToGrantee` holds 33 bytes.
  - `internal/team/proto/proto.go`: `PutVersion`, `TypeGetShare`,
    `MyShare`.
  - `internal/team/store/store.go`: `Version` carries the def and epoch-0
    records; `ShareEpoch`; `ShareRecord`.
  - `internal/team/server/ops.go`: `putVersion` (the N10 check now
    compares the def's holders **and** its K with `s.cur`; either
    differing → `CodeAdminSetChanged`, so a client whose state lags a
    policy change rebuilds), a new `getShare`.
  - `internal/team/server/server.go`: the `allowed` map and
    `handleLocked`.
  - `internal/team/client/client.go`: `putOnce`, `PrepareApprove` and
    `BuildApproval` fetch `GetShare`; `scopeAdmins` uses `st.ScopeAdmins`.
- Create: `internal/team/items/shares.go`
- Test:
  - new: `internal/team/items/shares_test.go`;
  - updated: `version_test.go`, `accept_test.go`, `malicious_test.go`,
    `size_test.go`, `fuzz_test.go`;
  - `internal/team/server/server_test.go` (put/get share cases);
  - `internal/team/proto/proto_test.go`.

**Interfaces:**
- Consumes:
  - from Task 1: `shamir.Split` and `shamir.ShareSize`;
  - from Task 2: `teamlog.State.ScopeAdmins`, `State.Policy` and the tier
    constants.
- Produces:
  - `DomainShare = "item/share"`.
  - `func VersionHash(s wire.Signed) [32]byte` =
    SHA-256("coffer team version\x00" ‖ s.Body).
  - `type Holder struct{ Key [32]byte; X uint8 }`.
  - `type ShareDef`, as in the P2-12 sketch, with `Marshal`,
    `UnmarshalShareDef(b []byte) (ShareDef, error)` and
    `Hash() [32]byte` = SHA-256("coffer team share def\x00" ‖ Marshal()).
    The decoder enforces:
    - the holders strictly ascending by key, with X = index+1;
    - 1 ≤ K ≤ len(Holders) ≤ `MaxShares`.
  - `func DefFor(st *teamlog.State, ver Version, versionHash [32]byte, epoch uint32) (ShareDef, error)`
    (P2-13).
  - `type ShareRecord`, as in the P2-12 sketch, with `Marshal`,
    `UnmarshalShareRecord`, `MaxSignedShare` and `MaxShareDef`.
  - The sealed share info string is `label(shareInfo, ctx, U32(epoch),
    U8(x), holder)`.
  - `type Built struct{ Version Version; Signed wire.Signed; Def ShareDef; Shares []wire.Signed }`.
  - `func NewVersion(teamID, itemID [16]byte, scope string, v uint64, tier Tier, content []byte, k uint8, admins []identity.Public, author *identity.Identity) (Built, error)`:
    - holders sorted by key id;
    - it splits `a` with `shamir.Split(a, k, xs, rand.Reader)`;
    - it seals each share and signs every record as the author;
    - it wipes `D`, `a` and the shares.
  - `func ShareOf(ver Version, def ShareDef, rec ShareRecord, id *identity.Identity) ([]byte, error)`
    returns 33 bytes. It checks that `rec` matches `def` and `id`.
  - `func VerifyShareRecord(teamID [16]byte, s wire.Signed, def ShareDef, signerPub ed25519.PublicKey, author [32]byte) (ShareRecord, error)`:
    - epoch 0: the signer is `author`;
    - epoch > 0: the signer is `rec.Holder`;
    - in both cases, `rec.DefHash == def.Hash()` and (Holder, X) is in
      `def`.
  - `func AcceptVersion(st *teamlog.State, s wire.Signed, def ShareDef, shares []wire.Signed, prev *Version, editApps []wire.Signed, now time.Time) (Version, error)`:
    - the plan-1 checks;
    - `def == DefFor(st, ver, VersionHash(s), 0)`, compared byte for byte;
    - exactly one valid author-signed record per holder.
  - `var ErrSharesCorrupt`: `OpenVersion` returns it when `W` matches
    `WSum` but the wrap key does not open `W`.
  - `func Approve(ver Version, def ShareDef, rec ShareRecord, approver *identity.Identity, grantee identity.Public, app Approval) (wire.Signed, error)`
    seals the approver's 33-byte share (x ‖ y) to the grantee.
    `Approval` gains no fields yet (Task 4).
  - `GranteeShare` now returns 33 bytes. Until Task 4 replaces it with
    `GrantKey`, client `Use` runs `shamir.Combine` on that single share
    (degree 0 gives y = `a_v`) and wipes it.
  - proto:
    - `PutVersion{Version, Def []byte; Shares [][]byte; W []byte; EditGrant [16]byte}`.
      It holds at most `items.MaxShares` shares, each ≤
      `items.MaxSignedShare`. A zero `EditGrant` means none, and the
      server loads that grant's stored approvals.
    - `TypeGetShare uint16 = 25`, whose body is `GetVersion{ItemID, V}`.
      Add it to `maxBody` (24 bytes) and the server's `allowed` map for
      `classMember`. A type missing from `maxBody` closes the session
      silently. The same applies to every type added in Tasks 5 and 6.
    - `MyShare{Epoch uint32; Def []byte; Share []byte}`, with
      `UnmarshalMyShare`.
  - store:
    - `Version` gains `Def []byte` and `Shares map[[32]byte][]byte`. All
      of it is written in the one atomic version file.
    - `func (s *Store) ShareEpoch(item [16]byte, v uint64) (uint32, error)`
      returns 0 until Task 7.
    - `func (s *Store) ShareRecord(item [16]byte, v uint64, epoch uint32, holder [32]byte) (def, rec []byte, err error)`.
  - server: `func (s *Server) getShare(ss *session, body []byte) ([]byte, *proto.Error)`
    serves only the caller's record of the current complete epoch
    (`CodeNotFound` otherwise).

- [ ] **Step 1: Write the failing tests**
  - `TestTierValuesMatchTeamlog`: `uint8(TierStandard) ==
    teamlog.TierStandard`, and likewise for the other two tiers.
  - `TestVersionRoundTripK` (`shares_test.go`): for `k` ∈ {1,2,3} with 4
    admins, any `k` admins' `ShareOf` shares combined with
    `shamir.Combine`, plus `W`, open the content. `k`−1 shares plus `W`
    give `ErrSharesCorrupt`.
  - `TestShareDefCanonical`: unsorted holders, X ≠ index+1, `K` = 0,
    `K` > N, and a trailing byte are each refused. `DefFor` equals the
    def `NewVersion` built.
  - `TestShareRecordBinding`: a record moved to another holder, epoch,
    def hash or version does not open (`ErrOpen`) or does not verify.
  - `TestAcceptVersionShares`: shares to a non-admin, a missing holder, a
    `K` ≠ the policy `k`, a record not signed by the author, and a def for
    another version hash are each refused.
  - `TestVersionFitsAFrame` (updated): `MaxSignedVersion` +
    `MaxShareDef` + `MaxShares`·(4+`MaxSignedShare`) + the envelope ≤
    1 MiB − 32 KiB.
  - `FuzzSignedObjects` (updated): seeds and decoders for `ShareDef` and
    `ShareRecord`.
  - proto: `FuzzUnmarshalPutVersion` and `FuzzUnmarshalMyShare`.
  - server: `TestPutVersionShares` (a policy `k` = 2 scope stores 2-of-3
    records, and `GetShare` returns only the caller's record),
    `TestGetShareNotHolder` (a member who is not an admin →
    `CodeNotFound`), and the existing N10 test (admin set changed →
    `CodeAdminSetChanged`).
- [ ] **Step 2: Run** `go test ./internal/team/...` and see them fail.
- [ ] **Step 3: Implement** items, then proto, store, server and client.
  Approvals still carry one share, and `ValidGrant` still wants exactly
  one approval until Task 4 (k = 1 behaviour unchanged).
- [ ] **Step 4: Run** `go build ./... && go vet ./... && go test ./...`
  and see it green, including `internal/agent` and `internal/cli`.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team
  git commit -m "feat(team): k-of-N share records separate from versions" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 4: Threshold grants in `items` (format change, all callers)

**Files:**
- Modify:
  - `internal/team/items/grant.go`:
    - `Approval` fields;
    - `GrantIDFor`;
    - `ValidGrant` and `ValidPending`;
    - `GrantKey`;
    - `CheckApprovable`;
    - remove `DefaultCeilings`, `sensitiveMax` and `ceilingFor`.
  - `internal/team/items/reason.go`: `SealApprovalReason` sets
    `RequestID`.
  - `internal/team/server/ops.go`: `postApproval`, `fetchW` and
    `putVersion`'s edit grant call the new signatures (single-approval
    grants behave as before).
  - `internal/team/client/client.go`: `grantValid`, `Use` (through
    `GrantKey`) and `BuildApproval`.
  - `internal/team/client/cache.go`: `Grant.Approvals [][]byte` and
    `Grant.Envelopes [][]byte` replace `Approval` and `Envelopes`.
  - `internal/agent/team.go`: `loadGrant` and `teamPersistLocked`, for
    the new grant fields (P2-1: an item it cannot decode is dropped).
- Test:
  - `internal/team/items/grant_test.go` (rewritten table);
  - `internal/team/items/malicious_test.go`;
  - `internal/team/client/client_test.go` (compile and k = 1 behaviour).

**Interfaces:**
- Consumes:
  - from Task 2: `st.Policy` and `st.Approvable`;
  - from Task 3: `ShareDef`, `ShareRecord`, `ShareOf` and `ErrSharesCorrupt`.
- Produces:
  - `Approval` gains `RequestID [16]byte`, `Epoch uint32`, `K uint8` and
    `DefHash [32]byte`. `ShareToGrantee` is `SealTo(grantee, x‖y)`, with
    info string `label(grantInfo, ctx, grantID, grantee, U32(epoch))`.
  - `func GrantIDFor(teamID, requestID, itemID [16]byte, requester [32]byte, v uint64) [16]byte` (P2-10).
    `ValidGrant` checks it with `requester` = Grantee.
  - `Approve` sets GrantID = `GrantIDFor(...)` and copies `Epoch`, `K` and
    `DefHash` from the def.
  - `type Grant struct{ ID, RequestID, ItemID [16]byte; V uint64; Tier Tier; Scope string; Grantee [32]byte; Epoch uint32; K uint8; DefHash [32]byte; NotBefore, NotAfter int64; Uses uint32; Rights uint8; Need int; Approvals []Approval }`.
    `NotAfter` is the minimum, and `Need` = max(policy `K`, approval `K`).
  - `func ValidGrant(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time) (Grant, error)`:
    - it needs `len(apps) ≥ Need`; with fewer it returns `ErrPending`;
    - it enforces at most `MaxShares` approvals.
  - `func ValidPending(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time) (Grant, error)`:
    the same checks, but 1 ≤ `len(apps)` is enough.
  - The checks, per approval and then across approvals:
    - the plan-1 checks (domain, signer, team/item/version/tier/scope,
      rights, self-approval, approver is a scope admin, grantee in scope);
    - `GrantID == GrantIDFor(...)`;
    - `K ≥ 1`;
    - distinct approvers (`ErrDuplicateApprover`);
    - every field except Approver, ShareToGrantee, ReasonC and NotAfter
      equal to the first approval's (`ErrMismatch`);
    - each approval's own span within `Policy.Ceiling` (`ErrCeiling`);
    - each approval has a reason when `Policy.ReasonRequired`
      (`ErrReasonRequired`);
    - NotBefore ≤ now < min NotAfter (`ErrExpired`).
  - `func CheckApprovable(st *teamlog.State, scope string, tier Tier) error`
    returns `ErrStuck`.
  - `func GranteeShare(ver Version, app Approval, id *identity.Identity) ([]byte, error)`
    returns 33 bytes.
  - `func GrantKey(ver Version, g Grant, id *identity.Identity) ([]byte, error)`:
    it opens every approval's share and runs `shamir.Combine` (P2-20). It
    wipes the shares, and the caller wipes `a`.
  - New errors: `ErrPending`, `ErrDuplicateApprover`, `ErrMismatch` and
    `ErrStuck`.
  - client: `Grant{…; Approvals [][]byte; Envelopes [][]byte; …}`. The
    two lists are parallel, one envelope list per approval (this member's
    only).

- [ ] **Step 1: Write the failing tests**
  - `TestValidGrantRules` (rewritten): one case per error above, plus
    valid grants for `k` ∈ {1,2,3}.
  - `TestValidGrantWindows`:
    - approvals with NotAfter now+1h and now+2h → grant NotAfter = now+1h;
    - at now+90m → `ErrExpired`;
    - one approval's span over the ceiling and the other's under →
      `ErrCeiling`.
  - `TestGrantIDBinding`: an approval whose GrantID is not
    `GrantIDFor(RequestID, …)` → `ErrNoGrant`.
  - `TestPendingNeed`: with policy `k` = 2, one approval →
    `ValidGrant`=`ErrPending` and `ValidPending` OK with `Need` = 2.
    After a policy raise to 3, two approvals → `ErrPending`.
  - `TestMixedEpochs`: approvals naming different epochs or DefHashes →
    `ErrMismatch`.
  - `TestCheckApprovableStuck`: on a stuck state → `ErrStuck`.
  - `TestGrantKeyCombines`: `k` = 2 of 3, and `GrantKey`+`W` opens. With
    one approval's share swapped for another grant's share,
    `OpenVersion` → `ErrSharesCorrupt`.
  - `TestMaliciousClientCannotOpen` (extended for `k` = 2): an admin with
    its own share and `W` cannot open; neither can a grantee with one of
    two approvals' shares and `W`.
- [ ] **Step 2: Run** `go test ./internal/team/items/` and see them fail.
- [ ] **Step 3: Implement** items, then update every caller.
  - The server and client pass one-element approval lists until Task 5.
  - `postApproval` still requires `ValidGrant` (complete) at this point,
    so the `k` = 1 flows are unchanged.
- [ ] **Step 4: Run** `go build ./... && go vet ./... && go test ./...` and
  see it green.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team internal/agent
  git commit -m "feat(team): threshold grants with policy-driven validity" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 5: Server pending grants, completion notices and stuck refusals

**Files:**
- Modify:
  - `internal/team/proto/proto.go`: types, codes and the mail kind.
  - `internal/team/store/store.go`: `Grant`, the grant files, and stored
    requests.
  - `internal/team/server/ops.go`:
    - `itemErr` gains the new mappings;
    - `postRequest` stores the request;
    - `postApproval`, `fetchW`, `revoke` and `putVersion` (edit grant);
    - new `getGrant` and `pendingGrants`.
  - `internal/team/server/server.go`: the `allowed` map, `handleLocked`,
    and `tickLocked` (expire pending grants).
  - `internal/team/client/client.go`: only `serverErr`, which maps the new
    codes to `ErrStuck`, `ErrPending` and `ErrEpochChanged`.
- Test:
  - `internal/team/server/grants_test.go` (new);
  - `internal/team/store/store_test.go`;
  - `internal/team/proto/grants_fuzz_test.go` (new).

**Interfaces:**
- Consumes: from Task 4, `items.ValidGrant`, `ValidPending`,
  `CheckApprovable` and `GrantIDFor`.
- Produces:
  - proto:
    - `TypeGetGrant uint16 = 26` (body `GrantID`) and
      `TypePendingGrants uint16 = 27` (empty body). Both go in `maxBody`
      (16 and 0 bytes) and in `allowed[classMember]`.
    - `GrantView{ID [16]byte; Complete bool; Need uint8; Senders [][32]byte; Request Reasoned; Approvals []Reasoned}`.
      `Request` is the signed request with only the caller's envelope.
      Each approval also carries only the caller's envelope. `Senders` is the
      epoch's frozen sender metadata, used for P2-17 reports (empty for
      epoch 0, and always empty until Task 7's store fills it).
    - `PendingGrantList{Grants []GrantView}` (at most `MaxPendingGrants` =
      256 per response), with `UnmarshalGrantView` and
      `UnmarshalPendingGrants`;
    - `MailGrant uint8 = 7`, whose body is the 16-byte grant id.
      `MailApproval` (2) is retired, and its value stays reserved.
    - `CodeStuck = 24`, `CodePendingGrant = 25`,
      `CodeEpochChanged = 26` (retryable) and `CodeReshareFirst = 27`.
  - store:
    - `Grant{ID, ItemID [16]byte; Grantee [32]byte; V uint64; Epoch uint32; Approvals []StoredApproval; Complete bool; Created int64; Uses uint32; Revoked, EditUsed bool}`,
      where `StoredApproval{Signed, Envelopes []byte}`;
    - `func (s *Store) AddApproval(id [16]byte, g Grant, a StoredApproval) (n int, err error)`
      writes one file per approval (`a-NNN`, each ≤ `maxGrantFile`). It
      returns `ErrExists` for a repeat approver, and the meta is written on
      the first approval.
    - `func (s *Store) MarkComplete(id [16]byte) error`, written after the
      approval file;
    - `func (s *Store) DropGrant(id [16]byte) error`;
    - `func (s *Store) PendingGrants() []Grant` (metadata, no approvals).
    - `func (s *Store) PutRequest(id [16]byte, signed, envelopes []byte, created int64) error`
      and `func (s *Store) Request(id [16]byte) (signed, envelopes []byte, err error)`.
      Requests are kept 7 days and pruned at tick; there are at most 4096
      (`ErrFull`).
  - server:
    - `itemErr` mappings:
      - `ErrStuck` → `CodeStuck`;
      - `ErrDuplicateApprover` → `CodeConflict`;
      - `ErrMismatch` → `CodeRefused`;
      - `ErrPending` on a grant the store marks `Complete` → `CodeNoGrant`
        ("the policy now needs more approvals; re-request");
      - any other `ErrPending` → `CodePendingGrant`.

      `postApproval` and `fetchW` pass the stored grant's `Complete` flag
      to the mapping.
    - `postRequest` also runs `PutRequest`, with every envelope.
    - `postApproval` steps:
      1. decode;
      2. `CheckApprovable` → `CodeStuck`;
      3. the epoch must be the current complete one → `CodeEpochChanged`;
      4. the version is current;
      5. for the first approval of a GrantID, the stored request must
         exist, verify (`items.VerifyRequest`), have
         Requester == Grantee and the same RequestID and ItemID
         (`CodeRefused` otherwise);
      6. `ValidPending` over the stored approvals plus the new one;
      7. store it;
      8. if `ValidGrant` passes, queue `MailGrant` and `MarkComplete`.

      A repeat of a stored approval (same bytes) is a no-op success that
      re-runs the completion check, so a crash between steps 7 and 8
      heals.
    - `fetchW` refuses an incomplete grant with `CodePendingGrant`.
    - `getGrant`: the grantee may read a complete grant; scope admins may
      read pending or complete ones. Anyone else gets `CodeNotFound`.
    - `pendingGrants` lists the pending grants in the caller's
      administered scopes.
    - `tickLocked` drops pending grants past `PendingLife`, past their
      minimum NotAfter, or whose epoch is no longer current.
    - The total number of pending grants is capped at 4096
      (`CodeFull`).

- [ ] **Step 1: Write the failing tests** (`grants_test.go`, using the
  `servertest` fixture with policy `k` = 2 set through the log):
  - `TestTwoApprovalsComplete`:
    - after A's approval, `GetGrant` by an admin shows 1 of 2 and the
      grantee's `FetchW` gets `CodePendingGrant`;
    - after B's approval, the grantee's mailbox holds exactly one
      `MailGrant`, `GetGrant` returns both approvals, and `FetchW`
      releases `W`.
  - `TestSameApproverTwice` → `CodeConflict`, and the grant stays at 1 of 2.
  - `TestApprovalMismatch`: B's approval with different Uses →
    `CodeRefused` (`ErrMismatch`).
  - `TestStuckRefusesApproval`:
    - remove admins until the tier is stuck;
    - a new approval → `CodeStuck`;
    - an existing complete grant still releases `W`.
  - `TestRaiseKInvalidatesGrants`: after raising `k` from 1 to 2, `FetchW`
    on a 1-approval grant → `CodeNoGrant`.
  - `TestPendingGrantEpochSuperseded`: the current epoch moves (test-only store hook `SetEpochForTest`, in an `export_test.go`) →
    B's approval gets `CodeEpochChanged`, and tick drops the pending grant.
  - `TestPendingGrantExpiry`: past the minimum NotAfter, tick drops it.
  - `TestConcurrentApprovals` (`-race`): A and B post at once → one
    `MailGrant` and a complete grant.
  - `TestGetGrantVisibility`: a non-admin member → `CodeNotFound`; the
    grantee on a pending grant → `CodeNotFound`.
  - `TestGrantCrashHeals` (store kill point after the approval file):
    re-posting B's approval completes the grant.
  - `TestApprovalWithoutRequest`: a first approval naming an unknown
    RequestID, or a request by another member than the grantee →
    `CodeRefused`.
  - `TestGrantViewCarriesRequest`: an admin's `GetGrant` returns the
    signed request with that admin's envelope only.
  - Fuzz: `FuzzUnmarshalGrantView` and `FuzzUnmarshalPendingGrants`.
- [ ] **Step 2: Run** `go test ./internal/team/server/ ./internal/team/store/ ./internal/team/proto/`
  and see them fail.
- [ ] **Step 3: Implement.** Notices go through the existing
  `QueueOut`/`deliver`/`DropOut` pattern with kind `MailGrant` and the
  grant id as tag.
- [ ] **Step 4: Run** `go test ./...` and `go test -race` (WSL) on
  `internal/team/server` and `internal/team/store`, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team
  git commit -m "feat(team): pending grants, completion notices and stuck refusals on the server" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 6: Re-share objects in `items` (sub-shares and derived shares)

**Files:**
- Create: `internal/team/items/reshare.go`
- Modify: `internal/team/proto/proto.go`, for the re-share messages only
  (no server code)
- Test:
  - `internal/team/items/reshare_test.go`;
  - `internal/team/items/fuzz_test.go` (seeds);
  - `internal/team/proto/reshare_fuzz_test.go`.

**Interfaces:**
- Consumes:
  - from Task 1: `shamir.SubShares`, `shamir.CombineSubShares`;
  - from Task 3: `ShareDef`, `ShareRecord`, `ShareOf`, `DefFor`,
    `VersionHash`.
- Produces:
  - `DomainSubShare = "item/sub-share"`.
  - `type SubShare struct{ TeamID, ItemID [16]byte; V uint64; FromEpoch, ToEpoch uint32; FromDef, ToDef [32]byte; Sender [32]byte; SenderX uint8; Recipient [32]byte; RecipientX uint8; Sealed []byte }`.
    It has `Marshal`, `UnmarshalSubShare` and `MaxSignedSubShare`.
  - `Sealed` = `SealTo(recipient, y[32])` with info string
    `label("coffer team sub-share\x00", ctx, U32(from), U32(to), sender, recipient)`.
  - `func SendersHash(senders [][32]byte) [32]byte`: SHA-256 over the
    sorted ids, with the label "coffer team senders\x00".
  - `func CheckJob(st *teamlog.State, ver Version, versionHash [32]byte, from, to ShareDef) error`:
    - `to` = `DefFor(st, ver, versionHash, to.Epoch)`;
    - `to.Epoch > from.Epoch`;
    - both defs name `ver` and `versionHash`.
  - `func NewSubShares(ver Version, from ShareDef, rec ShareRecord, to ShareDef, me *identity.Identity, recipients map[[32]byte]identity.Public) ([]wire.Signed, error)`:
    one signed sub-share per holder of `to`. `me` must hold `rec` in
    `from`. Everything is wiped.
  - `func VerifySubShare(teamID [16]byte, s wire.Signed, from, to ShareDef, senderPub ed25519.PublicKey) (SubShare, error)`.
  - `func DeriveShare(ver Version, from, to ShareDef, subs []SubShare, me *identity.Identity) (wire.Signed, error)`:
    - it needs exactly `from.K` subs from distinct `from` holders, all
      addressed to `me` with its X in `to`;
    - it runs `CombineSubShares` and seals the result to `me`;
    - it signs a `ShareRecord{Epoch: to.Epoch, DefHash: to.Hash(), Senders: SendersHash(…), Holder: me}`.
    - Nothing is combined into `a_v`.
  - proto:
    - `TypeReshareJobs uint16 = 28` (empty body), answered with
      `JobList{Jobs []Job}`;
    - `Job{From, To []byte /*ShareDef*/; Senders [][32]byte /*frozen, empty until K_old*/; MustSend, MustDerive bool}`;
    - `TypePostSubShares uint16 = 29` with body `SubShareList{Signed [][]byte}`;
    - `TypeGetSubShares uint16 = 30` with body `GetSubShares{ItemID [16]byte; V uint64; Epoch uint32}`,
      answered with a `SubShareList`;
    - `TypePostShare uint16 = 31` with body `Blob` (a signed
      `ShareRecord`);
    - caps: `MaxJobs` = 256 and lists ≤ `items.MaxShares`;
    - `maxBody` entries (types 28–31: 0, `4+MaxShares·(4+MaxSignedSubShare)`,
      28 and `4+MaxSignedShare`). Task 7 adds them to `allowed[classMember]`.

- [ ] **Step 1: Write the failing tests**
  - `TestReshareEndToEndItems`: version `k` = 2 of {A,B,C}; then add D
    and raise `k` to 3 (new def with 4 holders).
    - A and B run `NewSubShares`. A, B, C and D each `DeriveShare` from
      {A,B}'s sub-shares.
    - Any 3 new records' shares open the version (`shamir.Combine` in the
      test, plus `W`).
    - A mix of 2 old and 1 new share gives `ErrSharesCorrupt`.
  - `TestReshareK1`: `k` = 1 {A,B}, adding C: A's sub-shares only, and
    C's derived y equals `a_v` (the test knows `a_v` from `ShareOf`).
  - `TestCheckJobRefuses`: a `to` def that names a holder not in the
    state, a wrong K, a lower epoch or another version hash.
  - `TestDeriveRefuses`: too few or too many subs, a duplicate sender, a
    sender not in `from`, a sub for another recipient, or a mixed `ToDef`.
  - `TestVerifySubShareSigner`: a sub-share signed by a different holder
    than `Sender` is refused.
  - `TestBadSubShareDetected` (P2-17):
    - A sends sub-shares whose sealed y is random but correctly signed;
    - derivation succeeds;
    - combining any 3 new shares then gives `ErrSharesCorrupt` from
      `OpenVersion`;
    - each sub-share's signature verifies to its sender, so the derive
      record's `Senders` names A.
  - Fuzz: `FuzzSignedObjects` seeds for `SubShare`, plus
    `FuzzUnmarshalJobList`, `FuzzUnmarshalSubShareList` and
    `FuzzUnmarshalGetSubShares`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/team/items/ ./internal/team/proto/`
  and 30 s of each new fuzz target, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/items internal/team/proto
  git commit -m "feat(team): Desmedt-Jajodia sub-shares and derived share records" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 7: Server re-share jobs, epoch completion and the removal gate

**Files:**
- Modify:
  - `internal/team/store/store.go`: epochs, sub-shares and sender
    metadata.
  - `internal/team/server/ops.go`: new `reshareJobs`, `postSubShares`,
    `getSubShares` and `postShare`; `appendEntry` calls `reshareGate` and
    `planReshare`; `putVersion` calls `planReshare`.
  - `internal/team/server/server.go`: the `allowed` map, `handleLocked`
    and `load` (rebuild the job index).
- Create: `internal/team/server/reshare.go` (`planReshare`, the job index
  and `reshareGate`)
- Test: `internal/team/server/reshare_test.go`,
  `internal/team/store/reshare_test.go`

**Interfaces:**
- Consumes:
  - from Task 6: `items.CheckJob`, `VerifySubShare`,
    `VerifyShareRecord` and `SendersHash`, plus the proto messages;
  - from Task 2: `st.ScopeAdmins` and `st.Policy`.
- Produces:
  - store:
    - `StartEpoch(item [16]byte, v uint64, epoch uint32, def []byte) error`;
    - `InProgress(item, v) (epoch uint32, def []byte, ok bool)`;
    - `NextEpoch(item, v) uint32`, never reused;
    - `PutSubShares(item, v, epoch, sender [32]byte, signed [][]byte) error`
      (`ErrExists` for a second post by the same sender);
    - `FreezeSenders(item, v, epoch, senders [][32]byte) error` and
      `Senders(item, v, epoch) [][32]byte`;
    - `SubSharesFor(item, v, epoch, recipient [32]byte) ([][]byte, error)`;
    - `PutEpochShare(item, v, epoch, holder [32]byte, rec []byte) error`;
    - `CompleteEpoch(item, v, epoch) error`: it first writes the current
      pointer atomically, then deletes the sub-shares and older epochs'
      records, and keeps the epoch's sender metadata;
    - `AbandonEpoch(item, v, epoch) error`.
  - server:
    - `func (s *Server) planReshare(now time.Time)`:
      - it looks at every item's current version;
      - when the current complete def differs from
        `DefFor(s.cur, ver, hash, ·)` (holders or K), and no in-progress
        def equals the wanted one, it abandons any in-progress epoch and
        starts `NextEpoch` (P2-13).
    - `func (s *Server) reshareGate(ns *teamlog.State) *proto.Error`
      returns `CodeReshareFirst` (P2-9).
    - `reshareJobs` lists, for the caller:
      - `MustSend`: the caller is a `from` holder and a scope admin now,
        has not sent, and fewer than `K_old` senders are frozen;
      - `MustDerive`: the caller is a `to` holder, the senders are frozen,
        and it has not posted.
    - `postSubShares`:
      - every sub-share verifies (sender = the caller, a `from` holder
        and a current admin) and the set covers every `to` holder exactly
        once;
      - it freezes the senders once `K_old` distinct senders have posted;
      - later senders get `CodeConflict` ("enough sub-shares").
    - `getSubShares` returns the frozen senders' sub-shares addressed to
      the caller.
    - `postShare` requires the record to be signed by its holder, name
      the in-progress def and epoch, and have
      `Senders == SendersHash(frozen)`. When every `to` holder has posted,
      it runs `CompleteEpoch`, then drops the pending grants of the old
      epoch.

- [ ] **Step 1: Write the failing tests** (`reshare_test.go`; test
  clients act as agents through the fixture):
  - `TestReshareAddAdmin`: `k` = 2, 3 admins, add a 4th.
    - The jobs list `MustSend` for two old holders.
    - After two posts, the senders are frozen and a third post gets
      `CodeConflict`.
    - All 4 derive and post, the epoch is complete, and `GetShare`
      returns epoch 1 records.
    - An approval naming epoch 0 → `CodeEpochChanged`.
  - `TestReshareRaiseK`: `k` 1 → 2 starts a job, and K_old = 1 (one
    sender).
  - `TestReshareRemoveAdmin`: the removed admin's epoch-0 record is gone
    after completion, and it gets no job as a new holder.
  - `TestReshareSupersede`: the admin set changes in the middle of a job →
    the epoch is abandoned, the next job has a higher epoch, and old
    sub-shares are not served.
  - `TestReshareGate`: holders {A,B,C}, K = 2, add D and E, then remove
    A (accepted) and B (`CodeReshareFirst`). After the job completes,
    removing B is accepted.
  - `TestReshareRefusals`:
    - a sender who is not a `from` holder;
    - a sender who is no longer an admin;
    - a sub-share list missing a recipient;
    - a record whose `Senders` hash differs;
    - a record signed by someone else.
  - `TestReshareRestart`: a kill point after `FreezeSenders` and before
    the last `PutEpochShare`. After a restart the same frozen senders are
    served, and completion works.
  - `TestNewVersionCancelsJob`: `PutVersion` v+1 makes the jobs for v
    disappear.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.** Every store write uses the existing
  `writeAtomic`. Reads are capped (`maxSmallFile` for defs and records,
  `maxGrantFile` for a sub-share list). `planReshare` runs under `s.mu`
  and does CPU work and local storage only.
- [ ] **Step 4: Run** `go test ./internal/team/...` and `go test -race`
  (WSL) on server and store, and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/store internal/team/server
  git commit -m "feat(team): server re-share jobs, epoch completion and the removal gate" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 8: Client: grant fetching, joining approvals, re-share runner, stuck tiers

**Files:**
- Modify:
  - `internal/team/client/client.go`:
    - `processMail` handles `MailGrant`;
    - `Sync` fetches the completed grants and computes `SyncResult.Stuck`;
    - `PendingRequest`, `PrepareApprove`, `BuildApproval` and `Use`;
    - new `PendingGrants`, `PrepareJoin` and `ReshareTier`.
  - `internal/team/client/governance.go`: `Describe` for `KindPolicySet`.
- Create: `internal/team/client/reshare.go` (`Reshare`)
- Test: `internal/team/client/threshold_test.go`,
  `internal/team/client/reshare_test.go`

**Interfaces:**
- Consumes: from Tasks 4–7, `items.ValidGrant`, `GrantKey`,
  `GrantIDFor`, `CheckApprovable`, `CheckJob`, `NewSubShares`,
  `DeriveShare` and the proto ops.
- Produces:
  - `SyncResult` gains `Stuck []teamlog.StuckTier` (the scopes this
    member administers). Granted grants are now added only after
    `GetGrant` plus `ValidGrant` in the same session (at most `MaxMail`
    per sync).
  - `PendingRequest` gains `Share proto.MyShare` (the verified def and
    record) and `Pending *items.Grant` (nil when there is no pending
    grant).
  - `func (c *Client) PrepareApprove(ctx context.Context, b []byte) (PendingRequest, error)`
    also fetches `GetShare` and `GetGrant(GrantIDFor(…))`.
  - `func (c *Client) PrepareJoin(ctx context.Context, requestID [16]byte) (PendingRequest, error)`:
    for a pending grant whose request is not in the inbox. It is built
    from the `GrantView`'s signed request. Before anything is shown, it
    re-checks `items.VerifyRequest`, Requester == Grantee,
    RequestID/ItemID and `GrantIDFor`. It also opens the member's request
    reason with this admin's envelope.
  - `func (c *Client) BuildApproval(pr PendingRequest, dur time.Duration, uses uint32, rights uint8, reason string) (items.Approval, BuiltApproval, error)`.
    With `pr.Pending` set, it copies NotBefore and checks that
    `uses` and `rights` match (`ErrMismatch`). It runs `CheckApprovable`
    first (`ErrStuck`), and it verifies with `ValidPending` over the
    pending approvals plus its own.
  - `func (c *Client) PendingGrants(ctx context.Context) ([]items.Grant, error)`.
  - `func (c *Client) Reshare(ctx context.Context) (ReshareResult, error)`
    with `ReshareResult{Sent, Derived []ReshareDone}`, where
    `ReshareDone{ItemID [16]byte; V uint64; Epoch uint32; Senders [][32]byte; SubShareHashes [][32]byte}`:
    - for each job, it runs `CheckJob` against the verified state and
      skips mismatches until the next sync;
    - the crypto (`NewSubShares` / `DeriveShare`) runs inside
      `Keys.With`, and every network call runs outside it, as `putOnce`
      does;
    - it checks `c.life` between jobs and returns `ErrLocked` when
      locked.
  - `ErrSharesCorrupt`: `Use` maps the items error into one that names
    the epoch and `GrantView.Senders` (P2-17).
  - `ErrStuck`, `ErrPending` and `ErrEpochChanged` come from `serverErr`.
  - `Describe` prints the policy text, for example: "policy for ops /
    sensitive: k 1 → 2, ceiling 7 days → 1 day, reason required".

- [ ] **Step 1: Write the failing tests** (loopback fixture, three admin
  clients and a member):
  - `TestTwoAdminApproveAndUse`:
    - policy `k` = 2; A approves (the member's sync shows no grant);
    - B runs `PrepareApprove` on the same request: `pr.Pending` shows A,
      B approves, and the grant completes;
    - the member syncs, gets the grant, and `Use` returns the secret.
  - `TestJoinMismatch`: B passes `uses` = 0 against A's 1 → `ErrMismatch`,
    and nothing is posted.
  - `TestPrepareJoinWithoutInbox`: B's inbox has lost the request, and
    `PrepareJoin` from `PendingGrants` still lets B join.
  - `TestStuckReported`: after the removals that make `ops` sensitive
    stuck, `Sync` returns it in `Stuck`, and `BuildApproval` → `ErrStuck`
    before any I/O.
  - `TestReshareRunner`:
    - add an admin;
    - A's and B's `Reshare` send, and everyone's `Reshare` derives;
    - a new approval at epoch 1 by the new admin plus B opens for the
      member;
    - no call path invokes `shamir.Combine` outside `GrantKey`: a
      test-only counter hook in items counts `Combine` calls.
  - `TestReshareRefusesForeignHolder`: the server is replaced by a fake
    `Conn` that lists a job whose `to` def holds a non-admin key, and
    `Reshare` posts nothing.
  - `TestUseCorruptNamesSenders`: a corrupt epoch (`TestBadSubShareDetected`
    setup over the fixture) → `Use` returns `ErrSharesCorrupt`, and the
    message holds the bad sender's name.
  - `TestDescribePolicy`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/team/client/` and `go test -race`
  (WSL), and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/team/client internal/team/items
  git commit -m "feat(team): client threshold approvals, grant fetch and re-share runner" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 9: Agent: joining approvals, policy proposals, background re-share, stuck notices

**Files:**
- Modify:
  - `internal/agent/team.go`:
    - `opTeamApprove`: join flow and the new response;
    - `opTeamPropose`: change `policy-set`;
    - new `opTeamPolicy`;
    - `opTeamRequests`: pending approvals;
    - `opTeamStatus` and `TeamStatus.Stuck`;
    - `teamLoop` and `teamSyncNow`: stuck audit and re-share;
    - new `teamReshare`;
    - `TeamItemInfo` policy fields;
    - `GrantInfo.Approvers`;
    - the `handleTeam` map.
  - `internal/audit/audit.go`: `KindTeamReshare = "team-reshare"`.
- Test:
  - `internal/agent/team_threshold_test.go` (new);
  - `internal/agent/team_lock_test.go` (`TestReshareLockMidJob`).

**Interfaces:**
- Consumes: from Task 8, `client.PrepareApprove`, `PrepareJoin`,
  `BuildApproval`, `PendingGrants`, `Reshare` and `SyncResult.Stuck`.
- Produces:
  - op `team-approve`:
    - Args as before, plus "join" (= "1" when the CLI asks to join without
      explicit term flags);
    - with a pending grant and no explicit uses or edit, it takes the
      pending grant's terms;
    - an explicit conflict → `badRequest`;
    - the prompt adds "joining the grant already approved by NAME,…
      (n of k)";
    - Data: `{"grant": hex, "approvals": n, "need": k}`.
  - op `team-propose` change `"policy-set"`: Args scope, tier
    ("standard"|"sensitive"), k, ceiling (a Go duration, or "until-revoked")
    and reason-required ("1"). Missing fields default to the current
    effective policy.
  - op `team-policy`: Args scope (optional). No I/O.
    - Data: `[]PolicyInfo{Scope, Tier string; K int; Ceiling string; ReasonRequired bool; Admins int; Stuck bool}`.
  - `RequestInfo` gains `Approvals int`, `Need int` and
    `Approvers []string`, filled from `PendingGrants` (network).
  - `TeamStatus` gains `Stuck []string`, for example "scope ops, tier
    sensitive: 2 admins, needs 3 (k = 2); no new grants".
  - `TeamItemInfo` gains `K int`, `CeilingS int64` and
    `ReasonRequired bool`.
  - `GrantInfo` gains `Approvers []string`.
  - `func (s *Server) teamReshare(ts *teamSession)`:
    - it is called from `teamLoop` after a successful sync, outside
      `s.mu`, the same way `teamSyncNow` handles locking;
    - after the call it audits each `ReshareDone` as `KindTeamReshare`,
      including the senders and sub-share hashes (P2-17);
    - it runs no prompt (P2-16).
  - Stuck changes are audited as `KindTeamSync`, Decision "stuck"
    (P2-19).

- [ ] **Step 1: Write the failing tests**
  - `TestAgentApproveJoin`: two admin agents and `k` = 2.
    - The first `team-approve` returns `approvals` 1 / `need` 2.
    - The second returns 2/2, and its prompt text names the first
      approver.
  - `TestAgentApproveJoinConflict`: the second admin passes uses=0 →
    refused before the prompt.
  - `TestAgentPolicyPropose`: `team-propose` with change=policy-set
    returns a pending change whose description is `Describe`'s text.
    After `team-cosign`, `team-policy` shows the new values.
  - `TestAgentStatusStuck`: `TeamStatus.Stuck` lists the stuck tier, and
    one `team-sync` audit event with Decision "stuck" is written per
    change, not per sync.
  - `TestAgentBackgroundReshare`: after adding an admin, `teamLoop` ticks
    (short interval in the test) complete the epoch. The audit holds the
    `team-reshare` events with senders.
  - `TestReshareLockMidJob`: a fake conn blocks inside `PostSubShares`,
    and the vault locks. The identity and shares are wiped before the call
    returns, the job fails with `ErrLocked`, and after unlock the next tick
    finishes it.
  - `TestLoadGrantOldFormatDropped` (P2-1).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/agent/` and `go test -race`
  (WSL), and see them pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/agent internal/audit
  git commit -m "feat(agent): threshold approvals, policy proposals and background re-share" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 10: CLI: `team policy`, joining approvals, stuck output

**Files:**
- Modify:
  - `internal/cli/team.go`:
    - `teamSubs`: `policy` and `policy set`;
    - new `teamPolicy` and `teamPolicySet`;
    - `teamApprove`: join messages and flag handling;
    - `teamPrintRequests`: approvals column;
    - `teamPrintStatus`: stuck lines;
    - `teamPrintSync`: stuck notice;
    - `teamPrintGrants`: approvers;
    - `checkCeiling` and `teamCeiling` use `TeamItemInfo.CeilingS`
      instead of hard-coded defaults.
- Test: `internal/cli/team_test.go`

**Interfaces:**
- Consumes: from Task 9, the agent ops and data types.
- Produces:
  - `coffer team policy [SCOPE]` lists the effective policies.
  - `coffer team policy set SCOPE TIER [--k N] [--ceiling DUR|--until-revoked] [--reason-required]`
    proposes a change. It prints "Proposed: …" and the cosign hint, as
    `teamPropose` does. Help text: "only strengthening (raise k, shorten
    the ceiling, add a reason) is possible in this version".
  - `coffer team approve REQID …`:
    - without `--once`, `--unlimited` or `--edit`, it joins a pending
      grant on that request with the pending grant's terms;
    - an explicit flag that conflicts is refused, and the error names the
      pending terms;
    - output: "Approval recorded (1 of 2); another admin must run `coffer
      team approve REQID`." or "Grant … complete (2 of 2) and delivered.".
  - `team requests` adds "approved 1/2 by NAME" for pending ones.
  - `team status` prints a "Stuck:" block.
  - `team sync` prints "N tier(s) stuck: see `coffer team status`" when
    `Stuck` is non-empty.

- [ ] **Step 1: Write the failing tests** (fake `teamAgent`, as in the
  existing CLI tests):
  - `TestTeamPolicySetArgs`: tier validation, `--ceiling` together with
    `--until-revoked` → usage error, and the args map sent.
  - `TestTeamApproveJoinOutput`: both outputs.
  - `TestTeamApproveJoinConflict`.
  - `TestTeamStatusStuck`.
  - `TestTeamSyncStuck`.
  - `TestCheckCeilingFromPolicy`: a policy of 1 day refuses
    `--for 2d` locally.
  - `TestTeamUsageListsPolicy`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.** Use the existing `clean`, `teamFlags`,
  `parse` and `teamDo` helpers. All printed server text goes through
  `clean`.
- [ ] **Step 4: Run** `go test ./internal/cli/` and see it pass.
- [ ] **Step 5: Commit**
  ```bash
  git add internal/cli
  git commit -m "feat(cli): team policy, joined approvals and stuck tiers" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 11: The §14 access-rule property test and adversary harnesses

**Files:**
- Create:
  - `internal/team/items/property_test.go`;
  - `internal/team/items/collude_test.go`;
  - `internal/team/client/policy_change_test.go`.
- Modify: `internal/team/items/malicious_test.go`

**Interfaces:**
- Consumes: everything above; nothing new is produced. Only test code
  changes, unless a test finds a bug. Each bug is fixed in its owning
  package with its own unit test, and noted in the commit message.

- [ ] **Step 1: Write the tests**
  - `TestAccessRuleProperty` (`property_test.go`). It runs 200 random
    seeded cases, with the seed printed on failure:
    - random teams: 2–4 team admins, 0–3 scope admins, 1–4 members;
    - random tier, policy `k` in 1..N−1, a random subset of approvers and
      random knowledge of `W`.
    - Assert that `D_v` is recoverable exactly when the §6.3 rule holds:
      ≥ `k` shares (from distinct holders of one epoch) **and** `W`.
    - Also for one re-share between random admin sets: new-epoch shares
      follow the same rule, and old/new mixes never open.
  - `TestMaliciousClientK2` (`malicious_test.go`). The harness skips
    every app-level check (calls the crypto directly with whatever it
    holds). With `k` ≥ 2:
    - one admin with its own share and `W` fails;
    - a grantee with `k`−1 approvals' shares and `W` fails;
    - shares of version v plus `W` of v+1 fail;
    - a removed admin's old share plus one current admin's new share fails.
  - `TestServerPlusOneAdmin` (`collude_test.go`). The harness is the
    server's storage (all `W`, all records) plus one admin's identity:
    - `k` = 1: opening succeeds ("not held");
    - `k` ≥ 2: it fails.
  - `TestPolicyChanges` (`policy_change_test.go`, loopback fixture and
    real clients):
    1. raise `k` 1 → 2: a re-share runs; old 1-approval grants stop
       working; 2-approval grants work;
    2. add an admin: the re-share runs, and the new admin approves;
    3. remove an admin: the re-share runs, and the removed admin's old
       share does not combine with the new ones;
    4. drop below `k`+1: stuck is reported to every admin client, new
       approvals are refused, and existing grants still open;
    5. dropping below `k` is refused by the log.
- [ ] **Step 2: Run** `go test ./internal/team/items/ ./internal/team/client/`
  and fix anything that fails in its owning package.
- [ ] **Step 3: Run** `go test -race` (WSL) on `internal/team/client` and
  see it pass.
- [ ] **Step 4: Commit**
  ```bash
  git add internal/team
  git commit -m "test(team): access-rule property test, adversary harnesses, policy changes" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

### Task 12: End to end with `k` = 2, docs and the full gate

**Files:**
- Modify:
  - `e2e/team_test.go`: new `TestTeamThresholdE2E`, reusing the existing
    helpers.
  - `docs/security/known-limitations.md`, with these sections:
    - the `k` = 1 admin-plus-host risk, now configurable;
    - re-share is not verifiable (DoS, attribution limit, recovery by a
      fresh version);
    - a removed admin keeps old shares (`k` = 1: `a_v`; `k` ≥ 2: useless
      alone);
    - raising `k` invalidates existing grants;
    - weakening needs plan 4;
    - the P2-9 gate is server-enforced only.
  - `docs/security/verification-status.md`, with rows for Shamir KATs,
    the property test, the harnesses and the fuzz targets.
- Test: `e2e/team_test.go`

**Interfaces:**
- Consumes: the CLI from Task 10 and the binaries.

- [ ] **Step 1: Write the failing e2e test** `TestTeamThresholdE2E`. It
  uses real `coffer` and `coffer-server` processes, a witness and
  loopback. Steps:
  1. found a team (A, B) and add a third team admin C (propose and
     co-sign) and a member M;
  2. create scope `ops` and run `team policy set ops sensitive --k 2`
     (A proposes, B co-signs); `team policy ops` shows k 2;
  3. A adds `ops/db` (`sensitive`); M runs
     `team request ops/db --for 1h --reason r`;
  4. A runs `team approve REQ --for 30m --reason ok`: "1 of 2"; M's
     `team get` is refused (no grant);
  5. B runs `team approve REQ --for 45m --reason ok`: "2 of 2"; M's
     `team sync` then `team get --force` returns the value;
  6. add a fourth team admin D; after up to 3 sync intervals (short in
     the test), a new request is approved by C and D and opens for M.
     This proves the epoch completed, since D had no share before;
  7. remove C and D as team admins (each proposed and co-signed);
     `team status` on A shows "Stuck:" for `ops` sensitive; A's
     `team approve` on a new request is refused with "stuck"; M's
     existing grant still opens.
- [ ] **Step 2: Run** `go test -tags e2e,testhooks ./e2e/ -run Team` and
  see it fail.
- [ ] **Step 3: Fix what it finds** (in the owning package, with a unit
  test for each bug), and write the docs.
- [ ] **Step 4: Run the full gate:**
  - `go vet ./...`, `go test -count=1 ./...` and
    `go test -count=1 -tags e2e,testhooks ./...` on Windows;
  - `GOOS=linux` and `GOOS=darwin` builds with `CGO_ENABLED=0`;
  - WSL: `go test -race -count=1 ./...` and the e2e with `-race`;
  - 60 s of every fuzz target added in Tasks 2–7.

  All green.
- [ ] **Step 5: Commit**
  ```bash
  git add e2e docs/security
  git commit -m "test(team): k=2 end to end; threshold docs and auditor notes" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
  ```

---

## Self-review

- **Spec coverage:**

  | Spec | Where |
  |---|---|
  | §5.5 / §6.5 `k` and ceiling and reason settings | T2, T4, T9, T10 |
  | §6.5 security-key and lock-opening settings | out of scope (plans 4 and 5, P2-4) |
  | §6.5 "always someone to approve" and stuck | T2, T5, T8–T10 |
  | §6.5 weakening needs keys | T2 (refused with `ErrNeedsKeyCheck`) |
  | §6.5 re-share (DJ), `k` = 1 case, non-verifiability | T1, T6–T9 (P2-17) |
  | §6.3 split, rule table, `k` approvals, distinct admins, reasons | T3, T4, T11 |
  | §6.4 step 2 shortest window | T4 |
  | §9.1 policy row (2 team admins) | T2 |
  | §9.4 admin removal re-shares | T7 |
  | §13 residual risks | T12 docs |
  | §14 unit, property, harness, policy, e2e, race | T1, T11, T12 |
  | §17 redistribution scheduling among agents | T9 (P2-16) |

- **Type consistency:** these names are each defined in one task and used
  unchanged in later ones:
  - `ShareDef`, `ShareRecord`, `SubShare` and `Grant`;
  - `GrantIDFor`, `ValidGrant`, `ValidPending` and `GrantKey`;
  - `MyShare`, `GrantView`, `Job` and `SubShareList`;
  - `CodeStuck`/`ErrStuck`, `CodePendingGrant`/`ErrPending`,
    `CodeEpochChanged`/`ErrEpochChanged` and `CodeReshareFirst`.

  The proto type numbers are 25–31, the mail kind is 7 and the codes are
  24–27.
- **Proportion:** the plan holds signatures, test names and pinned
  values. Code blocks are limited to the P2-12 type sketch, the GF loop
  shape (P2-2) and commit commands.
