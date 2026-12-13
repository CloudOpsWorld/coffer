# Team sharing, plan 1 of 6: the core slice — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working end-to-end team: two founders create a team on a silent
TLS 1.3 server with a witness, admit a member with two admins, store a
team item, and let the member use it through a one-admin grant
(`k` = 1, tiers `standard` and `sensitive`), with expiry, revocation and
versioned edits.

**Architecture:**
- New packages live under `internal/team/...`. They are the only code that
  opens network connections.
- The agent runs the client side, because the identity keys live in the
  vault. It follows the existing wipe-first lock rules.
- A new binary `cmd/coffer-server` runs the server. In this plan one
  process plays every server role (front node, log shard and item shard),
  with the role boundaries kept in the code.
- A second process mode, `coffer-server witness`, co-signs the team log.

**Tech Stack:**
- Go 1.25.4, standard library only (`crypto/tls`, `crypto/ed25519`,
  `crypto/x509`, `crypto/hkdf`, `crypto/sha256`), plus the repository's
  `internal/crypto/xwing`.
- No new modules.

**Spec:** `docs/superpowers/specs/2026-12-13-team-sharing-design.md` (read
§6.3–§6.4, §9, §10.2–§10.5 and §13 before any task). Parent specs:
`2026-12-10-local-vault-design.md`, `2026-12-13-vault-items-v2-design.md`.

**The plan series:**

| Plan | Scope |
|---|---|
| **1 (this)** | Core slice: wire, Merkle log, team log rules, witness, knock, TLS, server, identities, joining, items with `k` = 1, grants, expiry, revoke, versions, CLI, e2e |
| 2 | `k` ≥ 2: Shamir, redistribution, the §6.5 policy settings, stuck-tier reporting |
| 3 | Security keys (spike first: Windows `webauthn.dll` PRF, Linux CTAP2, macOS), top-tier keys, the `top` tier |
| 4 | Groups; lock sets (§8.1); sharing and must-lock; opt-in escrow and admin opening |
| 5 | Detection: shard chains co-signed, alerts, decoys, emergency stop, rotation lists |
| 6 | Scale-out: split roles into front nodes, shards and a log shard; node set and shard map; standby and promotion; backups with storage-key shares; the scale test |

## Global Constraints

- Dependencies: the Go standard library plus the vendored
  `golang.org/x/{crypto,sys,term}` only. No new module, no cgo in any new
  package.
- Network code only in `internal/team/...` and `cmd/coffer-server`. The
  personal vault, the agent socket, SSH and git paths open no connections.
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
- Grant validity, exactly as spec §6.3 (with `k` = 1 in this plan).
- Default grant ceilings: `standard` until revoked; `sensitive` 7 days.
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

## Review Focus

1. **Clock skew and sleep.**
   - A laptop whose clock is minutes off, or that wakes from sleep, must
     get a clear "clock" error, not silence, from the knock window.
   - Grant expiry must use the server's clock for `W` releases and the wall
     clock (not monotonic) locally, as the agent's idle timer does (B-14).
   - Tests are in Tasks 5 and 11.
2. **Crash consistency on the server.** A crash mid-write must never leave
   a half-written log entry, version or grant that a later read accepts.
   Writes go to a temp file, fsync, rename, then fsync the directory.
   Tested in Task 8.
3. **Hostile input before authentication.** Malformed knocks, oversized
   frames, truncated encodings and huge proof arrays must be refused in
   bounded time and memory. Fuzz tests are in Tasks 1, 2, 5 and 6.
4. **Lock during a network call.** A screen lock while the agent waits on
   the server must wipe the team secrets at once. The pending call then
   fails with "locked", as unlock already does. Tested in Task 10.
5. **Concurrent edits.** Two editors creating version `v+1` from `v` at the
   same time: the server accepts exactly one, and the other gets
   `ErrConflict`. Tested in Task 9.

---

### Task 1: Canonical wire encoding and signed envelopes

**Files:**
- Create: `internal/team/wire/wire.go`, `internal/team/wire/signed.go`
- Test: `internal/team/wire/wire_test.go`, `internal/team/wire/fuzz_test.go`

**Interfaces:**
- Produces:
  - `type Enc struct{ ... }` with:
    - `func (e *Enc) U8(v uint8)`, `U16`, `U32`, `U64`, `Bytes(b []byte)`
      (u32 length prefix), `String(s string)`, `Fixed(b []byte)`;
    - `func (e *Enc) Out() []byte`.
  - `type Dec struct{ ... }`, created with `NewDec(b []byte, maxBytes int) *Dec`:
    - the same readers, each returning the value and recording the first
      error;
    - `func (d *Dec) Done() error`, which fails on trailing bytes or an
      earlier error;
    - `Bytes` takes a per-field cap: `Bytes(max int) []byte`.
  - `type Signed struct{ Alg uint8; Signer [32]byte; Domain string; Body []byte; Sig []byte }`,
    where `Signer` = SHA-256 of the Ed25519 public key.
  - `func Sign(priv ed25519.PrivateKey, domain string, body []byte) Signed`.
  - `func (s Signed) Verify(pub ed25519.PublicKey) error`, which checks Alg,
    Signer and Domain match.
  - `func (s Signed) Marshal() []byte` and
    `func UnmarshalSigned(b []byte) (Signed, error)`.
  - `func KeyID(pub ed25519.PublicKey) [32]byte`.
  - Errors: `ErrTruncated`, `ErrTrailing`, `ErrTooLong`, `ErrBadSig`,
    `ErrAlg`.

- [ ] **Step 1: Write the failing tests**
  - `TestEncDecRoundTrip`: every type round-trips; `Done()` is nil.
  - `TestDecTrailing`: one extra byte gives `ErrTrailing`.
  - `TestDecTruncated`: every truncation of a valid encoding gives
    `ErrTruncated`.
  - `TestDecBytesCap`: a length prefix of 1<<31 with cap 1024 gives
    `ErrTooLong`, without allocating.
  - `TestSignVerify`: a valid signature verifies. Flipping any bit of the
    Body, Domain or Sig gives `ErrBadSig`; a different key gives `ErrBadSig`.
  - `TestSignedDomainSeparation`: the same body signed under domain "a"
    does not verify under domain "b".
  - `FuzzUnmarshalSigned`: no panic; any decoded value re-marshals to the
    same bytes.
- [ ] **Step 2: Run** `go test ./internal/team/wire/` and see the tests
  fail (package missing).
- [ ] **Step 3: Implement.** The signature is computed over
  `"coffer-team-v1" ‖ U16(len(domain)) ‖ domain ‖ body`. Encoding is
  big-endian.
- [ ] **Step 4: Run** `go test ./internal/team/wire/` and
  `go test -fuzz=FuzzUnmarshalSigned -fuzztime=30s ./internal/team/wire/`.
  Both pass.
- [ ] **Step 5: Commit** `feat(team): canonical wire encoding and signed envelopes`.

### Task 2: RFC 9162 Merkle tree

**Files:**
- Create: `internal/team/merkle/merkle.go`
- Test: `internal/team/merkle/merkle_test.go`

**Interfaces:**
- Produces:
  - `func LeafHash(data []byte) [32]byte`
  - `func Root(leaves [][32]byte) [32]byte`
  - `func InclusionProof(index uint64, leaves [][32]byte) ([][32]byte, error)`
  - `func VerifyInclusion(index, size uint64, leaf [32]byte, proof [][32]byte, root [32]byte) error`
  - `func ConsistencyProof(m uint64, leaves [][32]byte) ([][32]byte, error)`
  - `func VerifyConsistency(m, n uint64, rootM, rootN [32]byte, proof [][32]byte) error`
  - `const MaxProof = 64`. Longer proofs are refused before any hashing.

- [ ] **Step 1: Write the failing tests**
  - `TestVectorsRFC6962`: the 8 reference leaves `""`, `00`, `10`, `2021`,
    `3031`, `40414243`, `5051525354555657` and
    `606162636465666768696a6b6c6d6e6f` (hex).
    - Root of size 1 =
      `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d`.
    - Root of size 8 =
      `5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328`.
    - Verify both constants against an independent computation in the
      test (a naive recursive implementation) before trusting them.
  - `TestInclusionAllSizes`: for sizes 1..64 and every index, the proof
    verifies. A wrong index, leaf or root fails.
  - `TestConsistencyAllPairs`: for 1 ≤ m ≤ n ≤ 64, the proof verifies.
    Swapping in a different tree of size n fails.
  - `TestProofTooLong`: a proof of 65 elements is refused with no hashing
    (count hash calls through a test hook).
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement** the RFC 9162 §2.1 algorithms (MTH, PATH,
  SUBPROOF) and the verification in §2.1.3.2 and §2.1.4.2.
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): RFC 9162 Merkle tree and proofs`.

### Task 3: Team identity keys and fingerprints

**Files:**
- Create: `internal/team/identity/identity.go`, `internal/team/identity/cert.go`
- Modify: `internal/vault/catalogue.go`. Add the internal item type
  `TypeTeamIdentity`: hidden from `types` and `list`, never usable by SSH or
  git, and with every field level `secret`.
- Test: `internal/team/identity/identity_test.go`,
  `internal/vault/catalogue_test.go` (hidden type)

**Interfaces:**
- Produces:
  - `type Identity struct{ TeamID [16]byte; Sign ed25519.PrivateKey; EncSeed []byte /*32*/ }`
  - `func New(teamID [16]byte) (*Identity, error)`
  - `func (id *Identity) Public() Public`
  - `type Public struct{ Sign ed25519.PublicKey; Enc []byte /*X-Wing public*/ }`,
    with `Marshal` and `UnmarshalPublic` using the wire encoding.
  - `func Fingerprint(p Public) string`: the first 20 bytes of
    SHA-256(`"coffer-team-fp"` ‖ team-id ‖ p.Marshal()), as base32 in 4
    groups of 8. The same format family as the enrollment fingerprint.
  - `func (id *Identity) Wipe()`
  - `func SealTo(recipientEnc []byte, info string, plain []byte) ([]byte, error)`
    and `func (id *Identity) Open(info string, sealed []byte) ([]byte, error)`.
    They use X-Wing encapsulation, then HKDF-SHA-256(ss, info), then
    AES-256-GCM with a random nonce.
  - `func SelfCert(priv ed25519.PrivateKey) (tls.Certificate, error)`: a
    self-issued x509 certificate, valid for 10 years. Its subject is the
    key id in hex. It is never checked as a certificate; only the key is.
  - `func CertKey(raw []byte) (ed25519.PublicKey, error)`
  - Vault item fields: `team-id`, `sign-key` and `enc-seed` (all `secret`),
    plus `server` and `team-name` (`plain`).

- [ ] **Step 1: Write the failing tests**
  - `TestSealOpenRoundTrip`: a seal opens for its recipient.
  - `TestOpenWrongRecipient`: another recipient's open fails.
  - `TestOpenWrongInfo`: the wrong info string fails.
  - `TestFingerprintStable`: the same key gives the same fingerprint, and a
    one-bit change in the key changes it.
  - `TestSelfCertKey`: `CertKey(SelfCert(k).Certificate[0])` returns k's
    public key.
  - `TestWipe`: all private bytes are zero after `Wipe`.
  - `TestTeamIdentityHidden`: `Catalogue()` does not list the type.
    `SSHUsable` refuses it. A `put` of it through the CLI type list is
    refused.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): member identities, fingerprints, self-issued certs`.

### Task 4: Team log entries and the §9.1 rule checker

**Files:**
- Create: `internal/team/teamlog/entry.go`, `internal/team/teamlog/state.go`
- Test: `internal/team/teamlog/state_test.go`, `internal/team/teamlog/fuzz_test.go`

**Interfaces:**
- Consumes: `wire` (Task 1) and `identity.Public` (Task 3).
- Produces:
  - `type Kind uint8` with the constants `KindGenesis`, `KindMemberAdd`,
    `KindMemberRemove`, `KindScopeAdminAdd`, `KindScopeAdminRemove`,
    `KindTeamAdminAdd`, `KindTeamAdminRemove`, `KindScopeCreate`,
    `KindScopeDelete`, `KindNodeSet` and `KindWitnessSet`. Each kind has its
    own body struct with `Marshal` and `Unmarshal`.
  - `type Entry struct{ Kind Kind; Body []byte; Sigs []wire.Signed }`.
    Every signature is over the domain `"teamlog/" + kind name` and the
    same Body. `Marshal` and `UnmarshalEntry` follow the wire rules.
  - The genesis body: `TeamID [16]byte`, the team name, 2 founders
    (`identity.Public` + name), the node set (`[]Node{Key ed25519.PublicKey; Role uint8; Addr string}`),
    the witness set (`[]ed25519.PublicKey`), `Quorum uint8` (≥ 1), the knock
    port, and a creation time.
  - `type State struct{ ... }`, copied by value or with a `Clone()`:
    - members (key id → `Member{Public; Name; Scopes []string}`);
    - team admins;
    - scopes (name → admin key ids);
    - the node set, the witness set and the quorum.
  - `func Apply(st *State, e Entry) (*State, error)` returns a new state or
    `ErrRule`, with a reason naming the rule. The rules, exactly as spec
    §9.1:
    - genesis: exactly once, with both founders' signatures;
    - member add or remove: 2 distinct admins of the scope (team admins
      count);
    - scope admin add or remove, team admin add or remove, scope create or
      delete, node set, witness set: 2 distinct team admins;
    - the team admin count never below 2;
    - the quorum never below 1, and the witness set never empty.
  - `func Replay(entries []Entry) (*State, error)`
  - `type TreeHead struct{ Size uint64; Root [32]byte; Time int64 }`, with
    `Marshal` and the domain `"teamlog/head"`.
  - `type CoSigned struct{ Head TreeHead; Server wire.Signed; Witnesses []wire.Signed }`
  - `func (st *State) CheckHead(ch CoSigned) error`: the server signature
    is by a node-set key with the log role, and at least `Quorum` distinct
    witness-set signatures.

- [ ] **Step 1: Write the failing tests**
  - `TestGenesisNeedsTwoFounders`: one signature gives `ErrRule`; two
    distinct signatures pass; two signatures by the same key give
    `ErrRule`.
  - `TestGenesisNeedsWitness`: an empty witness set or `Quorum` = 0 gives
    `ErrRule`.
  - `TestMemberAddTwoAdmins`: one admin fails; two scope admins pass; one
    scope admin plus one team admin pass; a non-admin signer fails.
  - `TestTeamAdminFloor`: removing a team admin when there are 2 gives
    `ErrRule`.
  - `TestSecondGenesisRefused`.
  - `TestReplayMatchesApply`: replaying a random valid history step by
    step equals `Replay`.
  - `TestCheckHeadQuorum`: quorum 2 with 1 witness signature fails, and
    with 2 passes. A witness signature from a non-witness key does not
    count. Duplicate signatures from the same witness count once.
  - `FuzzUnmarshalEntry`: no panic.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass, plus the fuzz run for 30 s.
- [ ] **Step 5: Commit** `feat(team): team log entries and signature rules`.

### Task 5: The knock

**Files:**
- Create: `internal/team/knock/knock.go`
- Test: `internal/team/knock/knock_test.go`, `internal/team/knock/fuzz_test.go`

**Interfaces:**
- Produces:
  - `const Size = 96`
  - `func Make(key []byte, now time.Time) (pkt [Size]byte, nonce [32]byte, err error)`
  - `type Checker struct{ Keys func() [][]byte; Now func() time.Time; ... }`,
    created with `NewChecker(keys func() [][]byte) *Checker`.
  - `func (c *Checker) Check(pkt [Size]byte, src netip.Addr) (nonce [32]byte, key []byte, ok bool)`
  - `func Bind(key []byte, ekm []byte) [32]byte`: HMAC-SHA-256(key,
    `"coffer knock bind"` ‖ ekm). The caller gets `ekm` from
    `ExportKeyingMaterial("coffer knock bind", nonce[:], 32)`.
  - `const Window = 90 * time.Second`, `const NonceTTL = 180 * time.Second`,
    `const MaxNoncesPerSource = 4096`.

- [ ] **Step 1: Write the failing tests**
  - `TestKnockAccepts`: a fresh knock under the current key passes.
  - `TestKnockOldKeyStillValid`: a knock under the second key in `Keys()`
    passes.
  - `TestKnockReplay`: the same packet twice gives `ok` = false the second
    time.
  - `TestKnockSkew`: `now`±89 s passes; ±91 s fails.
  - `TestKnockBadTag`: any one-bit flip fails.
  - `TestKnockWrongVersion`: fails.
  - `TestNonceCacheBounded`: 10 000 distinct knocks from one source keep at
    most `MaxNoncesPerSource` entries; entries expire after `NonceTTL`.
  - `TestCheckConstantWork`: rejection does at most `len(Keys())` HMACs
    (counted through a hook).
  - `FuzzCheck`: no panic.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.** Use HMAC-SHA-384 for the tag, as in the spec
  layout, with `hmac.Equal` for comparison.
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): pre-TLS knock with replay cache`.

### Task 6: Transport — silent listener, TLS 1.3 and frames

**Files:**
- Create: `internal/team/transport/tls.go`, `internal/team/transport/listen.go`,
  `internal/team/transport/dial.go`, `internal/team/transport/frame.go`
- Test: `internal/team/transport/transport_test.go`,
  `internal/team/transport/silence_test.go`, `internal/team/transport/fuzz_test.go`

**Interfaces:**
- Consumes: `knock` (Task 5) and `identity.SelfCert` / `CertKey` (Task 3).
- Produces:
  - `type PeerCheck func(pub ed25519.PublicKey) error`
  - `func ServerTLS(nodeKey ed25519.PrivateKey, client PeerCheck) *tls.Config`:
    - TLS 1.3 minimum and maximum;
    - `CurvePreferences` = X25519MLKEM768 only;
    - `ClientAuth` = `RequireAnyClientCert`;
    - `VerifyPeerCertificate` uses `CertKey` and `client`;
    - `NextProtos` = `["coffer/1"]`.
  - `func ClientTLS(id ed25519.PrivateKey, server PeerCheck) *tls.Config`,
    with the same settings and `InsecureSkipVerify` + `VerifyConnection`
    for the key check. The comment must say why no CA is used.
  - `type Listener struct{ ... }`:
    - created with `Listen(addr string, cfg *tls.Config, kc *knock.Checker) (*Listener, error)`;
    - `func (l *Listener) Accept() (*Conn, error)` returns only connections
      that passed the knock, TLS and the bind exchange;
    - rejected sockets are closed after the read deadline or the first bad
      byte, with nothing written.
  - `type Conn struct{ ... }` with `Peer() ed25519.PublicKey`,
    `ReadFrame() (typ uint16, body []byte, err error)`,
    `WriteFrame(typ uint16, body []byte) error` and `Close()`.
  - `func Dial(ctx context.Context, addr string, cfg *tls.Config, knockKey []byte) (*Conn, error)`
  - `const MaxFrame = 1 << 20`, `const KnockDeadline = 3 * time.Second`
  - Errors: `ErrNotCoffer` (the server never answered; the client explains
    "wrong address, wrong knock key, or the clock is off by more than 90
    seconds") and `ErrPeer`.

- [ ] **Step 1: Write the failing tests**
  - `TestRoundTripFrames`: a frame goes each way after a valid connection.
  - `TestRefuseTLS12`: a client capped at TLS 1.2 fails.
  - `TestRefuseClassicalKEX`: a client with
    `CurvePreferences = [X25519]` fails the handshake.
  - `TestRefuseUnknownClient`: the `PeerCheck` error closes the connection,
    and the client sees `ErrPeer`.
  - `TestRefuseWrongServerKey`.
  - `TestSilence`: in each case the server writes **zero bytes** and closes
    within `KnockDeadline` + 1 s. The cases:
    - connect and send nothing;
    - send 95 bytes;
    - send 96 random bytes;
    - replay a recorded valid knock;
    - send a knock with +120 s skew;
    - send a knock under a retired key;
    - send a valid knock followed by a TLS ClientHello from a different
      session's bind.

    The client side reads with `SetReadDeadline` and asserts `n == 0`.
  - `TestFrameTooLarge`: a length prefix of `MaxFrame`+1 is refused without
    reading the body.
  - `FuzzReadFrame`: no panic.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
  - Read the 96 knock bytes with `io.ReadFull` under the deadline, then run
    `tls.Server` on the same `net.Conn`.
  - After the handshake, each side writes `knock.Bind(key, ekm)` as the
    first frame, type 0. The server compares it with `hmac.Equal` and
    closes on a mismatch.
- [ ] **Step 4: Run** `go test` and `go test -race` (WSL) on the package,
  and see them pass.
- [ ] **Step 5: Commit** `feat(team): silent TLS 1.3 transport with knock binding`.

### Task 7: Team items, versions and grants (`k` = 1)

**Files:**
- Create: `internal/team/items/version.go`, `internal/team/items/grant.go`
- Test: `internal/team/items/version_test.go`, `internal/team/items/grant_test.go`,
  `internal/team/items/malicious_test.go`

**Interfaces:**
- Consumes: `wire`, `identity`, `teamlog.State`.
- Produces:
  - `type Tier uint8` with `TierStandard` and `TierSensitive`. (`TierTop`
    is reserved, value 3, and refused in this plan with
    `ErrNotImplemented`.)
  - `type Version struct{ TeamID [16]byte; ItemID [16]byte; Scope string; V uint64; Tier Tier; Ciphertext []byte; W []byte; Shares map[[32]byte][]byte /*admin key id → SealTo(a)*/ ; Author [32]byte }`.
    Its body is signed by the author under the domain `"item/version"`.
  - `func NewVersion(teamID, itemID [16]byte, scope string, v uint64, tier Tier, content []byte, admins []identity.Public, author *identity.Identity) (Version, error)`
    generates `D` and `a`, seals `a` to every admin, and wipes `D` and `a`
    before returning.
  - `func OpenVersion(ver Version, a []byte, w []byte) (content []byte, err error)`
  - `func ShareOf(ver Version, id *identity.Identity) (a []byte, err error)`:
    opens the caller's own sealed share.
  - `type Approval struct{ GrantID [16]byte; ItemID [16]byte; V uint64; Grantee [32]byte; NotBefore, NotAfter int64; Uses uint32; Rights uint8 /*1 use, 2 use+edit*/; Reason string; Approver [32]byte; ShareToGrantee []byte }`,
    signed under the domain `"item/approval"`.
  - `type Request struct{ RequestID [16]byte; ItemID [16]byte; Requester [32]byte; Want time.Duration; Reason string }`,
    signed under the domain `"item/request"`.
  - `func ValidGrant(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time, ceiling map[Tier]time.Duration) (Approval, error)`.
    It implements the spec §6.3 list with `k` = 1:
    - exactly one approver who is an admin of `ver.Scope` (team admins
      count) and not the grantee;
    - the window and use count are valid;
    - a reason is present for `sensitive`;
    - `NotAfter`−`NotBefore` ≤ the ceiling.

    Errors: `ErrNoGrant`, `ErrExpired`, `ErrSelfApproval`, `ErrNotAdmin`,
    `ErrCeiling` and `ErrReasonRequired`.
  - `var DefaultCeilings = map[Tier]time.Duration{TierStandard: 0 /*until revoked*/, TierSensitive: 7 * 24 * time.Hour}`

- [ ] **Step 1: Write the failing tests**
  - `TestVersionRoundTrip`: create a version, take an admin's share, take
    W, and open it to get the same content.
  - `TestVersionAAD`: changing the tier, version or item id in the struct
    makes `OpenVersion` fail.
  - `TestNewVersionFreshKeys`: two versions of the same content have
    different `W` and shares.
  - `TestValidGrantRules`: one case per error above, plus a valid case.
  - `TestMaliciousClientCannotOpen` (`malicious_test.go`):
    - a member with no share and no W cannot open;
    - with W but no share, it fails;
    - with a share but no W, it fails;
    - an admin with only its own share, and no W, fails;
    - a share from version v does not open version v+1.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): versioned team items and k=1 grants`.

### Task 8: Server storage and the server process

**Files:**
- Create: `internal/team/store/store.go`, `internal/team/server/server.go`,
  `internal/team/server/ops.go`, `internal/team/proto/proto.go`,
  `cmd/coffer-server/main.go`
- Test: `internal/team/store/store_test.go`, `internal/team/server/server_test.go`

**Interfaces:**
- Consumes: Tasks 1–7.
- Produces:
  - `internal/team/proto`:
    - frame type constants and request and response bodies (wire-encoded)
      for: `Bootstrap`, `AppendLog`, `GetLog(from, to)`, `GetHead`,
      `GetProofs`, `Sync(sinceHead, mailboxCursor)`, `PutVersion`,
      `PostRequest`, `PostApproval`, `Revoke`, `FetchW(grantID)`,
      `PostAudit`, `Invite`, `JoinRequest`, `CoSign` and `KnockKey`;
    - one `proto.Error{Code uint16; Msg string}` response type.
  - `internal/team/store`: `type Store struct{ dir string }`:
    - `Open(dir string) (*Store, error)`;
    - `AppendLog(e teamlog.Entry) (index uint64, err error)`;
    - `LogRange(from, to uint64) ([]teamlog.Entry, error)`;
    - `PutHead(teamlog.CoSigned) error` and `Head() (teamlog.CoSigned, error)`;
    - `PutVersion(Version, expectPrev uint64) error`, which returns
      `ErrConflict` when the current version ≠ `expectPrev`;
    - `CurrentVersion(itemID) (Version, error)`;
    - `PutApproval`, `Revoke(grantID)`, `Grant(grantID)`, `Mailbox(member, cursor)`;
    - `RecordRelease(grantID, member, v, time)`;
    - every write is atomic: write a temp file in the same directory,
      fsync, rename, fsync the directory;
    - `W` is stored encrypted under the storage key
      (`store.SetStorageKey(k []byte)`).
  - `internal/team/server`: `type Server struct{ ... }`:
    - `New(cfg Config) (*Server, error)` and
      `Serve(ctx, *transport.Listener) error`;
    - `Config{Dir string; NodeKey ed25519.PrivateKey; StorageKey []byte; KnockKeys func() [][]byte; Now func() time.Time}`;
    - before genesis, only a client presenting the bootstrap token can
      connect, and only for `Bootstrap` and `AppendLog(genesis)`;
    - after genesis, `PeerCheck` admits current members, witness-set keys,
      and holders of an unused invite token (only for `JoinRequest`).
  - **`FetchW`:**
    - It runs `items.ValidGrant` with the server clock and the use count.
    - It records the release.
    - It returns `W` sealed to the grantee's encryption key, never in the
      clear.
  - **Knock key:**
    - The server generates it at genesis and rotates it every 30 days and
      within 1 h of a member removal. Each new key is sealed to every
      member and put in their mailbox. Old keys are accepted for 24 h.
    - **Ruling for the builder:** the invite code carries the current knock
      key. The spec's invite list omits it, but a newcomer cannot reach a
      silent server without it. That makes the invite code a secret, to be
      delivered privately like the device-transfer code.
  - **`cmd/coffer-server`:**
    - `init --dir D --listen ADDR` creates the node key and storage key
      (files with mode 0600 or a user-only ACL) and the bootstrap token.
      It prints the node key fingerprint and a bootstrap code: address,
      port, node key, bootstrap knock key and token.
    - `serve --dir D`.
    - `witness ...` is in Task 9.
    - TPM sealing of the node and storage keys is deferred to plan 6. It is
      documented in known-limitations.

- [ ] **Step 1: Write the failing tests**
  - Store:
    - `TestAtomicWrites`: kill-point injection through a test hook after
      each of temp write, fsync and rename. A re-opened store never shows a
      half entry.
    - `TestVersionConflict`: two `PutVersion(expectPrev=v)` calls: one
      succeeds, the other gets `ErrConflict` (Review Focus 5).
    - `TestWEncryptedAtRest`: the raw files do not contain the W bytes.
  - Server:
    - `TestBootstrapOnlyGenesis`: a bootstrap client cannot `Sync`.
    - `TestAppendLogEnforcesRules`: an entry that `teamlog.Apply` refuses
      gets an error, and nothing is stored.
    - `TestFetchWRules`: no grant, expired, revoked, uses exhausted, and a
      self-approved grant are all refused. A valid grant returns a sealed W
      that only the grantee opens.
    - `TestFetchWRecordsRelease`.
    - `TestKnockKeyRotatesOnRemoval`.
    - `TestRemovedMemberRefusedAtTLS`.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test` and `go test -race` (WSL) on both
  packages, and see them pass.
- [ ] **Step 5: Commit** `feat(team): server storage, ops and coffer-server init/serve`.

### Task 9: Witness

**Files:**
- Create: `internal/team/witness/witness.go`
- Modify: `cmd/coffer-server/main.go`, adding `witness init --dir D` and
  `witness run --dir D --server CODE`.
- Test: `internal/team/witness/witness_test.go`

**Interfaces:**
- Consumes: Tasks 2, 4, 6 and 8.
- Produces:
  - `type Witness struct{ ... }`, created with
    `New(dir string, key ed25519.PrivateKey) (*Witness, error)`:
    - `func (w *Witness) Step(ctx, conn) error` fetches new entries, checks
      each with `teamlog.Apply`, checks consistency with its last
      co-signed head, and signs the new head under the domain
      `"teamlog/head"`, posting it with `CoSign`.
    - It persists its last co-signed head atomically.
    - On any rule failure or inconsistency it stops signing and writes the
      alarm to its log and to the server (`proto` alarm frame), and exits
      non-zero.
  - The server publishes a head only once the head reaches the witness
    quorum. Clients accept only `CheckHead`-valid heads.

- [ ] **Step 1: Write the failing tests**
  - `TestWitnessCoSignsConsistent`.
  - `TestWitnessRefusesFork`: the server presents a head of size n whose
    root disagrees with the witness's earlier head extension. The witness
    refuses and raises the alarm.
  - `TestWitnessRefusesRuleBreak`: an entry signed by one admin is
    injected into the store directly, bypassing the server check. The
    witness refuses.
  - `TestServerWaitsForQuorum`: with quorum 2 and one witness running, the
    head is not published.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): witness co-signing of the team log`.

### Task 10: The agent's team module

**Files:**
- Create: `internal/agent/team.go`, `internal/team/client/client.go`,
  `internal/team/client/cache.go`
- Modify: `internal/agent/ops.go` (dispatch), `internal/agent/wipe.go`
  (wipe the team state in every lock path), `internal/agent/protocol.go`
  (op names and errors), `internal/agent/client.go` (client methods), and
  `internal/audit/audit.go` (new event kinds).
- Test: `internal/agent/team_test.go`, `internal/team/client/client_test.go`

**Interfaces:**
- Consumes: Tasks 1–9; the agent's `withSecret`, `lockAll` and presence
  patterns.
- Produces:
  - `internal/team/client`: `type Client struct{ ... }` holding the
    verified `teamlog.State`, the last co-signed head, the mailbox cursor
    and the grant cache:
    - `Sync(ctx) error` checks `CheckHead`, consistency with the previous
      head, and `Apply` on every new entry;
    - `Request`, `Approve(reqID, dur, reason)`, `Deny`, `Revoke`;
    - `Use(itemID) (content []byte, err error)` fetches W each time for
      one-use grants, and otherwise uses the cache until `NotAfter`;
    - `PutVersion(scope, name, tier, content)`.
  - The grant cache stores `a` and sealed `W` inside the local vault as
    hidden items of type `TypeTeamIdentity`'s sibling `TypeTeamGrant`
    (hidden, `secret`). It deletes them at `NotAfter` by the **wall clock**,
    and at the next sync after a revocation. (Add the type in
    `internal/vault/catalogue.go`, as in Task 3.)
  - Agent ops: `team-found-start`, `team-found-join`, `team-found-finish`,
    `team-status`, `team-sync`, `team-invite`, `team-join`,
    `team-admit-list`, `team-admit`, `team-propose`, `team-pending`,
    `team-cosign`, `team-request`, `team-approve`, `team-deny`,
    `team-revoke`, `team-grants`, `team-put`, `team-get`, `team-copy`,
    `team-list`.
  - **Two-signature log changes.** `team-propose` covers scope create or
    delete, member remove, and scope or team admin add or remove.
    - It builds the `teamlog.Entry` with the proposer's signature and
      posts it to the server as **pending**.
    - `team-pending` lists pending entries.
    - `team-cosign ID` shows the decoded change in the presence prompt,
      adds the second signature, and the server appends the entry once
      `teamlog.Apply` accepts it.
    - Pending entries expire after 7 days.
    - Admission (Task 11) uses the same mechanism.
  - **Presence prompts:**
    - `team-approve`, `team-admit`, `team-found-*`, `team-put` and
      `team-revoke` each raise one;
    - `team-get` and `team-copy` raise the usual per-use prompt.
    - The prompt names the item, the requester and, for approvals, the
      grantee and duration.
  - **Audit kinds** (keyed, as today): `team-request`, `team-approve`,
    `team-deny`, `team-revoke`, `team-use`, `team-version`, `team-admit`,
    `team-join`, `team-found`. Each team use is also sent to the server
    with `PostAudit`, signed.
  - **Locking:**
    - `lockAll` wipes the identity, every cached `a` and `W`, the knock
      keys and any decrypted content before any I/O, and cancels the
      client's in-flight network calls through a context.
    - A team op interrupted by a lock returns `ErrLocked`.
    - No network call runs under `s.mu`. Each op takes its snapshot under
      `s.mu`, releases it, does the I/O, then re-takes `s.mu` to commit,
      checking `lockEvents` the same way unlock does.
  - Background sync: every 15 minutes while unlocked, plus at unlock.

- [ ] **Step 1: Write the failing tests** (loopback server from Task 8, in
  process):
  - `TestTeamUseFlow`: found → member admitted → put → request → approve →
    use returns the content. The audit has the kinds in order.
  - `TestTeamSelfApproveRefused`: the server refuses, and so does the
    client.
  - `TestTeamExpiryWallClock`: a grant with `NotAfter` 2 s ahead works, and
    is refused after a wall-clock jump of +3 s (fake clock). The cache item
    is gone.
  - `TestTeamRevokeDropsCache`.
  - `TestTeamOneUseFetchesEachTime`: the second use of a one-use grant is
    refused.
  - `TestTeamLockDuringNetworkCall` (Review Focus 4): the server stalls on
    `FetchW`; `lock` returns within 1 s; the identity and cache bytes are
    zero (inspected through a test hook); the op returns `ErrLocked`.
  - `TestTeamNoIOUnderMu`: a server that blocks forever does not block
    `status`, `lock` or `list`.
  - `TestTeamEditConflict`: two concurrent `team-put` calls on version v:
    one wins, the other gets `ErrConflict`.
  - `TestClientRejectsForgedHead`: a head without witness quorum, and an
    inconsistent head, both fail sync and are audited.
  - `TestProposeCosign`: a scope create needs a second team admin's
    co-sign; the same admin co-signing is refused; an expired pending
    entry cannot be co-signed.
  - `TestRemoveMemberEndsAccess`: after removal, the member's cached grant
    is refused at TLS on its next sync, and the knock key rotates.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test` and `go test -race` (WSL) on
  `internal/agent` and `internal/team/...`, and see them pass.
- [ ] **Step 5: Commit** `feat(agent): team module with lock-safe network calls`.

### Task 11: Joining with two-admin fingerprint checks

**Files:**
- Modify: `internal/agent/team.go`, `internal/team/client/client.go`
- Test: `internal/agent/team_join_test.go`

**Interfaces:**
- **Invite.** `team-invite --scope S` produces an invite code. It is
  base32, printed and writable to a file, and contains the server address
  and port, the node keys, the team-id, the genesis hash, the current
  co-signed head, the knock key and a one-time token. The token is
  registered on the server under an approval signed by the inviting
  admin. Tokens expire after 7 days and are single-use.
- **Join.** `team-join CODE`:
  - creates the identity and stores it in the vault;
  - connects with the token;
  - sends `JoinRequest{Public, Name}`;
  - shows the fingerprint and waits for admission (sync polling).
- **Admit.** `team-admit JOINID --fingerprint F`. The admin types the
  fingerprint the newcomer reads out, and it must equal the computed one.
  This **is** the comparison, recorded as "compared by this admin at time
  T".
  - The first admin creates the `MemberAdd` entry with one signature; the
    second admin adds theirs.
  - The server appends the entry only with two distinct admins' signatures.
  - The same admin cannot sign twice.
- **Clock check.** A client whose clock is more than 90 s off cannot knock.
  `team-status` compares the local clock with the last head's `Time` and
  reports "clock off by N s" when it can. The transport `ErrNotCoffer`
  message names the clock as a cause (Review Focus 1).

- [ ] **Step 1: Write the failing tests**
  - `TestJoinTwoAdmins`: one admin's admit leaves the member pending;
    the second makes them a member; the member syncs and verifies back to
    genesis through proofs.
  - `TestAdmitWrongFingerprint`: a mistyped fingerprint is refused and
    nothing is signed.
  - `TestAdmitSameAdminTwice`: refused.
  - `TestInviteTokenSingleUse` and `TestInviteExpired`.
  - `TestJoinPinsGenesis`: an invite whose genesis hash does not match the
    server's log is refused.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(team): invites and two-admin admission`.

### Task 12: CLI

**Files:**
- Create: `internal/cli/team.go`
- Modify: `internal/cli/cli.go` (register `team`)
- Test: `internal/cli/team_test.go`

**Interfaces:**
- Consumes: the agent client methods from Tasks 10–11.
- Produces `coffer team <sub>`:

| Sub-command | Arguments |
|---|---|
| `found start` | `--bootstrap CODE --name TEAM --witness FP` (repeatable) `--quorum N` |
| `found join` | `FILE` |
| `found finish` | `FILE` |
| `status` | |
| `sync` | |
| `invite` | `--scope S [--out FILE]` |
| `join` | `CODE\|--code-file F --name NAME` |
| `admit` | `[JOINID --fingerprint F]` (lists pending joins when given no ID) |
| `scope create` | `NAME` (proposes the change) |
| `scope admin add` | `SCOPE MEMBER` (proposes the change) |
| `remove` | `MEMBER` (proposes the change) |
| `admin add` / `admin remove` | `MEMBER` (team admin; proposes the change) |
| `pending` | (lists proposals) |
| `cosign` | `ID` |
| `add` | `SCOPE/NAME --tier standard\|sensitive --from PERSONAL-ITEM` |
| `edit` | `SCOPE/NAME --from PERSONAL-ITEM` |
| `list` | `[SCOPE]` |
| `request` | `SCOPE/NAME --for DUR [--once] [--reason R]` |
| `requests` | |
| `approve` | `REQID --for DUR [--reason R] [--edit]` |
| `deny` | `REQID` |
| `revoke` | `GRANTID` |
| `grants` | |
| `get` | `SCOPE/NAME [FIELD]` |
| `copy` | `SCOPE/NAME [FIELD]` |

- Output follows the existing CLI style.
- `get` refuses to print secret fields to a non-terminal unless given
  `--force`, as the existing `get` does.
- `--from` reads a personal item through the agent. That avoids a second
  field-entry UI in this plan.

- [ ] **Step 1: Write the failing tests**
  - Parsing of each sub-command, including `--for` limits (refused above
    the tier ceiling, before contacting the agent).
  - `--once` sets uses to 1.
  - Help text lists every sub-command.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** and see them pass.
- [ ] **Step 5: Commit** `feat(cli): coffer team commands`.

### Task 13: End-to-end tests, docs and the auditor notes

**Files:**
- Create: `e2e/team_test.go` (build tag `e2e`)
- Modify:
  - `docs/security/known-limitations.md`: new sections for every §13 risk
    this plan makes live, the `k` = 1 admin-plus-server-host risk,
    node and storage keys not yet TPM-sealed, single-process roles, the
    invite code being secret, and the removed member reaching TLS until the
    knock key rotates;
  - `docs/security/verification-status.md`: the new rows;
  - `docs/security/runtime-os-components.md`: TLS 1.3 from the standard
    library, with the network-use statement;
  - `make.ps1`: build `coffer-server`, and add `internal/team/...` to
    `$ConcurrentPkgs`.
- Test: `e2e/team_test.go`

- [ ] **Step 1: Write the failing e2e test** `TestTeamEndToEnd`, with real
  `coffer` and `coffer-server` binaries, temp dirs and loopback. Steps:
  1. server init and serve; witness init and run;
  2. two founders (two agents with separate vaults) found the team;
  3. invite and join a member, admitted by both founders;
  4. founder A proposes scope `ops` and founder B co-signs it; then
     founder A adds `ops/db` (`sensitive`) from a personal item;
  5. the member requests `--for 1h --reason`;
  6. founder B approves `--for 30m`;
  7. the member `get` returns the value;
  8. A edits, which creates version 2. The member's grant (on version 1)
     no longer opens the new version: the response is a "re-request"
     error;
  9. B revokes; the member `get` is refused;
  10. stop the witness and add a member: the head is not published, and
      clients report "waiting for witnesses";
  11. restart the witness; remove the member (propose and co-sign). The
      member's next `get` is refused;
  12. `TestTeamSilenceE2E`: a raw TCP connection to the port gets zero bytes
      and is closed within 4 s.
- [ ] **Step 2: Run** `go test -tags e2e,testhooks ./e2e/ -run Team` and
  see it fail.
- [ ] **Step 3: Fix what it finds** (in the owning package, with a unit
  test for each bug), and write the docs.
- [ ] **Step 4: Run the full gate:**
  - `go vet ./...`, `go test -count=1 ./...` and
    `go test -count=1 -tags e2e,testhooks ./...` on Windows;
  - `GOOS=linux` and `GOOS=darwin` builds with `CGO_ENABLED=0`;
  - WSL: `go test -race -count=1 ./...` and the e2e with `-race`.

  All green.
- [ ] **Step 5: Commit** `test(team): end-to-end slice; docs and auditor notes`.
