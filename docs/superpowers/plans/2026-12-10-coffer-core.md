# coffer — Core Vault, Agent & CLI Implementation Plan (Plan 1 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working, cross-platform `coffer` binary — encrypted vault, recovery key, backups, tamper-evident audit log, SSH agent and CLI — running on a software hardware backend, so every platform-independent part is built and tested before any OS-specific code.

**Architecture:** One Go module, one binary. Platform-specific security (TPM, Secure Enclave, Windows Hello, biometric prompts, rollback counters) sits behind three small interfaces (`hw.Backend`, `hw.Presence`, `hw.Counter`); this plan ships the interfaces plus a software implementation used for tests and as the flagged "no TPM" fallback. Plan 2 adds the real Windows/macOS/Linux backends; Plan 3 adds packaging, signing and the auditor pack.

**Tech Stack:** Go ≥ 1.25 stdlib (`crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`, `crypto/sha3`, `crypto/mlkem`, `crypto/ecdh`, `crypto/ed25519`, `crypto/rand`, `encoding/json`, `flag`, `net`), `golang.org/x/crypto` (`argon2`, `ssh`, `ssh/agent`), `golang.org/x/sys` (`windows`, `unix`), `golang.org/x/term`.

**Spec:** `docs/superpowers/specs/2026-12-10-local-vault-design.md`

## Plans in this series

1. **This plan** — core, platform-independent, software backend.
2. Platform backends — Windows Hello key + `UserConsentVerifier` + TPM NV counter; macOS Secure Enclave + LocalAuthentication + Keychain counter + `.app` bundle; Linux hand-written TPM2 client (salted sessions, seal/unseal, NV counter) + fprintd D-Bus + `pinentry` presence PIN + install step. Written after this plan lands, against the interfaces in Task 4.
3. Packaging & compliance — Authenticode/Developer-ID/notarization, release checksums, SBOM, crypto inventory, runtime OS components table, known limitations, backup-drill and recovery-key-custody procedures.

## Global Constraints

- Module path `coffer`; `go 1.25` in `go.mod` with a `toolchain` line pinning the exact version used; `go mod vendor` committed.
- Allowed imports: Go stdlib, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`. Nothing else. A test (`deps_test.go`, Task 1) enforces this.
- No cgo in this plan (`CGO_ENABLED=0` must build on windows/amd64, darwin/arm64, linux/amd64).
- No home-made primitives: only AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, Argon2id, X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner), Ed25519.
- Secrets are `[]byte`, zeroed with `secmem.Wipe` after use; never `string`, never logged, never in error messages.
- Argon2id defaults: m = 256 MiB, t = 3, p = 4, 32-byte output, 16-byte salt; stored in the header.
- Recovery key: 32 random bytes, displayed as base32 (RFC 4648, no padding) in groups of 4, plus a 4-char checksum group.
- Idle re-lock default 8 h; clipboard auto-clear 30 s; transfer key lifetime 15 min.
- Item policy default `confirm-every-use`; `grace N minutes` allowed only on SSH key items.
- Vault refuses to open if the stored generation is older than the counter (whole-file rollback).
- Plan-level decision (refines spec §5 "per-item AEAD + HMAC manifest", which spec §9 leaves to the builder): the whole vault **body** is sealed with AES-256-GCM under `HKDF(VDK, "coffer body v1")` with the header bytes as AAD; inside the body each item's **secret fields** are sealed again under `HKDF(VDK, "coffer item v1" ‖ item-id)`. The sealed body *is* the authenticated manifest, so item swap and item rollback are impossible, and `ls` never decrypts secret values.

## Review Focus

1. **Power loss / crash mid-save** — the old vault must remain openable; atomic temp-file+fsync+rename is tested by killing a write midway (Task 6).
2. **Wrong passphrase / wrong recovery key typed** — must give a clean "wrong passphrase" error with no partial state written and an audit event, never a panic or a corrupted slot (Tasks 4, 8).
3. **Two `coffer` processes at once** (two terminals, or CLI while agent runs) — the lock file must serialize writes; second writer gets "vault busy", never a lost update (Task 6).
4. **Vault file placed in OneDrive/iCloud/Dropbox** — warn at `init` and on open; an older synced copy must be refused by the rollback check, not silently opened (Tasks 5, 6).
5. **SSH client asks for a key with RSA SHA-1 (`ssh-rsa`) signature flag** — must refuse SHA-1 and sign with SHA-2 only when requested flags allow; clients that only offer SHA-1 get a clear failure, not a SHA-1 signature (Task 11).

---

### Task 1: Module scaffold, dependency guard, secure memory

**Files:**
- Create: `go.mod`, `cmd/coffer/main.go` (prints version only), `internal/secmem/secmem.go`, `internal/secmem/lock_unix.go`, `internal/secmem/lock_windows.go`, `deps_test.go`, `.gitignore`
- Test: `internal/secmem/secmem_test.go`, `deps_test.go`

**Interfaces:**
- Produces: `secmem.Wipe(b []byte)`; `secmem.Lock(b []byte) error` / `secmem.Unlock(b []byte) error` (mlock / VirtualLock; best effort, returns error but callers may ignore); `secmem.DisableCoreDumps()` (Linux `PR_SET_DUMPABLE=0`, no-op elsewhere); `var Version = "dev"` in `main`.

- [ ] **Step 1:** `git init`, create `go.mod` (`module coffer`, `go 1.25`, toolchain line), `go get golang.org/x/crypto golang.org/x/sys golang.org/x/term`, `go mod vendor`.
- [ ] **Step 2: Write failing tests**
  - `TestWipeZeroes`: `b := []byte{1,2,3}; Wipe(b)` → all zero.
  - `TestLockSmallBuffer`: `Lock(make([]byte,4096))` returns nil or a documented `ErrNotSupported`.
  - `TestOnlyAllowedDeps` (in `deps_test.go`): runs `go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...`, fails on any path not prefixed `coffer`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`.
- [ ] **Step 3:** Run `go test ./...` → FAIL (undefined).
- [ ] **Step 4:** Implement `secmem` (`Wipe` uses `clear(b)` followed by `runtime.KeepAlive(b)`).
- [ ] **Step 5:** `go test ./...` → PASS; `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./...` and `GOOS=linux` both succeed.
- [ ] **Step 6:** Commit `chore: scaffold coffer module with dependency guard and secmem`.

### Task 2: Symmetric crypto — AEAD, HKDF, Argon2id

**Files:**
- Create: `internal/crypto/sym/sym.go`, `internal/crypto/sym/kdf.go`
- Test: `internal/crypto/sym/sym_test.go`, `internal/crypto/sym/kdf_test.go`

**Interfaces:**
- Produces:
  - `sym.Seal(key, plaintext, aad []byte) ([]byte, error)` — AES-256-GCM, random 12-byte nonce prepended. `key` must be 32 bytes.
  - `sym.Open(key, sealed, aad []byte) ([]byte, error)` — returns `sym.ErrAuth` on any failure.
  - `sym.Derive(key []byte, info string, extra ...[]byte) []byte` — HKDF-SHA-256, 32 bytes, no salt, `info` ‖ extras.
  - `type KDFParams struct { Memory uint32; Time uint32; Threads uint8; Salt []byte }`; `sym.DefaultKDFParams() KDFParams` (fresh 16-byte salt, spec values); `sym.Passphrase(pass []byte, p KDFParams) []byte` (Argon2id, 32 bytes).
  - `sym.KEK(hwSecret, passKey []byte) []byte` = `Derive(hwSecret ‖ passKey, "coffer kek v1")`; an empty `hwSecret` is allowed (passphrase-only fallback).

- [ ] **Step 1: Write failing tests**
  - `TestSealOpenRoundTrip`; `TestOpenWrongAADFails` (→ `ErrAuth`); `TestOpenFlippedBitFails`; `TestSealNonceUnique` (two seals of same input differ).
  - `TestArgon2idKnownAnswer`: `x/crypto/argon2.IDKey` cannot take RFC 9106's secret/associated-data inputs, so pin a known answer generated by the reference implementation (`argon2` CLI from the PHC repo, `-id -t 3 -m 16 -p 4 -l 32`, password `"password"`, salt `"somesalt"`), with the command recorded in a comment; plus `TestPassphraseUsesParams` (changing salt or memory changes output).
  - `TestDeriveDistinctInfo`: `Derive(k,"a") != Derive(k,"b")`.
- [ ] **Step 2:** Run `go test ./internal/crypto/sym/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(crypto): AEAD, HKDF and Argon2id wrappers`.

### Task 3: Hybrid post-quantum KEM (X-Wing) and recovery key

**Files:**
- Create: `internal/crypto/xwing/xwing.go`, `internal/crypto/recovery/recovery.go`
- Test: `internal/crypto/xwing/xwing_test.go`, `internal/crypto/recovery/recovery_test.go`, `internal/crypto/xwing/testdata/vectors.json`

**Interfaces:**
- Produces:
  - `xwing.PublicKeySize = 1216`, `xwing.CiphertextSize = 1120`, `xwing.SeedSize = 32`.
  - `xwing.NewKeyFromSeed(seed []byte) (*PrivateKey, error)`; `(*PrivateKey).Public() []byte`; `xwing.Encapsulate(pub []byte) (sharedSecret, ciphertext []byte, err error)`; `(*PrivateKey).Decapsulate(ct []byte) ([]byte, error)`.
  - `type recovery.Key struct{ seed [32]byte }`; `recovery.Generate() (*Key, error)`; `recovery.Parse(s string) (*Key, error)` (case-insensitive, ignores spaces/dashes, verifies checksum → `ErrChecksum`); `(*Key).String() string`; `(*Key).KEM() *xwing.PrivateKey`; `(*Key).SigningKey() ed25519.PrivateKey` (= `ed25519.NewKeyFromSeed(Derive(seed,"coffer backup-sign v1"))`); `(*Key).Wipe()`.
  - `recovery.Wrap(kemPub []byte, vdk []byte, aad []byte) ([]byte, error)` → `ct ‖ Seal(Derive(ss,"coffer slot v1"), vdk, aad)`; `recovery.Unwrap(priv *xwing.PrivateKey, blob, aad []byte) ([]byte, error)`. Used for both the recovery slot and the transfer slot.

- [ ] **Step 1:** Copy the X-Wing test vectors from draft-connolly-cfrg-xwing-kem (latest revision, Appendix "Test vectors") into `testdata/vectors.json` (seed, eseed, pk, ct, ss). Record the draft revision in a comment.
- [ ] **Step 2: Write failing tests**
  - `TestXWingVectors`: for each vector, `NewKeyFromSeed(seed).Public()==pk`; deterministic encapsulation helper `encapsulateDerand(pk, eseed)` → `(ss, ct)` match; `Decapsulate(ct)==ss`.
  - `TestXWingTamperedCiphertext`: flipped byte → shared secret differs (ML-KEM implicit rejection), no error.
  - `TestRecoveryStringRoundTrip`; `TestRecoveryParseIgnoresSpacingAndCase`; `TestRecoveryParseBadChecksum` → `ErrChecksum`.
  - `TestWrapUnwrap`; `TestUnwrapWrongKey` → `sym.ErrAuth`.
- [ ] **Step 3:** Run → FAIL.
- [ ] **Step 4:** Implement X-Wing exactly per the draft: expand seed with SHAKE256 to 96 bytes → `mlkem.NewDecapsulationKey768(expanded[0:64])`, X25519 key from `expanded[64:96]` via `ecdh.X25519().NewPrivateKey`; combiner `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)` with the 6-byte label `5c2e2f2f5e5c` (ASCII `\.//^\`). ML-KEM encapsulation with a fixed eseed is test-only: if `crypto/mlkem` exposes no derandomized API, `TestXWingVectors` checks keygen + decapsulation only, and encapsulation is covered by round-trip. Checksum = first 20 bits of SHA-256(seed) → 4 base32 chars.
- [ ] **Step 5:** Run → PASS.
- [ ] **Step 6:** Commit `feat(crypto): X-Wing hybrid KEM and recovery key`.

### Task 4: Hardware abstraction + software backend

**Files:**
- Create: `internal/hw/hw.go`, `internal/hw/soft/soft.go`
- Test: `internal/hw/soft/soft_test.go`

**Interfaces:**
- Produces (Plan 2 implements these per OS — keep them exactly):
```go
package hw
type Strength int // StrengthNone (passphrase only), StrengthSoftware, StrengthHardware
type Backend interface {
    Name() string
    Strength() Strength
    Enroll(vaultID []byte) (handle []byte, err error)          // creates a device key; handle is stored in the slot
    Secret(handle []byte, prompt Prompt) ([]byte, error)       // presence-gated; returns 32-byte hw_secret (empty for StrengthNone)
    Delete(handle []byte) error
}
type Presence interface {
    Confirm(ctx context.Context, p Prompt) error               // ErrDenied / ErrUnavailable
}
type Counter interface {
    Read(vaultID []byte) (uint64, error)                       // 0 if none
    Advance(vaultID []byte, to uint64) error                   // refuses to go backwards: ErrCounterBackwards
}
type Prompt struct { Item, Requester, Reason string }
var ErrDenied, ErrUnavailable, ErrCounterBackwards error
func Default() (Backend, Presence, Counter)                    // this plan: soft.New(...) everywhere
```
  - `soft.NewNone() hw.Backend` (StrengthNone); `soft.NewPresence(auto bool) hw.Presence` (`auto=true` approves, for tests; `false` asks y/N on the controlling terminal via `x/term`); `soft.NewCounter(dir string) hw.Counter` (JSON file `counter.json` in the config dir, written atomically).
- Test doubles: `soft.NewFakeHardware()` (StrengthHardware, deterministic secret per handle, records calls) and `soft.NewDenyingPresence()` — exported from `soft` (used by later tasks' tests).

- [ ] **Step 1: Write failing tests:** `TestCounterMonotonic` (Advance 5 then Read==5; Advance 3 → `ErrCounterBackwards`); `TestNoneBackendReturnsEmptySecret`; `TestFakeHardwareStableSecret`; `TestDenyingPresence` → `ErrDenied`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(hw): hardware/presence/counter interfaces and software backend`.

### Task 5: Vault model, file format, slots, create/open

**Files:**
- Create: `internal/vault/model.go`, `internal/vault/format.go`, `internal/vault/slots.go`, `internal/vault/vault.go`
- Test: `internal/vault/format_test.go`, `internal/vault/vault_test.go`

**Interfaces:**
- Consumes: `sym.*`, `recovery.*`, `hw.Backend`, `hw.Counter`.
- Produces:
```go
type ItemType string // "password","ssh-key","note","token"
type Policy struct { Mode string /* "confirm" | "grace" */; GraceMinutes int }
type Item struct {
    ID string; Name string; Type ItemType; Tags []string
    Fields map[string]string        // non-secret: username, url, ssh public key, comment
    Secret []byte                   // sealed in file; plaintext only after Vault.Reveal
    Policy Policy; Version uint64; Created, Updated time.Time
}
type Vault struct { /* header, body, vdk (locked memory) */ }
func Create(path string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, *recovery.Key, error)
func Open(path string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error)
func OpenWithRecovery(path string, rk *recovery.Key, ...) (*Vault, error)   // for restore
func (v *Vault) Items() []Item                          // Secret fields nil
func (v *Vault) Get(nameOrID string) (Item, error)       // ErrNotFound
func (v *Vault) Reveal(id string) ([]byte, error)         // caller wipes
func (v *Vault) Put(it Item) error                       // add or update; bumps Version
func (v *Vault) Delete(id string) error
func (v *Vault) Save() error                             // Task 6 supplies atomic write; increments generation, advances counter
func (v *Vault) ChangePassphrase(newPass []byte) error
func (v *Vault) EnrollDevice(pass []byte, be hw.Backend) error   // replaces device slot
func (v *Vault) RotateRecovery() (*recovery.Key, error)
func (v *Vault) Rekey() error                            // new VDK, re-seal everything, rewrap all slots
func (v *Vault) Close()                                  // wipes vdk
func (v *Vault) Weak() bool                              // device slot StrengthNone
var ErrWrongPassphrase, ErrRollback, ErrNotFound, ErrFormat error
```
- File layout (decided here): `"COFFER\x00" | u8 formatVersion=1 | u32 headerLen | headerJSON | u32 bodyLen | sealedBody`. `headerJSON` = `{vault_id, generation, kdf, slots:[{type:"device"|"recovery"|"transfer", backend, handle, wrapped, expires?}], recovery_pub, backup_sign_pub, log_head?}`; body sealed with AAD = exact header bytes. Body JSON = `{items:[...with secret sealed under item key...], log_key_check, backup_sign_priv_sealed}`. Generation is mirrored inside the sealed body; Open rejects if header generation ≠ body generation (`ErrFormat`) or < counter (`ErrRollback`).

- [ ] **Step 1: Write failing tests**
  - `TestCreateOpenRoundTrip` (fake hardware): put 4 items of each type, Save, Open → equal metadata; `Reveal` equals original secret.
  - `TestOpenWrongPassphrase` → `ErrWrongPassphrase`, file bytes unchanged.
  - `TestOpenWithRecovery` works with no device backend available.
  - `TestHeaderTamperDetected`: change one byte in header slots → `ErrWrongPassphrase` or `ErrFormat`, never success.
  - `TestItemSwapImpossible`: splice body of vault A into vault B → `ErrFormat`.
  - `TestWholeFileRollbackRefused`: save gen 1 copy, save gen 2, restore gen-1 bytes → `ErrRollback`.
  - `TestItemsDoesNotRevealSecrets`: every `Items()[i].Secret == nil`.
  - `TestRekeyKeepsData`, `TestChangePassphrase`, `TestRotateRecoveryOldKeyFails`.
  - `TestWeakFlagWithNoneBackend`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement (Save writes via a plain `os.WriteFile` placeholder until Task 6). **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(vault): format, slots, create/open, rollback protection`.

### Task 6: Atomic storage, locking, paths, sync-folder warning

**Files:**
- Create: `internal/store/store.go`, `internal/store/lock_unix.go`, `internal/store/lock_windows.go`, `internal/store/paths.go`
- Modify: `internal/vault/vault.go` (`Save` uses `store.WriteAtomic` under `store.Lock`)
- Test: `internal/store/store_test.go`

**Interfaces:**
- Produces: `store.Dir() (string, error)` — `%APPDATA%\coffer`, `~/Library/Application Support/coffer`, `$XDG_DATA_HOME/coffer` (dir created 0700 / user-only DACL); `store.VaultPath()`, `store.LogPath()`, `store.SocketPath()`; `store.WriteAtomic(path string, data []byte) error` (temp in same dir, fsync file, rename, fsync dir on Unix); `store.Lock(path string) (unlock func(), err error)` (exclusive, non-blocking: `flock` / `LockFileEx`) → `ErrBusy`; `store.InSyncFolder(path string) (provider string, ok bool)` (matches OneDrive, iCloud Drive / `Mobile Documents`, Dropbox, Google Drive path segments and `%OneDrive%` env).

- [ ] **Step 1: Write failing tests:** `TestWriteAtomicReplaces`; `TestWriteAtomicCrashLeavesOld` (subprocess helper writes temp then `os.Exit(1)` before rename; original file intact and openable); `TestLockExclusive` (second `Lock` → `ErrBusy`); `TestInSyncFolder` table test for the 4 providers + a negative.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run `go test ./internal/store/ ./internal/vault/` → PASS.
- [ ] **Step 5:** Commit `feat(store): atomic writes, file locking, platform paths`.

### Task 7: Tamper-evident audit log

**Files:**
- Create: `internal/audit/audit.go`
- Modify: `internal/vault/vault.go` (expose `LogKey() []byte`, `LogHead()/SetLogHead(seq uint64, mac []byte)`)
- Test: `internal/audit/audit_test.go`

**Interfaces:**
- Produces:
```go
type Event struct { Seq uint64; Time time.Time; Kind string; Item, ItemID, Requester string; PID int; Decision, Method string; Keyed bool; Prev, MAC string }
type Log struct{...}
func Open(path string) (*Log, error)
func (l *Log) AppendLocked(e Event) error                 // vault locked: SHA-256 chain, Keyed=false
func (l *Log) Append(key []byte, e Event) (seq uint64, mac []byte, err error) // HMAC-SHA-256 chain
func (l *Log) Seal(key []byte) (seq uint64, mac []byte, err error)  // folds pending unkeyed events into keyed chain
func Verify(path string, key []byte, headSeq uint64, headMAC []byte) error // ErrTampered with seq
```
  Event kinds: `unlock`, `unlock-failed`, `lock`, `reveal`, `ssh-sign`, `denied`, `put`, `delete`, `backup`, `restore`, `enroll`, `rotate-recovery`, `rekey`, `passwd`.

- [ ] **Step 1: Write failing tests:** `TestAppendVerify`; `TestEditMiddleDetected`; `TestTruncateTailDetected` (drop last line, head from vault still says N → `ErrTampered`); `TestRebuiltChainWithoutKeyDetected`; `TestLockedEventsSealed` (2 `AppendLocked` then `Seal` → Verify passes and both events present); `TestNoSecretFieldInEvent` (reflection: no `[]byte` fields).
- [ ] **Step 2:** FAIL. **Step 3:** Implement (JSON lines, `O_APPEND`, fsync per event). **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(audit): HMAC-chained audit log anchored in vault header`.

### Task 8: Backup, verify, restore

**Files:**
- Create: `internal/backup/backup.go`
- Test: `internal/backup/backup_test.go`

**Interfaces:**
- Consumes: `vault.Vault`, `recovery.Key`, `ed25519`.
- Produces: `backup.Write(v *vault.Vault, out string) error` (vault bytes minus device/transfer slots + manifest `{created, generation, item_count, sha256}` + Ed25519 signature by the backup-signing key; extension `.cofferbak`); `backup.Verify(path string, expectedPub ed25519.PublicKey /* nil = use embedded, and print fingerprint */) (Manifest, error)`; `backup.VerifyDeep(path string, rk *recovery.Key) (Manifest, error)`; `backup.Restore(path string, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*vault.Vault, error)` (refuses if `dest` exists unless forced).
- `(*vault.Vault)` gains `BackupSigningPublic() ed25519.PublicKey` and `ExportForBackup() []byte`.

- [ ] **Step 1: Write failing tests:** `TestBackupVerifyNoRecoveryKey`; `TestBackupTamperedFailsVerify` (flip a body byte → signature error); `TestBackupForgedWithRecomputedHash` (attacker rewrites manifest hash → signature error); `TestRestoreOnNewMachine` (fresh fake hardware, new passphrase → items equal); `TestRestoreWrongRecoveryKey` → error, `dest` not created; `TestBackupHasNoDeviceSlot`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(backup): signed backups, verify and restore`.

### Task 9: Presence policy and grace windows

**Files:**
- Create: `internal/policy/policy.go`
- Test: `internal/policy/policy_test.go`

**Interfaces:**
- Produces: `policy.New(p hw.Presence, now func() time.Time) *Gate`; `(*Gate).Authorize(ctx context.Context, it vault.Item, requester Requester) (method string, err error)`; `type Requester struct { PID int; Exe string; Chain []string /* display only */ }`; `(*Gate).Reset()` (on lock). Grace key = `(item.ID, requester.Exe)`. `grace` is honoured only for `ssh-key` items; for others it is treated as `confirm`.

- [ ] **Step 1: Write failing tests:** `TestConfirmEveryUsePromptsEachTime`; `TestGraceSkipsWithinWindow` (fake clock, second call within N min → no prompt, method `"grace"`); `TestGraceExpires`; `TestGraceIsPerExecutable`; `TestGraceIgnoredForToken`; `TestDeniedPropagates`; `TestResetClearsGrace`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(policy): per-item presence policy with grace windows`.

### Task 10: Agent daemon and control protocol

**Files:**
- Create: `internal/agent/server.go`, `internal/agent/protocol.go`, `internal/agent/client.go`, `internal/ipc/listen_unix.go`, `internal/ipc/listen_windows.go`, `internal/ipc/peer_linux.go`, `internal/ipc/peer_darwin.go`, `internal/ipc/peer_windows.go`
- Test: `internal/agent/agent_test.go`, `internal/ipc/ipc_test.go`

**Interfaces:**
- Produces:
  - `ipc.Listen(name string) (net.Listener, error)` — Unix socket in a 0700 dir; Windows named pipe `\\.\pipe\<name>` created with `x/sys/windows.CreateNamedPipe` and a DACL granting only the current user SID (hand-written `net.Listener`/`net.Conn` over overlapped I/O). `ipc.Dial(name string) (net.Conn, error)`. `ipc.Peer(c net.Conn) (pid int, exe string, err error)` via `SO_PEERCRED` / `LOCAL_PEERPID` / `GetNamedPipeClientProcessId` + process image path. `ipc.ParentChain(pid int, max int) []string`.
  - Control protocol: one JSON request/response per line. `Request{Op string; Args map[string]string; Secret []byte}`; `Response{OK bool; Err string; Data json.RawMessage; Secret []byte}`. Ops: `status`, `unlock`, `lock`, `list`, `show`, `get`, `put`, `delete`, `backup`, `audit-verify`, `passwd`, `rotate-recovery`, `rekey`, `enroll-approve`.
  - `agent.Server{Vault path, Backend, Presence, Counter, IdleTimeout}`; `(*Server).Serve(ctx context.Context) error`; `agent.Client` with typed methods mirroring ops; `agent.EnsureRunning() (*Client, error)` (spawns `coffer agent` detached if not reachable).
  - On start the agent calls `secmem.DisableCoreDumps()` and keeps the VDK in a `secmem.Lock`ed buffer.
  - Idle re-lock after `IdleTimeout` (8 h default) and on `lock`; lock wipes VDK, resets policy gate, writes `lock` event. Screen-lock / sleep hooks are Plan 2.

- [ ] **Step 1: Write failing tests:** `TestPipeOrSocketOnlyCurrentUser` (Unix: socket dir mode 0700; Windows: DACL has exactly one ACE for current SID); `TestPeerReportsOwnPID`; `TestUnlockGetLock` (fake hw + auto presence over a real listener); `TestGetWhileLocked` → `"locked"`; `TestGetDeniedWritesAuditEvent`; `TestIdleRelock` (timeout 50 ms); `TestConcurrentClients` (10 goroutines doing `get`, no races under `-race`).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** `go test -race ./internal/agent/ ./internal/ipc/` → PASS.
- [ ] **Step 5:** Commit `feat(agent): control server over user-only socket/pipe`.

### Task 11: SSH agent

**Files:**
- Create: `internal/sshagent/sshagent.go`, `internal/sshagent/keys.go`
- Modify: `internal/agent/server.go` (also listens on SSH socket: Unix `$XDG_RUNTIME_DIR`/config-dir `ssh.sock`, Windows `\\.\pipe\openssh-ssh-agent`; on Windows refuses to start with a clear message if the pipe is held by the built-in `ssh-agent` service)
- Test: `internal/sshagent/sshagent_test.go`

**Interfaces:**
- Produces: `sshagent.New(v func() *vault.Vault, gate *policy.Gate, log func(audit.Event)) agent.ExtendedAgent` (`x/crypto/ssh/agent`). `List` returns public keys of `ssh-key` items (from `Fields["public"]`); `Sign`/`SignWithFlags` authorize via gate, reveal the private key, sign, wipe. `Add`, `Remove`, `RemoveAll`, `Lock`, `Unlock` return "not supported, use coffer". `keys.Generate(kind string /* ed25519|ecdsa-p256|rsa-4096 */) (priv []byte /* OpenSSH PEM */, pub string, err error)`; `keys.Import(pem []byte, passphrase []byte) (priv []byte, pub string, err error)`.
- RSA: honour `SignatureFlagRsaSha256` / `SignatureFlagRsaSha512`; with no flag (SHA-1 requested) return an error.

- [ ] **Step 1: Write failing tests:** `TestListShowsOnlySSHKeys`; `TestSignEd25519VerifiesWithPublic`; `TestSignRSAWithSHA256Flag`; `TestSignRSASHA1Refused`; `TestSignDeniedByPresence`; `TestSignWhileLocked`; `TestAddNotSupported`; `TestImportEncryptedOpenSSHKey`; `TestRealSSHClient` (skip if `ssh` not on PATH: start agent on temp socket, `ssh-add -L` lists the key).
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(sshagent): vault-backed SSH agent with presence-gated signing`.

### Task 12: CLI

**Files:**
- Create: `cmd/coffer/main.go` (dispatch), `internal/cli/*.go` — one file per command group: `init.go`, `items.go`, `secrets.go`, `backup.go`, `admin.go`, `gitcred.go`, `prompt.go`
- Test: `internal/cli/cli_test.go` (drives commands in-process against an agent on a temp socket)

**Interfaces:**
- Consumes: `agent.Client`, `store.*`.
- Produces commands (stdlib `flag`, one `FlagSet` per subcommand; exit codes 0 ok, 1 error, 2 usage, 3 denied, 4 locked):
  - `init` (asks passphrase twice via `x/term`; prints recovery key + backup-signing fingerprint once, requires typing the last group back; warns if `store.InSyncFolder`; warns if `Weak()`), `unlock`, `lock`, `status`
  - `add <name> --type T [--field k=v ...] [--tag t] [--grace N]` (secret read from TTY or stdin when `--stdin`), `edit`, `rm`, `ls [--type T] [--tag t]`, `show <name>` (metadata only), `gen-ssh-key <name> [--kind ed25519]`, `import-ssh-key <name> <file>`
  - `get <name> [--field f]` (to stdout; refuses if stdout is a TTY unless `--reveal`), `copy <name>` (clipboard: Windows `x/sys/windows` clipboard API, macOS `pbcopy`, Linux `wl-copy`/`xclip` per spec §11.2; clears after 30 s only if clipboard still holds our value), `run --env NAME=item ... -- cmd args`
  - `git-credential get|store|erase` (git credential-helper protocol; `get` matches `host`/`username` against `Fields["url"]`/`Fields["username"]` of `token`/`password` items; `store`/`erase` are no-ops)
  - `backup --out F`, `backup verify F [--deep]`, `restore F`, `passwd`, `rotate-recovery`, `rekey`, `audit show [--last N]`, `audit verify`, `agent` (foreground daemon), `version`

- [ ] **Step 1: Write failing tests** (table-driven where natural): `TestInitPrintsRecoveryOnce`; `TestAddGetToken`; `TestGetRefusesTTYWithoutReveal`; `TestRunInjectsEnv` (child `go run` helper prints env var hash); `TestGitCredentialGet` (stdin `protocol=https\nhost=github.com\n\n` → `username=...\npassword=...`); `TestLsHidesSecrets`; `TestExitCodeDenied==3`; `TestExitCodeLocked==4`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(cli): coffer command-line interface`.

### Task 13: Device transfer (enroll-request / enroll-approve)

**Files:**
- Create: `internal/transfer/transfer.go`
- Modify: `internal/vault/slots.go` (transfer slot type with `expires`), `internal/cli/admin.go`
- Test: `internal/transfer/transfer_test.go`

**Interfaces:**
- Produces: `transfer.NewRequest() (*Request, error)` — ephemeral X-Wing key from fresh seed, seed sealed to disk at `store.Dir()/pending-enroll` under `Derive(hw_secret or random file key, "coffer enroll v1")`, expires 15 min; `(*Request).Encode() string` (base32) and `.Fingerprint() string` (first 8 base32 chars of SHA-256(pub), shown on both screens); `transfer.Approve(v *vault.Vault, encoded string, now time.Time) (fingerprint string, err error)` adds transfer slot; `vault.OpenWithTransfer(path, req *Request, newPass []byte, be hw.Backend, ctr hw.Counter)` — opens via transfer slot, enrolls device slot, deletes transfer slot, saves. CLI: `coffer enroll-request`, `coffer enroll-approve <code>`, `coffer enroll-complete <vault-file>`.
- Counter: the new machine's counter starts at the vault's current generation.

- [ ] **Step 1: Write failing tests:** `TestTransferHappyPath`; `TestTransferExpired` (clock +16 min → error, slot ignored); `TestTransferSlotRemovedAfterComplete`; `TestTransferWrongRequestFails`; `TestApproveRequiresPresence`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(transfer): device-to-device enrollment`.

### Task 14: End-to-end and cross-build verification

**Files:**
- Create: `e2e/e2e_test.go` (build tag `e2e`), `Makefile` (or `make.ps1` + `Makefile`) with `test`, `e2e`, `cross` targets
- Test: `e2e/e2e_test.go`

- [ ] **Step 1: Write the e2e test** (builds the real binary, runs with `COFFER_HOME=<tmp>`, `COFFER_TEST_PRESENCE=auto`, `COFFER_TEST_BACKEND=fake` — env vars honoured **only** in binaries built with `-tags testhooks`; release builds ignore them): init → add token + gen ssh key → `get` token → `ssh-add -L` via agent (skip if no ssh) → `backup` → `backup verify` → wipe home → `restore` with recovery key → `get` token equals original → `audit verify` passes → tamper one audit line → `audit verify` exits 1.
- [ ] **Step 2:** `go test -tags e2e,testhooks ./e2e/` → PASS.
- [ ] **Step 3:** `CGO_ENABLED=0` builds for windows/amd64, windows/arm64, darwin/arm64, darwin/amd64, linux/amd64, linux/arm64 → all succeed; `go vet ./...` clean; `go test -race ./...` → PASS.
- [ ] **Step 4:** Commit `test: end-to-end flow and cross-platform build`.
