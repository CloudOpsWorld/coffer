# coffer Plan 2: platform backends — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the software stand-ins with real per-OS security. Device keys go in hardware (TPM 2.0, Windows Hello, Secure Enclave). Presence prompts are OS-native (Windows Hello, LocalAuthentication, fprintd or a TPM-checked PIN). Rollback counters are hardware-backed. The agent re-locks on screen lock and sleep, so coffer works as a normal background agent.

**Architecture:** The Plan 1 interfaces in `internal/hw` stay the seam. Each OS gets one package:
- `internal/hw/winhw`: NCrypt / Windows Hello, plus a TBS TPM counter or the DPAPI fallback.
- `internal/hw/linuxhw`: TPM 2.0, fprintd, pinentry.
- `internal/hw/machw`: cgo Security.framework / LocalAuthentication.

They share a hand-written `internal/tpm2` client (Windows TBS and Linux `/dev/tpmrm0` speak the same TPM2 wire format) and a hand-written `internal/dbus` client (Linux). `hw.Select` picks the strongest available backend per OS and falls back to `soft` (recorded as weak). The rollback counter becomes one counter per machine that advances only on structural vault changes.

**Tech Stack:** Go 1.25.4, stdlib + vendored `golang.org/x/{crypto,sys,term}` only. cgo only for `darwin`.

**Spec:** `docs/superpowers/specs/2026-12-10-local-vault-design.md`, mainly §3, §5, §6.3, §6.6, §6.7, §7 and §11. Plan 1: `docs/superpowers/plans/2026-12-10-coffer-core.md`. Known limitations this plan must close or update: `docs/security/known-limitations.md`.

## Global Constraints

- **Dependencies:** no new modules. Hand-write the TPM2 and D-Bus clients (spec §6.6 and §9). The `deps_test.go` allowlist does not change.
- **cgo:** only in `internal/hw/machw`, behind `//go:build darwin && cgo`. Every other build stays `CGO_ENABLED=0`, and on macOS a `CGO_ENABLED=0` build falls back to `soft`.
- **R16 (no network):** D-Bus uses Unix sockets only. The system bus is `/run/dbus/system_bus_socket`. The session bus is `DBUS_SESSION_BUS_ADDRESS`, and only `unix:path=` / `unix:abstract=` are accepted; refuse anything else. The swtpm test transport is a Unix socket. `nonet_test.go` gets an allowlist that adds `internal/dbus`, plus `internal/tpm2` test-only files, to the packages allowed `"unix"` literal dials. Everything else is unchanged.
- **Real hardware safety (this is the user's own machine):**
  - Tests that touch the real TPM or Windows Hello need build tag `realhw` **and** env `COFFER_REAL_HW=1`. Plain `go test ./...` never raises an OS prompt and never touches real hardware.
  - Implementer subagents never run `realhw` tests. The controller runs them after telling the user.
  - Never test wrong PINs, dictionary-attack lockout or `DictionaryAttackLockReset` on a real TPM, because lockout is chip-wide and would lock the user's Windows Hello PIN. Those tests run against swtpm only.
  - Never undefine an NV index, or delete a key, that coffer did not create. Before any destructive call, check the NV index's public area (attributes and auth policy as created) or the key's name prefix.
  - Real-hardware tests clean up in `t.Cleanup`, including on failure paths.
- **NV index:** use one index from the TPM owner range `0x01000000–0x013FFFFF` (TCG "Registry of Reserved TPM 2.0 Handles and Localities", owner range). The exact value is chosen in Task 1 from that registry and recorded as a ruling. One counter per machine, never one per vault.
- **Untrusted header data:** a slot's `Backend` name and `Handle` come from an unauthenticated header. Backends must treat the handle as attacker-controlled input: bound its length, parse it strictly, and never use it as a raw path or command fragment.
- **Prompts:** every string shown in an OS prompt goes through `policy.Clean` first.
- **Prompt text:** "coffer: <Reason> <Item> for <Requester>", truncated to the OS limit (Windows ≤ 256 chars, macOS LocalAuthentication reason ≤ 512).
- **R11:** there is no cgo/gcc here, so no `-race`. swtpm runs in WSL, which the user installs with `wsl -d Ubuntu -- sudo apt-get install -y swtpm swtpm-tools tpm2-tools`.
- **macOS:** written but not compiled here. Every macOS task ends with `scripts/mac-test.sh` for the user to run on a Mac.
  - Persistent Secure Enclave keys need the signed `.app` bundle with the keychain-access-groups entitlement (Plan 3).
  - Until then, the macOS backend runs in "ephemeral dev" mode when unsigned: SE keys are created without a keychain access group, and the script says so. It is noted as a limitation.

## Review Focus

1. **A detached agent must still prompt.** On Windows and macOS an auto-spawned agent with no console must raise the OS prompt in the foreground. Expected: the prompt appears and the secret is released after approval. This regresses Plan 1's C1 if it fails. Covered by the controller's `realhw` run in Task 11.
2. **Crash between vault write and counter increment.** Expected: the vault still opens (catch-up), and an older copy is refused. Covered by Task 3's `TestCounterCrashCatchUp`.
3. **A Plan 1 vault opened by a Plan 2 binary.** Expected: it opens, the counter migrates, and `coffer device upgrade` moves it to hardware. Covered by Task 3's `TestMigratePlan1Vault` and Task 11's `TestDeviceUpgrade`.
4. **The TPM is in dictionary-attack lockout, or a wrong PIN is entered several times on Linux.** Expected: a clear "TPM locked out, wait N min" message, never a corrupted vault. Covered by Task 6's `TestPINLockoutMessage` (swtpm only).
5. **The hardware is gone** (the Hello key was deleted by the OS, or the TPM was cleared). Expected: a clear message pointing to `coffer restore` with the recovery key, never a crash. Covered by Task 8's `TestMissingHelloKey` and Task 6's `TestSealedObjectGone`.

---

### Task 1: Windows hardware spike (facts before design)

**Files:**
- Create: `cmd/cofferprobe/main.go` (build tag `realhw`), `cmd/cofferprobe/probe_windows.go`, `docs/superpowers/research/2026-12-12-windows-hw-spike.md`

**Interfaces:**
- Produces: a findings document that answers each question below with evidence, either the probe's output or the Microsoft Learn page. It ends with a recommended option for each.

- [ ] **Step 1:** Research from Microsoft Learn (cite URLs):
  - (a) TBS (`Tbsi_Context_Create`, `Tbsip_Submit_Command`) from a standard-user process, and the default blocked-commands list. Are `TPM2_NV_DefineSpace`, `TPM2_NV_Increment`, `TPM2_CreatePrimary` (owner and endorsement) and `TPM2_Unseal` allowed?
  - (b) What owner authorization Windows 10/11 keeps (`OSManagedAuthLevel`), and whether owner auth is empty or discarded.
  - (c) Windows Hello keys through NCrypt with `MS_NGC_KEY_STORAGE_PROVIDER`:
    - the key name format, creation and the UI policy;
    - `NCRYPT_USE_CONTEXT_PROPERTY` (prompt text);
    - `NCRYPT_WINDOW_HANDLE_PROPERTY`;
    - PIN/gesture caching (`NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY`);
    - deterministic RSA PKCS#1 v1.5 signing;
    - how to tell a TPM-backed key from a software one.
  - (d) How `KeyCredentialManager` (spec §5) compares. Is the NCrypt route equivalent and smaller?
- [ ] **Step 2:** Write `cofferprobe`. It prints each result and never leaves state behind.
  - TBS context and `TPM2_GetCapability(TPM_PROPERTIES)` (read-only).
  - `CreatePrimary` under the owner, then the endorsement hierarchy, with empty auth, each flushed at once.
  - `NV_DefineSpace` of a counter at the chosen test index (attributes `TPMA_NV_COUNTER | AUTHREAD | AUTHWRITE | NO_DA`), then `NV_Increment` and `NV_Read`. Then `NV_UndefineSpace`, but only if the probe defined it this run.
  - NGC key create (`coffer-probe-<random>`), sign the fixed challenge twice and compare, then delete the key.
- [ ] **Step 3:** Build: `go build -tags realhw -o <scratch>/cofferprobe.exe ./cmd/cofferprobe`. **Do not run it.** The controller runs it with the user present, because it raises a Hello prompt, and pastes the output into the findings doc.
- [ ] **Step 4:** Commit `docs(research): Windows TPM/Hello spike and probe`.

After Task 1 the controller records rulings:
- **R17:** the Windows device-key route (NCrypt/NGC or KeyCredentialManager).
- **R18:** the Windows counter (TBS NV, or the DPAPI-file fallback flagged as a software counter).
- **R19:** the NV index value. (Superseded in Task 11 by the controller ruling: one NV index per user, the first free slot from 0x01AC0000 + (SHA-256(uid) mod 0x1000) within 0x01AC0000-0x01AC0FFF, recorded in the vault header's `counter_kind`.)

Tasks 8 and 9 follow those rulings.

### Task 2: hw interface v2 and Plan 1 carry-overs

**Files:**
- Modify: `internal/hw/hw.go`, `internal/vault/slots.go`, `internal/vault/vault.go`, `internal/agent/server.go`, `internal/agent/mutate.go`, `internal/cli/backup.go`, `docs/security/known-limitations.md`
- Create: `internal/hw/registry.go`
- Test: `internal/hw/registry_test.go`, `internal/vault/authbackend_test.go`, `internal/agent/carryover_test.go`

**Interfaces:**
- Produces:
```go
package hw
// AuthBackend is implemented by backends whose device object is itself
// protected by a passphrase-derived authValue (Linux TPM sealed object).
// The vault derives auth = HKDF(Argon2id(pass), "coffer tpm auth v1") and
// calls these instead of Enroll/Secret.
type AuthBackend interface {
    Backend
    EnrollAuth(vaultID, auth []byte) (handle []byte, err error)
    SecretAuth(handle, auth []byte, p Prompt) ([]byte, error)
}
// ErrHardwareGone: the device key/object no longer exists (cleared TPM,
// deleted Hello key). Callers point the user to restore.
var ErrHardwareGone error
// ErrLockout: TPM dictionary-attack lockout; RetryAfter says how long.
type LockoutError struct{ RetryAfter time.Duration }
// Registry maps slot backend names to constructors. Open picks the
// backend by the slot's Backend name, never by the caller's default.
func Register(name string, open func(dir string) (Backend, error))
func Lookup(name, dir string) (Backend, error) // unknown name → ErrUnknownBackend
func SanitizePrompt(p Prompt, clean func(string) string) Prompt
```
- `vault.Open` keeps its signature. If the slot's backend name differs from `be.Name()`, it resolves the slot's backend through `hw.Lookup`. A missing registration gives a clear error that names the backend.

- [ ] **Step 1: Write failing tests:**
  - `TestLookupUnknownBackend`.
  - `TestOpenUsesSlotBackend`: a vault created with fake hardware opens when the caller passes `soft.NewNone()`, because the registry resolves `fake-hardware`.
  - `TestAuthBackendUsed`: an AuthBackend double receives `auth` and never `Secret`; a wrong passphrase gives `ErrWrongPassphrase`.
  - `TestChangePassphraseReenrollsAuthBackend`: the old handle is deleted after the new one is saved.
  - `TestHandleTooLongRejected`: a handle over 4 KiB is refused before the backend sees it.
  - `TestRevokeDuringPromptMessage` (M-new-1): `ErrRevoked` maps to `ErrConflict` with decision `revoked`, never "no terminal".
  - `TestForceRestoreSameVaultMessage` (M-new-2): the output says "kept for inspection; this machine will refuse to open it again".
  - `TestPasswdDoesNotHoldServerLock`: a `status` call completes while a passwd backend `Secret` is blocked.
- [ ] **Step 2:** Run `go test ./internal/hw/... ./internal/vault/... ./internal/agent/... ./internal/cli/...` and confirm the new tests FAIL.
- [ ] **Step 3: Implement.**
  - The HKDF info string is exactly `"coffer tpm auth v1"`.
  - passwd: derive and prompt with `s.mu` released, then re-check the epoch and apply, following the `use` pattern.
  - Apply `SanitizePrompt` once in the vault before any backend call, and once in the agent before `Presence.Confirm`.
- [ ] **Step 4:** Run the tests again and confirm they PASS. Run `go vet ./...`.
- [ ] **Step 5:** Update limitations doc §§ for M-new-1 and M-new-2. Commit `feat(hw): backend registry, auth-bound backends, Plan 1 carry-overs`.

### Task 3: Counter v2 (one machine counter, structural checkpoints)

**Files:**
- Modify: `internal/hw/hw.go`, `internal/hw/soft/soft.go`, `internal/vault/{format.go,vault.go,backup.go}`, `internal/backup/*`, `internal/transfer/*`, `internal/cli/{init.go,backup.go,enroll.go}`
- Test: `internal/vault/counter2_test.go`, `internal/hw/soft/counter2_test.go`

**Interfaces:**
- Produces:
```go
package hw
// Counter v2: one monotonic counter per machine (spec §5 "Whole-file
// rollback"), advanced by exactly one step at a time.
type Counter interface {
    Read() (uint64, error)
    Increment() (uint64, error) // returns the new value
    Strength() Strength         // hardware (TPM NV / Keychain-SE) or software
}
```
- Vault header gets `counter uint64` (JSON `counter`), inside the authenticated header bytes.
- **Rules (binding):**
  - **Open**, with c = `Read()` and h = header.counter:
    - h == c: ok.
    - h == c+1: call `Increment()`, then ok (crash catch-up).
    - Otherwise: `ErrRollback` with both values and the restore hint.
  - **Structural save** (Put, Delete, ChangePassphrase, EnrollDevice, RotateRecovery, Rekey, StartNewLog, Restore, SaveNew, Create): write the file with h = c+1, then `Increment()`.
  - **Audit-only save** (SetLogHead only): write with h = c and no increment.
  - **Restore / RestoreForce / enroll-complete / Create:** no jumps. The new file gets c+1, then `Increment()`.
  - `ErrVaultKnownHere` stays, but means "a vault file exists at the destination". Non-force restore over it is refused.
- **Migration:** a header without `counter`, i.e. Plan 1, is accepted if the Plan 1 per-vault soft counter for its id is ≤ its generation (the Plan 1 check). The next save writes `counter` per the rules above and records `migrated` in the audit entry's Method.
- **Soft counter v2:** `counter2.json` in the data directory holds `{"value": N}`, written atomically and reported as `StrengthSoftware`. The Plan 1 `counter.json` is read only for migration.

- [ ] **Step 1: Write failing tests:**
  - `TestStructuralSaveIncrements`.
  - `TestAuditSaveDoesNotIncrement`.
  - `TestCounterCrashCatchUp`: write with c+1, skip the increment, reopen: it opens, and the counter is now c+1.
  - `TestOlderCopyRefused`: a copy saved before a structural change is refused.
  - `TestTwoStepsBehindRefused`.
  - `TestMigratePlan1Vault`: a Plan 1 fixture file plus a Plan 1 `counter.json` open, and are migrated on save.
  - `TestRestoreNoJump`.
  - `TestEnrollCompleteNoJump`.
  - `TestDiscardFreshAfterV2`.
  - Every existing vault, backup, transfer and cli test still passes.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Keep `Generation` in the header for display, backups and manifests.
- [ ] **Step 4:** Run `go test ./...` → PASS. `go vet ./...` clean.
- [ ] **Step 5:** Add a limitations doc § "Audit rollback window". It must say that rolling back the vault file together with truncating the log can hide audit entries made since the last structural save; that this is bounded by the next structural change; and that this is the I6 trade-off. Commit `feat(vault): machine counter with structural checkpoints`.

### Task 4: `internal/tpm2` core (wire format, transports, plain commands)

**Files:**
- Create: `internal/tpm2/{tpm2.go,marshal.go,commands.go,nv.go}`, `internal/tpm2/transport_linux.go` (`/dev/tpmrm0`), `internal/tpm2/transport_windows.go` (TBS through `x/sys/windows`, `tbs.dll`), `internal/tpm2/swtpm_test_transport.go` (build tag `swtpm`)
- Test: `internal/tpm2/marshal_test.go`, `internal/tpm2/swtpm_test.go` (tag `swtpm`), `internal/tpm2/realhw_test.go` (tags `realhw`)

**Interfaces:**
- Produces:
```go
package tpm2
type Transport interface{ Send(cmd []byte) ([]byte, error); Close() error }
func OpenDevice() (Transport, error)               // linux: /dev/tpmrm0; windows: TBS; others: ErrNoTPM
type TPM struct{ /* Transport + session state */ }
func New(t Transport) *TPM
func (t *TPM) GetRandom(n int) ([]byte, error)
func (t *TPM) GetCapabilityProperties() (map[uint32]uint32, error)
func (t *TPM) CreatePrimaryECC(hierarchy Handle, auth []byte) (Handle, Public, error) // SRK template: ECC P-256, AES-128-CFB, restricted decrypt
func (t *TPM) Create(parent Handle, sealed []byte, objAuth []byte, s Session) (Private, Public, error)
func (t *TPM) Load(parent Handle, priv Private, pub Public, s Session) (Handle, error)
func (t *TPM) Unseal(obj Handle, s Session) ([]byte, error)
func (t *TPM) FlushContext(h Handle) error
func (t *TPM) NVDefineCounter(idx Handle, ownerAuth []byte) error
func (t *TPM) NVIncrement(idx Handle) error
func (t *TPM) NVReadCounter(idx Handle) (uint64, error)
func (t *TPM) NVReadPublic(idx Handle) (NVPublic, error)
func (t *TPM) NVUndefine(idx Handle, ownerAuth []byte, expect NVPublic) error // refuses unless the public area matches expect
type Session interface{ /* password session in this task; HMAC in Task 5 */ }
func PasswordSession(auth []byte) Session
type RCError struct{ Code uint32 } // TPM response code; IsLockout(), IsAuthFail()
```
- The swtpm transport (test-only) connects to the swtpm `--server type=unixio,path=...` Unix socket. Check swtpm's docs to see whether that channel takes raw TPM commands or mssim framing; don't assume. Tests start swtpm with `--tpm2 --flags not-need-init,startup-clear` in a temp dir, and skip with the reason if swtpm is missing.

- [ ] **Step 1: Write failing tests:**
  - `TestMarshalRoundTrip`: TPM2B, TPMS_NV_PUBLIC, TPMT_PUBLIC (ECC SRK template). Golden bytes come from TPM 2.0 Part 2 structure layouts, taken from `tpm2_createprimary -C o -G ecc256 -c ...` with `--verbose` hex output under swtpm and recorded in testdata.
  - `TestResponseCodeDecode`: TPM_RC_LOCKOUT (0x921), TPM_RC_AUTH_FAIL (0x98e, session 1), TPM_RC_NV_DEFINED (0x14c).
  - swtpm: `TestSwtpmSealUnseal`, `TestSwtpmNVCounter` (define, increment, read, undefine), `TestNVUndefineRefusesForeignIndex`.
  - realhw (controller runs these): `TestRealGetCapability` (read-only).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Big-endian marshalling. Command headers use `TPM_ST_SESSIONS` / `TPM_ST_NO_SESSIONS`. Bound every response size and every TPM2B length before allocating.
- [ ] **Step 4:** `go test ./internal/tpm2/` → PASS. Cross-compile the swtpm tests for Linux and run them in WSL (`-tags swtpm`) → PASS.
- [ ] **Step 5:** Commit `feat(tpm2): minimal TPM 2.0 client and transports`.

### Task 5: `internal/tpm2` sessions (salted HMAC, parameter encryption)

**Files:**
- Create: `internal/tpm2/{session.go,kdf.go}`
- Test: `internal/tpm2/kdf_test.go`, `internal/tpm2/session_swtpm_test.go` (tag `swtpm`)

**Interfaces:**
- Produces:
```go
func KDFa(hash crypto.Hash, key []byte, label string, contextU, contextV []byte, bits int) []byte
func KDFe(hash crypto.Hash, z []byte, label string, partyU, partyV []byte, bits int) []byte
func (t *TPM) StartSaltedSession(saltKey Handle, saltPub Public, policy bool) (*HMACSession, error) // ECC salt via ECDH (crypto/ecdh P-256), SHA-256, AES-128-CFB param encryption both directions
func (s *HMACSession) WithAuth(objAuth []byte) Session
func (t *TPM) PolicyAuthValue(s *HMACSession) error
```

- [ ] **Step 1: Write failing tests:**
  - `TestKDFaVector` and `TestKDFeVector`: vectors from the TPM 2.0 Part 1 annex / TCG test vectors. Cite the source in a comment. If no published vector is reachable, derive them from tpm2-tools under swtpm, record them in testdata, and say so.
  - swtpm: `TestSaltedSessionUnseal`: the sealed value matches, and with `tpm2_*` tracing the response parameter crosses the wire encrypted, i.e. the plaintext never appears in the response bytes.
  - `TestWrongAuthFails`: `RCError.IsAuthFail()`. swtpm only.
  - `TestLockoutAfterFailures`: swtpm only, with `--flags` giving a low DA threshold. `IsLockout()` is true and `hw.LockoutError` carries `RetryAfter`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement exactly per TPM 2.0 Part 1 §19.6 (session key = KDFa(SHA-256, salt, "ATH", nonceTPM, nonceCaller)) and §21 (parameter encryption, AES-CFB, "CFB" label). **Step 4:** PASS on Windows (unit) and in WSL (swtpm).
- [ ] **Step 5:** Commit `feat(tpm2): salted HMAC sessions with parameter encryption`.

### Task 6: Linux TPM backend (device secret, PIN object, NV counter)

**Files:**
- Create: `internal/hw/linuxhw/{backend.go,counter.go,pin.go}` (`//go:build linux`)
- Test: `internal/hw/linuxhw/linuxhw_swtpm_test.go` (tags `linux && swtpm`)

**Interfaces:**
- Produces:
  - `linuxhw.NewTPMBackend(t *tpm2.TPM) hw.AuthBackend`, name `"tpm2-linux"`, Strength hardware.
    - `EnrollAuth` creates the SRK (owner hierarchy, empty owner auth), then Create of a sealed object. The object is PCR-free, holds 32 random bytes, and its authValue is `auth`.
    - The handle encodes the private and public blobs with a 1-byte version and length prefixes, bounded at 4 KiB.
    - `SecretAuth` Loads and Unseals under a salted session, then Flushes.
  - `linuxhw.NewNVCounter(t *tpm2.TPM, idx tpm2.Handle) hw.Counter`: defines the index if absent. If it exists, it verifies the NV public (attributes, size) matches coffer's template, otherwise `ErrForeignIndex`.
  - `linuxhw.NewPINPresence(t *tpm2.TPM, dir string, ask func(prompt string) ([]byte, error)) hw.Presence`: a separate sealed object whose authValue = HKDF(PIN, "coffer presence pin v1"). Confirm asks for the PIN, then Unseals. A wrong PIN gives `ErrDenied`. Lockout gives `hw.LockoutError` with the "wait N min" text. `EnrollPIN(pin []byte) error`.
- Map errors: object load fails because the TPM was cleared → `hw.ErrHardwareGone`.

- [ ] **Step 1: Write failing tests (swtpm):**
  - `TestEnrollAuthSecretRoundTrip`
  - `TestWrongPassphraseIsAuthFail`
  - `TestSealedObjectGone`: clear swtpm state → `ErrHardwareGone`
  - `TestNVCounterIncrements`
  - `TestNVCounterForeignIndexRefused`
  - `TestPINConfirm`
  - `TestPINLockoutMessage`
  - `TestHandleParsingRejectsGarbage`: fuzz seed corpus included
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS in WSL with `-tags swtpm`. Cross-build `GOOS=linux` with and without the tag.
- [ ] **Step 5:** Commit `feat(linuxhw): TPM sealed device key, NV counter, presence PIN`.

### Task 7: Linux D-Bus client, fprintd, pinentry, logind events

**Files:**
- Create:
  - `internal/dbus/{conn.go,marshal.go,auth.go}` (Unix sockets only, SASL EXTERNAL with the uid)
  - `internal/hw/linuxhw/fprintd.go`
  - `internal/hw/linuxhw/pinentry.go` (Assuan over the stdin/stdout pipes of `/usr/bin/pinentry`)
  - `internal/hw/linuxhw/session.go` (logind)
- Test: `internal/dbus/marshal_test.go`, `internal/dbus/bus_integration_test.go` (tag `dbusint`), `internal/hw/linuxhw/pinentry_test.go`

**Interfaces:**
- Produces:
```go
package dbus
func SystemBus() (*Conn, error); func SessionBus() (*Conn, error) // refuses non-unix addresses
func (c *Conn) Call(dest, path, iface, method string, args ...any) ([]any, error)
func (c *Conn) Subscribe(match string) (<-chan *Signal, error)
```
  - `linuxhw.NewFprintdPresence(sys *dbus.Conn) hw.Presence`:
    - Used only when the requester's session is the active local session. Ask logind for `Session.Active`, `Remote=false` and `Type` in x11/wayland/tty; otherwise `ErrUnavailable`, so the caller falls back to the PIN.
    - Flow: `GetDefaultDevice`, `Claim`, `VerifyStart("any")`, then wait for the `VerifyStatus` signal (60 s timeout), `VerifyStop`, `Release`.
    - Results: `verify-match` gives ok; `verify-no-match` gives `ErrDenied`; no device gives `ErrUnavailable`.
  - `linuxhw.PinentryAsk(desc string) ([]byte, error)`: SETDESC/SETPROMPT/GETPIN. Percent-decode the response and wipe the buffers. If pinentry is missing, `hw.ErrUnavailable` with the message "install pinentry (OS package)".
  - `linuxhw.LockEvents(sys *dbus.Conn) (<-chan string, error)`: emits `"screen-lock"` on logind `Session.Lock` for our session and `"sleep"` on `Manager.PrepareForSleep(true)`.
- [ ] **Step 1: Write failing tests:**
  - `TestMarshalGolden`: method call header and body, signature `ssa{sv}`; golden bytes from the D-Bus spec examples / `busctl --json` capture.
  - `TestAddressRefusesTCP`.
  - `TestAssuanDecode` (`%0A`, `%25`).
  - dbusint (run in WSL where the system bus exists): `TestListNames` and `TestLogindSessionQuery` (skip if logind is absent).
  - fprintd is tested with an in-process fake bus peer, using a socketpair Conn constructor that is test-only.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. Bound message sizes at 128 MiB per the spec, refuse larger ones, and refuse unknown types. **Step 4:** PASS (Windows unit; WSL unit + dbusint).
- [ ] **Step 5:** Update `nonet_test.go` with the allowlist entry for `internal/dbus`, plus a fixture proving a `"tcp"` dial in dbus still fails the guard. Commit `feat(linux): D-Bus client, fprintd presence, pinentry, logind events`.

### Task 8: Windows Hello backend and presence (per R17)

**Files:**
- Create: `internal/hw/winhw/{hello.go,presence.go,window.go}` (`//go:build windows`)
- Test: `internal/hw/winhw/winhw_test.go` (unit, uses an injected NCrypt function table), `internal/hw/winhw/realhw_test.go` (tags `windows && realhw`)

**Interfaces:**
- Produces:
  - `winhw.NewHello() (hw.Backend, error)`, name `"windows-hello"`.
    - Strength is hardware only if the key is TPM-backed (detected per the Task 1 findings); otherwise software.
    - `Enroll` creates a per-vault key, `coffer-vault-<hex vault id>`.
    - `Secret` signs the fixed challenge `SHA-256("coffer device challenge v1" ‖ vaultID)`, then computes `hw_secret = HKDF-SHA256(signature, vaultID, "coffer hello secret v1")`, 32 bytes.
    - `Delete` deletes the key, but only if its name has the `coffer-vault-` prefix.
  - `winhw.NewHelloPresence() (hw.Presence, error)`: a per-user presence key, `coffer-presence`, created on first use. Confirm signs a random challenge with gesture caching disabled, using the `Prompt` text as the use-context. A user cancel gives `ErrDenied`; no Hello configured gives `ErrUnavailable`.
  - `window.go`: a hidden owner window on a locked OS thread, passed as `NCRYPT_WINDOW_HANDLE_PROPERTY`, with `AllowSetForegroundWindow`/`SetForegroundWindow` so the prompt comes to the front from a detached agent.
- Map errors: key not found → `hw.ErrHardwareGone`.

- [ ] **Step 1: Write failing unit tests** with a fake NCrypt table:
  - `TestSecretDeterministic`
  - `TestDeleteRefusesForeignKeyName`
  - `TestCancelIsDenied`
  - `TestMissingHelloKey`
  - `TestPromptTextSanitisedAndTruncated`
  - `TestHandleBounds`

  The realhw tests are written but run by the controller: `TestRealHelloEnrollSecretDelete` and `TestRealHelloPresence`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement through `x/sys/windows` `NewLazySystemDLL("ncrypt.dll")`. **Step 4:** Unit tests PASS. `go vet` for windows/amd64 and windows/arm64.
- [ ] **Step 5:** Commit `feat(winhw): Windows Hello device key and presence`.

### Task 9: Windows counter and session/sleep re-lock (per R18)

**Files:**
- Create: `internal/hw/winhw/counter.go`, `internal/hw/winhw/events.go`
- Test: `internal/hw/winhw/counter_test.go`, `internal/hw/winhw/realhw_counter_test.go` (tags `windows && realhw`)

**Interfaces:**
- Produces:
  - `winhw.NewCounter(dir string) (hw.Counter, error)`:
    - **If R18 is TBS NV:** `linuxhw`-style NV logic over the TBS transport, with the shared code moved to `internal/hw/tpmcounter` so both OSes use it.
    - **If R18 is DPAPI:** `counter2.dpapi` in the data directory, `CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` and entropy "coffer counter v1", reported as `StrengthSoftware`.
  - `winhw.LockEvents() (<-chan string, error)`: a hidden message-only window registered with `WTSRegisterSessionNotification(NOTIFY_FOR_THIS_SESSION)`.
    - `WTS_SESSION_LOCK` gives `"screen-lock"`.
    - `WM_POWERBROADCAST/PBT_APMSUSPEND` gives `"sleep"`.
- [ ] **Step 1: Failing tests:**
  - `TestCounterIncrementPersist`
  - `TestCounterTamperedFileRefused`: DPAPI variant
  - `TestCounterStrength`
  - `TestEventsDecode`: synthetic window messages through an exported test hook

  The realhw test is `TestRealCounter`: TBS variant, own index, cleaned up.
- [ ] **Step 2–4:** FAIL → implement → PASS (unit).
- [ ] **Step 5:** Commit `feat(winhw): rollback counter and lock/sleep events`.

### Task 10: macOS backend (cgo; written, not run here)

**Files:**
- Create: `internal/hw/machw/{machw.go,se.m.go,la.go,keychain.go,events.go}` (`//go:build darwin && cgo`), `internal/hw/machw/machw_test.go`, `scripts/mac-test.sh`
- Test: as above (runs only on a Mac)

**Interfaces:**
- Produces:
  - `machw.NewSecureEnclave() (hw.Backend, error)`, name `"macos-se"`.
    - The SE P-256 key uses access control `privateKeyUsage | (biometryAny OR devicePasscode)` (spec §5).
    - `Enroll` stores a per-vault ephemeral P-256 public key in the handle (bounded and parsed strictly).
    - `Secret` = ECDH(SE key, handle point) → HKDF-SHA256(…, vaultID, "coffer se secret v1").
  - `machw.NewLAPresence() hw.Presence`: `LAContext evaluatePolicy:deviceOwnerAuthentication localizedReason:` with the sanitised prompt.
  - `machw.NewKeychainCounter() hw.Counter`: a generic-password item `coffer-counter`, StrengthSoftware. Keychain values are not hardware-monotonic; this goes in the limitations doc.
  - `machw.LockEvents()`: distributed notification `com.apple.screenIsLocked` and `NSWorkspaceWillSleepNotification`.
  - Unsigned builds use "ephemeral dev" mode: no keychain access group; the SE key is still persistent where the OS allows; the script prints the mode.
- [ ] **Step 1:** Write the tests for a Mac:
  - `TestSERoundTrip` (prompts)
  - `TestSEDeleteForeignRefused`
  - `TestCounter`
  - `TestPromptTruncate`
- [ ] **Step 2:** Write `scripts/mac-test.sh`.
  - It checks for Xcode CLT, runs `CGO_ENABLED=1 go vet ./...`, `go test ./internal/hw/machw/ -tags realhw` with `COFFER_REAL_HW=1`, and the full `go test ./...`, then prints a pass/fail summary the user can paste back.
- [ ] **Step 3:** Implement with cgo, `#cgo LDFLAGS: -framework Security -framework LocalAuthentication -framework Foundation -framework AppKit`. The Objective-C goes in the cgo preamble only, with no separate .m files to bundle.
- [ ] **Step 4:** Verify here what can be verified:
  - `CGO_ENABLED=0 GOOS=darwin go build ./...` still succeeds (machw excluded) and the soft fallback is selected.
  - `gofmt` is clean.
  - The cgo code is reviewed by reading only.
- [ ] **Step 5:** Commit `feat(machw): Secure Enclave, LocalAuthentication, Keychain counter (untested: run scripts/mac-test.sh)`.

### Task 11: Wiring: selection, auto-spawn, re-lock, upgrade, pending seed

**Files:**
- Create: `internal/hw/select_{windows,linux,darwin,other}.go`
- Modify: `cmd/coffer/main.go`, `cmd/coffer/testhooks.go`, `internal/agent/server.go`, `internal/agent/ops.go`, `internal/cli/{admin.go,init.go,prompt.go,enroll.go}`, `internal/transfer/transfer.go`, `e2e/e2e_test.go`
- Test: `internal/hw/select_test.go`, `internal/cli/upgrade_test.go`, `internal/agent/relock_test.go`, `e2e/e2e_test.go` (update `TestReleasePresence`)

**Interfaces:**
- Produces:
  - `hw.Select(dir string) (Backend, Presence, Counter, Events, error)`, with `type Events <-chan string`.
    - **Windows:** Hello, Hello presence, R18 counter, WTS events. Fallback: none, soft presence, soft counter.
    - **Linux:** TPM backend (if `/dev/tpmrm0` opens), fprintd→PIN presence chain, NV counter, logind events. If the TPM is not accessible, print the one-time setup hint "add yourself to group tss" (spec §6.7).
    - **macOS cgo:** SE, LA, Keychain counter, notifications. Without cgo: soft.
  - Every fallback is reported by `coffer status` and recorded in the init/unlock audit Method.
  - `Server.Events`: on `"screen-lock"` or `"sleep"`, run `lockLocked("screen-lock"|"sleep")`, which writes a keyed lock event.
  - Auto-spawn is allowed again whenever `!hw.NeedsTerminal(presence)`. This is automatic, since the OS presences don't implement `NeedsTerminal`.
  - `coffer device upgrade`:
    - Re-enrolls the device slot with the selected hardware backend, which requires the current passphrase and the new backend's prompt, and deletes the old soft handle.
    - It is a structural save, and audited as `device-upgrade` from → to strength.
    - `status` suggests it when the vault is weak and hardware is available.
  - Pending-enroll seed: if the selected backend is hardware, the seed key is `Secret(handle)` of a temporary `Enroll("pending-enroll")` key, deleted on complete or expiry. Otherwise it stays as the Plan 1 file key.
  - `TestReleasePresence` becomes: with the soft fallback, behaviour is unchanged (exit 5). With an OS presence, the controller's realhw e2e covers it.
- [ ] **Step 1: Failing tests:**
  - `TestSelectFallsBackToSoft` (simulated probes)
  - `TestRelockOnEvent`
  - `TestAutoSpawnWithOSPresence` (fake presence without NeedsTerminal)
  - `TestDeviceUpgrade` (soft → fake-hardware; old handle deleted; audit entry)
  - `TestPendingSeedSealedWithHardware` (fake hardware)
  - `TestStatusShowsBackendPresenceCounter`
- [ ] **Step 2–4:** FAIL → implement → PASS. Run `go test ./...` and the full cross-build matrix (both tags).
- [ ] **Step 5:** Commit `feat: select platform backends, re-lock on lock/sleep, device upgrade`.

### Task 12: Real-hardware runs, e2e and documentation

**Files:**
- Create: `docs/security/runtime-os-components.md`, `docs/setup/linux.md`
- Modify: `docs/security/known-limitations.md` (renamed in this task from `plan1-known-limitations.md`, with a Plan 2 status per §), `Makefile`, `make.ps1` (targets `swtpm-test`, `realhw-test`)
- Test: `e2e/e2e_swtpm_test.go` (tags `e2e,testhooks,swtpm`, Linux)

- [ ] **Step 1:** e2e under swtpm in WSL. Using the real binary with the TPM backend pointed at swtpm through a test-hook env `COFFER_TEST_TPM_SOCKET`, run: init → add → lock → unlock (sealed object + passphrase) → get → backup → restore → audit verify. Also check: a wrong passphrase three times then the lockout message (swtpm DA threshold lowered), and that the counter rollback refusal works with an older vault copy.
- [ ] **Step 2:** Docs:
  - The runtime OS components table: pinentry, fprintd, logind, ncrypt.dll and TBS, Security/LocalAuthentication.
  - The Linux setup: the `tss` group or a udev rule, installing pinentry, and enrolling a fingerprint with fprintd.
  - The limitations doc updated per §, with closed items marked "fixed in Plan 2" and new items added: audit rollback window, macOS counter not hardware-monotonic, DPAPI counter if chosen, fprintd is presence only.
- [ ] **Step 3:** `make swtpm-test` / `make.ps1 realhw-test` targets.
- [ ] **Step 4:** Commit `test: swtpm e2e, real-hardware targets; docs: Plan 2 limitations, OS components, Linux setup`.
- [ ] **Step 5 (controller, with the user present):** run `make.ps1 realhw-test` on this PC. That covers the Hello device key and presence, the TPM probe and counter if R18 is TBS, a detached auto-spawned agent raising the Hello prompt and releasing a secret, and screen lock re-locking the agent. Record the output in the ledger.
