# coffer: vault items v2 (typed items, per-field protection, item locks, per-item history) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn coffer's four single-secret item types into a catalogue of typed items. Each field has its own protection level (`plain`, `secret` or `locked`). Any item can carry its own lock password, which nothing else can open. TOTP codes are computed without revealing the seed, and every item has a verified per-item history. The control-socket API is the one the desktop app will use later.

**Architecture:**
- `internal/vault` gets a type catalogue, a v2 sealed body and an in-memory v1→v2 migration that ends in a structural counter checkpoint, as Plan 1's migration did.
  - `secret` fields are sealed per field under the VDK.
  - `locked` fields live in a per-item Argon2id/AES-GCM blob that only the lock password opens.
- The agent releases fields through one pipeline, in this order: presence, then lock password, then audit.
  - Argon2id never runs under `s.mu` or `v.mu`; the agent re-checks epoch and item version afterwards (the passwd / `PreparePassphrase` pattern).
  - Grace never applies to `locked` fields.
- Audit entries become format v2, adding `field`, `action` and `v`. `item-history` filters the verified chain, plus every verifiable side log, by `item_id`, and adds explicit gap markers.

**Tech Stack:** Go 1.25 (toolchain go1.25.4), stdlib plus the vendored `golang.org/x/{crypto,sys,term}` (`x/crypto/argon2`, `x/crypto/ssh`).

**Spec:** `docs/superpowers/specs/2026-12-13-vault-items-v2-design.md` (binding, mainly §4–§10 and §13). Parent spec: `docs/superpowers/specs/2026-12-10-local-vault-design.md`. Accepted residuals: `docs/security/known-limitations.md`.

## Global Constraints

- **Dependencies:** no new modules. `deps_test.go` and `nonet_test.go` stay unchanged and pass.
- **R16:** no network code.
- **R15:** every release and every change is gated by presence through the agent. Every mutation checkpoints the counter.
- **Toolchain:** Go 1.25.
- **Build:** `CGO_ENABLED=0` for everything; cgo stays only in `internal/hw/machw`, which this plan does not touch.
- **Every task ends green:**
  - `go test ./...` and `go vet ./...` pass;
  - `GOOS=linux CGO_ENABLED=0 go build ./...` and `GOOS=darwin CGO_ENABLED=0 go build ./...` succeed;
  - `gofmt -l` is empty.
- **TDD:** write the failing test, see it fail, implement, see it pass, commit.
- **Real hardware:** never run `realhw` tests (build tag `realhw`, `COFFER_REAL_HW=1`) or swtpm tests. Nothing in this plan needs them.
- **Commits:** conventional subject, ending with the trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Secret handling:**
  - Secret values, lock passwords and TOTP codes never pass through `encoding/json`, which uses pooled buffers that are never wiped (see `writeMsg`).
  - Multi-part secrets and the lock-blob plaintext use hand-written length-prefixed encodings, in the `appendLP` / `encodePair` style, with strict parsers and fuzz seeds.
  - Every buffer that held a secret, item key or lock password is wiped with `secmem.Wipe`.
- **Argon2id (item lock):**
  - `t=4`, `m=256 MiB` (262144 KiB), `p=4`, 16-byte salt, 32-byte key (spec §6).
  - It never runs with `Server.mu` or `Vault.mu` held, and only one item-lock derivation runs at a time per agent.
- **Item lock AAD:** exactly `"coffer item lock v1" ‖ LP(vaultID) ‖ LP(itemID) ‖ u64be(lockVersion)`.
- **Limits (spec §10, §4):**
  - field names: 64 bytes;
  - values: 64 KiB, except `file`;
  - `file` values: 1 MiB each, 16 MiB per vault;
  - 128 fields per item;
  - lock blob: 2 MiB.
- **Prompts:** every prompt goes through `hw.SanitizePrompt(…, policy.Clean)`. Reasons are fixed short words of at most `hw.PromptReasonMax`. Requester-chosen text goes last, in the item text.
- **Anti-goals (spec §12; any of these fails the project):**
  - Any path where the unlocked vault, a grace window or an earlier approval releases a `locked` field.
  - Any copy of an item key or lock password outside the agent's memory, and any such copy kept beyond the one operation.
  - History that can be edited or truncated without the chain verification showing it.
  - Secret values or lock passwords in audit entries, logs, errors or command lines.
  - New third-party dependencies.

## Review Focus

1. **Items migrated from v1 must keep working with the old commands.**
   - A v1 `token` item answered `git credential` through `Fields["url"]` and `Fields["username"]`. The `api-token` template has neither field, so they become custom plain fields and git must still match them.
   - A v1 `ssh-key` kept its public key in `Fields["public"]`. It becomes `public-key` and must still be offered by the SSH agent.
   - `coffer get NAME` must still print the old secret, and `add --type token` (used by e2e `addToken`) must still work.
   - Covered by Task 2 `TestMigrateV1Fixture`, Task 7 `TestGitCredMigratedToken` and `TestSSHListsMigratedKey`, and Task 12 `TestMigratedV1VaultEndToEnd`.
2. **Two clients, or a script, guessing a lock password at the same time.**
   - Expected: each guess costs a gesture, one Argon2id runs at a time, and each failure is counted once.
   - The attempt inside the backoff window is refused before any prompt.
   - Covered by Task 6 `TestLockGuessesSerializedAndBackedOff`.
3. **The item is edited or deleted, or the vault is locked, while the lock-password derivation runs.**
   - Expected: nothing is released or written, and the answer is `ErrConflict` / `ErrLocked`.
   - Covered by Task 6 `TestLockedRevealConflictDuringKDF`.
4. **A file field right at the 1 MiB limit crosses the wire.**
   - Expected: 1 MiB works for put and reveal.
   - 1 MiB + 1, or two 1 MiB files in one put, are refused before the prompt with a clear message.
   - `list` stays small because it carries no file data.
   - Covered by Task 5 `TestFileFieldLineLimit`.
5. **History is asked for while the log is tampered, or a quarantined side log does not verify.**
   - Expected: an error or a gap marker, never entries shown as clean.
   - Covered by Task 9 `TestHistoryTamperedLogReported` and `TestHistoryQuarantinedNotVerifying`.

---

### Task 1: Type catalogue, field kinds and value validation

**Files:**
- Create: `internal/vault/catalogue.go`, `internal/vault/kinds.go`
- Modify: `internal/vault/model.go` (adds the new `ItemType` constants; the old exported `TypePassword`/`TypeNote`/`TypeToken` and `ItemType.valid()` stay untouched until Task 2)
- Test: `internal/vault/catalogue_test.go`, `internal/vault/kinds_test.go`

**Interfaces:**
- Produces:
```go
type FieldKind string // "text" "multiline" "url" "email" "password" "totp" "ssh-private-key" "ssh-public-key" "pem" "card-number" "expiry" "pin" "date" "file"
const (KindText FieldKind = "text"; KindMultiline = "multiline"; KindURL = "url"; KindEmail = "email"; KindPassword = "password"; KindTOTP = "totp"; KindSSHPrivateKey = "ssh-private-key"; KindSSHPublicKey = "ssh-public-key"; KindPEM = "pem"; KindCardNumber = "card-number"; KindExpiry = "expiry"; KindPIN = "pin"; KindDate = "date"; KindFile = "file")
type Level string
const (LevelPlain Level = "plain"; LevelSecret = "secret"; LevelLocked = "locked")
func (k FieldKind) Valid() bool
func (l Level) Valid() bool
func (l Level) Rank() int // plain 0 < secret 1 < locked 2
const (TypeLogin ItemType = "login"; TypeSSHKey = "ssh-key"; TypeAPIToken = "api-token"; TypeSecureNote = "secure-note"; TypeCard = "card"; TypeBankAccount = "bank-account"; TypeIdentity = "identity"; TypeTOTPSeed = "totp-seed"; TypeRecoveryCodes = "recovery-codes"; TypeCertificate = "certificate"; TypeDatabase = "database"; TypeWiFi = "wifi"; TypeSoftwareLicence = "software-licence"; TypeFile = "file"; TypeCustom = "custom")
const (FieldUsername = "username"; FieldPassword = "password"; FieldURL = "url"; FieldPrivateKey = "private-key"; FieldPublicKey = "public-key"; FieldComment = "comment"; FieldToken = "token"; FieldBody = "body")
type FieldTemplate struct{ Name string; Kind FieldKind; Level Level }
type TypeInfo struct{ Type ItemType; Main string; Fields []FieldTemplate } // Main: the field `get NAME` / Use / migration use
func Catalogue() []TypeInfo                  // deep copies, catalogue order as below
func TypeOf(t ItemType) (TypeInfo, bool)
func LegacyType(s string) (ItemType, bool)   // "password"→login, "note"→secure-note, "token"→api-token (v1 names; also CLI aliases)
func ValidFieldName(name string) error       // 1–64 bytes of [A-Za-z0-9 ._-], first byte alphanumeric, no trailing space
func ValidateValue(k FieldKind, v []byte, fileName string) error
const (MaxFieldName = 64; MaxFieldValue = 64 << 10; MaxFileValue = 1 << 20; MaxFields = 128; MaxLockBlob = 2 << 20; MaxVaultFiles = 16 << 20; MaxFileName = 255)
```
- The catalogue (spec §4; kebab-case names; Main marked *):

| Type | Fields (name kind level) |
|---|---|
| login | username text p; password* password s; url url p; totp totp s; notes multiline s |
| ssh-key | private-key* ssh-private-key s; public-key ssh-public-key p; passphrase password s; comment text p |
| api-token | token* password s; issuer text p; scopes text p; expires date p |
| secure-note | body* multiline s |
| card | cardholder text p; number* card-number s; expiry expiry s; cvv pin s; pin pin l |
| bank-account | bank text p; holder text p; iban* text s; swift text p; online-login text s; online-password password s |
| identity | full-name text p; document-type text p; document-number* text s; issued date p; expires date p; scan file s |
| totp-seed | issuer text p; account text p; seed* totp s |
| recovery-codes | service text p; codes* multiline s |
| certificate | subject text p; certificate pem p; private-key* pem s; passphrase password s |
| database | engine text p; host text p; port text p; database text p; username text p; password* password s; connection-string text s |
| wifi | ssid text p; security text p; password* password s |
| software-licence | product text p; licensee text p; key* text s |
| file | file* file s; description text p |
| custom | (none; Main "") |

- [ ] **Step 1: Write the failing tests.**
  - `TestCatalogueMatchesSpec`: table-driven over the table above, checking exact names, kinds, levels, order and Main.
  - `TestCatalogueReturnsCopies`: mutating the result does not change the next call.
  - `TestLegacyTypeAliases`: the three aliases; `"ssh-key"` → `TypeSSHKey`; `"bogus"` → false.
  - `TestValidFieldName`:
    - accepted: `"username"`, `"Security Q 1"`, `"a.b_c-d"`, and 64 bytes;
    - refused: `""`, 65 bytes, `" x"`, `"x "`, `"a:b"`, `"a,b"`, `"a=b"`, `"a\nb"`.
  - `TestValidateValue`. Empty values are refused for every kind.

    | Kind | Accepted | Refused |
    |---|---|---|
    | text | one line | a value containing `\n` |
    | url | `https://h.example/p` | `h.example` |
    | email | `a@b.example` | `A <a@b.example>` |
    | card-number | `4111 1111 1111 1111` (Luhn ok) | `4111111111111112` |
    | expiry | `12/25` | `13/25`, `1/25` |
    | date | `2026-02-28` | `2026-02-30` |
    | pin | `0042` | `12a` |
    | ssh-public-key | a valid `ssh-ed25519 …` line | `ssh-ed25519 garbage` |
    | ssh-private-key | a PEM block whose type ends in `PRIVATE KEY` | — |
    | pem | — | a value with no PEM block |
    | file | — | a value with fileName `""`, `"a/b"` or `"a\\b"` |
    | totp | one line (tightened in Task 8) | — |

  - `TestValueLimits`: a text value of 64 KiB is ok and 64 KiB+1 is refused; a file of 1 MiB is ok and 1 MiB+1 is refused.
- [ ] **Step 2:** `go test ./internal/vault/ -run 'Catalogue|LegacyType|ValidFieldName|ValidateValue|ValueLimits'` → FAIL (undefined).
- [ ] **Step 3: Implement** in `catalogue.go` and `kinds.go`.
  - `ssh-public-key` uses `ssh.ParseAuthorizedKey` (vendored `x/crypto/ssh`), `email` uses `net/mail.ParseAddress` (the parsed address must equal the input), `url` uses `net/url.Parse` with scheme and host required, and `date` uses `time.Parse("2006-01-02")`.
  - `pin` is 1–16 ASCII digits.
  - `card-number` takes 12–19 digits after removing spaces and `-`, then Luhn.
  - Add constants only. Task 2 renames the old ones and removes them.
- [ ] **Step 4:** Run the same command → PASS.
- [ ] **Step 5:** Commit `feat(vault): item type catalogue and field kinds`.

### Task 2: Body v2 with typed plain/secret fields, and v1 migration

**Files:**
- Create:
  - `internal/vault/fields.go` (field seals);
  - `internal/vault/migrate.go` (v1 records and `migrateV1`);
  - `internal/vault/v1fixture_test.go` (temporary: deleted in Step 1);
  - `internal/vault/testdata/v1/{vault.coffer,counter2.json,README.md}`.
- Modify:
  - `internal/vault/{model.go,format.go,vault.go,backup.go}`;
  - callers that must keep compiling and behaving: `internal/agent/{protocol.go,ops.go,mutate.go,server.go,ssh.go}`, `internal/sshagent/sshagent.go` and `internal/cli/{items.go,secrets.go,gitcred.go}`;
  - the tests that build `vault.Item` in `internal/{vault,agent,backup,transfer,policy,sshagent,cli}`.
- Test: `internal/vault/items2_test.go`, `internal/vault/migrate_test.go`, and the existing `vault_test.go` (`sampleItems` becomes typed).

**Decision (callers):** this task keeps the **old wire format** through a compat view, and Task 5 removes it.
- `ItemMeta.Fields` stays a `map[string]string` holding the plain text fields.
- The `get` op reveals the type's Main field.
- `put` maps `PutArgs.Fields` to plain `text` fields and `Request.Secret` to the Main field (template kind; `KindText`/`LevelSecret` for `custom`).
- `putSSHKey` sends `public-key`. `sshagent` reads `it.Plain(vault.FieldPublicKey)`.
- gitcred matches `login` and `api-token` items.

**Interfaces:**
- Consumes: Task 1's catalogue, `ValidateValue` and the limits.
- Produces:
```go
type Field struct {
    Name     string
    Kind     FieldKind
    Level    Level
    Value    []byte // plain fields only; nil for secret and locked fields in every Item the vault returns
    FileName string // KindFile only
    From     string // Put input only: the existing field whose value this one keeps ("" = same Name)
}
type LockInfo struct{ Version uint64; KDF LockKDF } // filled from Task 3 on; nil = no lock
type LockKDF struct{ Memory uint32 `json:"memory"`; Time uint32 `json:"time"`; Threads uint8 `json:"threads"` } // Memory in KiB
func DefaultLockKDF() LockKDF // {Memory: 262144, Time: 4, Threads: 4}
// lockJSON{KDF LockKDF "kdf", Salt []byte "salt", Version uint64 "version", Blob []byte "blob"} and its validation
// (memory 8 MiB–1 GiB, time 1–8, threads 1–16 as for the header KDF; salt 16 bytes; version ≥ 1; blob ≤ MaxLockBlob;
// lock present ⇔ at least one locked field) are defined here; Task 3 adds the crypto.
// Old TypePassword/TypeNote/TypeToken become unexported v1 names (typeV1Password, typeV1Note, typeV1Token) used only by migrate.go.
type Item struct {
    ID, Name string; Type ItemType; Tags []string
    Fields []Field // ordered
    Lock   *LockInfo
    Policy Policy; Version uint64; Created, Updated time.Time
}
func (it Item) Field(name string) (Field, bool)
func (it Item) Plain(name string) string        // value of a plain non-file field, else ""
func (it Item) BelowTemplate(name string) bool  // the field's level ranks below its template default
func (v *Vault) Put(it Item, values map[string][]byte) error // values: new values by field name (any level); caller keeps ownership
func (v *Vault) RevealField(id, field string) ([]byte, error) // plain or secret; locked → ErrFieldLocked; caller wipes
func (v *Vault) ItemsMigrated() bool // opened from a v1 body this session
var ErrFieldLocked = errors.New("vault: the field is locked (item lock password needed)")
var ErrNoField = errors.New("vault: the item has no such field")
const BodyVersion = 2
```
- **Body JSON:**
  - `body` gains `Version int \`json:"body_version"\``.
  - On decrypt, the version is peeked with a lenient `json.Unmarshal` into `struct{ Version int \`json:"body_version"\` }`: 0 (absent) means v1 (decoded strictly into the unchanged v1 structs in `migrate.go`), 2 means v2, anything else is `ErrFormat("unsupported body version")`.
  - The header is unchanged.
- **v2 records:**
  - `fieldJSON{Name, Kind, Level, Value []byte "value,omitempty", Sealed []byte "sealed,omitempty", FileName "file_name,omitempty"}`.
  - `itemJSON{ID, Name, Type, Tags, Fields []fieldJSON, Lock *lockJSON "lock,omitempty", Policy, Version, Created, Updated}`.
- **Field seal:**
  - key = `sym.Derive(vdk, "coffer field v1", []byte(itemID))`;
  - AAD = `"coffer field v1" ‖ LP(vaultID) ‖ LP(itemID) ‖ u64be(item version) ‖ LP(type) ‖ LP(name) ‖ LP(kind) ‖ LP(fileName)`.
  - Every Put re-seals every secret field at the new version, as it does today. Rekey re-seals them under the new VDK.
- **Put rules:**
  - `it.Fields` is the complete ordered list, and fields not listed are removed. A field's value is `values[Name]`, else (on update) the current value of `From`-or-`Name`, else the error `field %q has no value`.
  - A `values` key naming an unlisted field is an error.
  - New and changed values go through `ValidateValue`.
  - Stored values are never re-validated on open, so old data migrates byte for byte.
  - Level changes between plain and secret re-store the value.
  - `LevelLocked` is refused in this task (`vault: locked fields need an item lock`).
  - Limits are enforced: 128 fields, names via `ValidFieldName`, unique names, and vault file total ≤ `MaxVaultFiles`.
  - The vault file total is the sum of plain and secret file values, plus the blob length of every item that has a locked `file` field (Task 3).
- **Migration (spec §4, §13):** runs in `decryptBody`, so Open, Restore, `CheckBackup` and transfer all migrate.
  - The item keeps its `ID`, `Name`, `Tags`, `Created`, `Updated`, `Version` and `Policy`. History is keyed by ID.
  - Each v1 seal is opened with the legacy `itemAAD` and `"coffer item v1"`, then re-sealed as a v2 field.
  - Then `v.itemsMigrated, v.dirty, v.structural = true, true, true`. These flags are separate from Plan 1's `migrated` and `needMigrate`, so the first Save is a structural checkpoint.
  - Mapping:
    - `password` → `login`: the secret becomes `password`; `username` and `url` map to the template fields.
    - `ssh-key` → `ssh-key`: the secret becomes `private-key`; `public` → `public-key`; `comment` → `comment`.
    - `note` → `secure-note`: the secret becomes `body`.
    - `token` → `api-token`: the secret becomes `token`.
  - Every other key becomes a custom plain field: `multiline` if the value has `\n`, else `text`.
    - Bytes not allowed in a name become `_`, and names are cut to 64 bytes.
    - A clash gets the suffix `-2`, `-3` and so on.
  - Empty values are dropped.

- [ ] **Step 1: Generate the v1 fixture with the current code, before changing anything.**
  - Write `TestWriteV1Fixture` (skipped unless `COFFER_WRITE_V1_FIXTURE=1`). It creates a passphrase-only vault (`soft.NewNone()`, passphrase `"v1 fixture passphrase"`, minimum KDF from `TestMain`) in a temp dir and puts four items:
    - `web`: type password, Fields `username=alice`, `url=https://git.example.test/org`, `API key:=x`, secret `fixture password`;
    - `deploy`: type ssh-key, a fixed test ed25519 PEM and its `public` line hard-coded in the test, policy grace 5;
    - `memo`: type note;
    - `tok`: type token, Fields `url=https://ci.example.test`, `username=bot`.
  - It saves the vault and copies `vault.coffer` and `counter2.json` to `testdata/v1/`.
  - Run `COFFER_WRITE_V1_FIXTURE=1 go test ./internal/vault/ -run TestWriteV1Fixture`.
  - Write `README.md`: the passphrase, the item list, and how the fixture was made (the generator at the parent commit of this task).
  - Then **delete `v1fixture_test.go`**. It uses the v1 `Item` and the one-argument `Put`, which this task removes, and the fixture bytes are what count.
- [ ] **Step 2: Write the failing tests.**
  - `TestMigrateV1Fixture`:
    - Copy `testdata/v1` to a temp dir and Open it with `soft.NewNone()`, the fixture passphrase and `soft.NewCounter(dir)`. `ItemsMigrated()` is true.
    - `web` is `login` with `[username p alice, password s, url p, API key_ p x]`, and `RevealField(web,"password")` is `fixture password`.
    - `deploy`'s `Plain("public-key")` is the fixture line, `private-key` is secret, and the grace-5 policy is kept.
    - `tok` is `api-token` with `token` s and custom plain `url` and `username`. `memo` is `secure-note` with `body` s.
    - Save, then reopen: `ItemsMigrated()` is false and the counter moved by exactly 1.
  - `TestMigrateSanitizesFieldNames`: a v1 Fields key that clashes with a template name, or is 80 bytes long.
  - `TestPutTypedRoundTrip`: a login with plain `username` and secret `password`. `Items()` has `Value == nil` for `password`, and `RevealField` returns it.
  - `TestPutKeepsValuesAndRenames`:
    - an update without values keeps the secret;
    - `From` renames keep the value;
    - an unlisted field is removed;
    - a `values` key for an unlisted field is an error.
  - `TestLevelChangePlainSecret`: the internal record has `Value` and no `Sealed` for plain, and the reverse for secret.
  - `TestFieldSealBoundToName`: swapping two fields' `Sealed` in `v.items` makes `RevealField` fail with `ErrFormat`.
  - `TestPutLimits`: 129 fields; a 65-byte name; a duplicate name; 17 MiB of files across items.
  - `TestPutRejectsLockedLevel`.
  - `TestBodyVersionUnknownRefused`: `body_version` 3 gives `ErrFormat`.
  - `TestBodyValidateV2`: each of these gives `ErrFormat`:
    - plain with `Sealed`;
    - secret with `Value`;
    - a locked field without `Lock`;
    - a `Lock` with no locked field;
    - lock KDF memory below 8 MiB.
  - `TestMigrateKeepsIdentity`: ID, Created, Updated, Version and Policy are equal before and after.
  - Update `TestRekeyKeepsData`, `TestItemSwapImpossible` and `TestItemsDoesNotRevealSecrets` to typed items.
- [ ] **Step 3:** `go test ./internal/vault/` → FAIL.
- [ ] **Step 4: Implement** the model, format, seals, migration and vault API.
  - Then adapt the callers listed under Decision. `go test ./...` must pass with **unchanged CLI behaviour**: the existing `internal/cli` tests, apart from the mechanical `vault.Item` construction changes.
- [ ] **Step 5:** `go test ./... && go vet ./...` → PASS. Commit `feat(vault): typed items, per-field seals, body v2 and v1 migration`.

### Task 3: Item locks in the vault

**Files:**
- Create: `internal/vault/itemlock.go`
- Modify: `internal/vault/{model.go,format.go,vault.go}` (Put becomes PreparePut + ApplyChange)
- Test: `internal/vault/itemlock_test.go`

**Interfaces:**
- Consumes: Task 2's `Item`, `Field`, `Put`, `RevealField` and field seals.
- Produces:
```go
// LockKDF, DefaultLockKDF and lockJSON come from Task 2.
const (MinLockPasswordRunes = 12; MaxLockPassword = 1024)
var (
    ErrWrongLockPassword  = errors.New("vault: wrong item lock password")
    ErrLockPasswordNeeded = errors.New("vault: this change touches locked fields: the item lock password is needed")
    ErrItemChanged        = errors.New("vault: the item changed meanwhile")
)
func CheckLockPassword(newPass, oldPass []byte) error // ≥12 runes, ≤1024 bytes, oldPass != nil ⇒ differs (subtle.ConstantTimeCompare)
func TouchesLock(cur, fin Item, values map[string][]byte) bool
type Change struct{ /* the prepared item record; wiped buffers */ }
func (c *Change) Discard()
func (v *Vault) PreparePut(it Item, values map[string][]byte, lockPass, newLockPass []byte, kdf LockKDF) (*Change, error)
func (v *Vault) PrepareLockSet(id string, version uint64, fields []string, newPass []byte, kdf LockKDF) (*Change, error)
func (v *Vault) PrepareLockChange(id string, version uint64, oldPass, newPass []byte, kdf LockKDF) (*Change, error)
func (v *Vault) PrepareLockRemove(id string, version uint64, pass []byte) (*Change, error)
func (v *Vault) ApplyChange(c *Change) error // under v.mu: version unchanged else ErrItemChanged; seal secret fields; install; dirty+structural
func (v *Vault) RevealLocked(id string, version uint64, field string, pass []byte) ([]byte, error)
```
- `Put(it, values)` = `PreparePut(it, values, nil, nil, DefaultLockKDF())` + `ApplyChange`. It returns `ErrLockPasswordNeeded` when the change touches the lock.
- **Crypto:**
  - `itemKEK = argon2.IDKey(pass, salt, Time, Memory, Threads, 32)`, wiped after use.
  - Blob = `sym.Seal(itemKEK, plain, AAD)` with the AAD from Global Constraints.
  - No check value: a wrong password shows only as the GCM failure, which gives `ErrWrongLockPassword`.
- **Blob plaintext (hand-written):** `0x01 | u16 n | n × (LP16 name | LP16 kind | LP16 fileName | u32 len | value)`.
  - `decodeLockPlain` is strict: exact length, n ≤ 128, sizes within limits.
  - After decrypt, the blob's (name, kind) sequence must equal the item's locked descriptors in order. Otherwise `ErrFormat("item lock blob does not match its fields")`.
- **Versions and salt:**
  - lock-set gives `lockVersion` 1 and a new salt.
  - Every blob rewrite gives `lockVersion+1`.
  - Change also gets a new salt and the given `kdf`, so parameters can be raised.
  - Value edits keep the salt and parameters.
- **Ops:**
  - lock-set: the named fields must exist and not be locked, and the item has no lock yet (otherwise "use change").
  - Remove turns every locked field into secret and sets `Lock = nil`.
- **`TouchesLock`:** true when any of these holds:
  - the locked descriptor sequence changes (add, rename, remove, reorder, kind);
  - `values` names a locked field;
  - a level changes to or from locked;
  - the type changes on an item with a lock.
- **Prepare\* behaviour:**
  - They hold `v.mu` only to snapshot the record and the vault id.
  - Argon2id and blob crypto run without it.
  - A test hook `var lockDeriveHook func()` runs between snapshot and derive.
- **Rekey** never touches blobs. Backup, restore and transfer carry them byte for byte.

- [ ] **Step 1: Write the failing tests** (minimum `LockKDF{Memory: 8192, Time: 1, Threads: 1}` everywhere except the defaults test).
  - `TestDefaultLockKDF`: exactly `{Memory: 262144, Time: 4, Threads: 4}`.
  - `TestLockSetRevealRoundTrip`:
    - A card gets a lock on `pin`. `Items()` shows `LevelLocked` and `Value == nil`.
    - `RevealField(pin)` gives `ErrFieldLocked`.
    - `RevealLocked` with the right password returns the value; a wrong one gives `ErrWrongLockPassword`.
  - `TestLockedFieldAbsentFromBody`:
    - Use the distinctive pin value `"9731LOCKMARK"`.
    - Decode the body plaintext (a test seam on `encodeBody`) into the v2 records: the pin field has neither `Value` nor `Sealed`.
    - The raw plaintext contains neither the marker nor its base64 form.
  - `TestLockBlobBoundToItem`: a blob copied to another item does not open.
  - `TestLockBlobBoundToVersion`: a blob with its version field bumped does not open.
  - `TestLockDescriptorTamperDetected`: renaming, reordering or dropping a locked descriptor in `v.items` gives `ErrFormat`.
  - `TestLockChange`:
    - the old password then fails and the new one works;
    - the salt differs and the version is +1;
    - new == old is refused;
    - 11 runes are refused; 12 multi-byte runes are accepted.
  - `TestLockRemoveFallsBackToSecret`.
  - `TestPutTouchingLockNeedsPassword`:
    - a plain edit needs no password;
    - a locked value change, a rename, or a type change without a password gives `ErrLockPasswordNeeded`;
    - with the password it is applied and `lockVersion` is +1.
  - `TestNewItemWithLockedFieldNeedsNewLock`.
  - `TestPrepareDoesNotHoldVaultMutex`: `lockDeriveHook` calls `v.Items()` under a 2 s timeout.
  - `TestApplyChangeStale`: Prepare, then a Put bumps the version, then Apply gives `ErrItemChanged` and the item is unchanged.
  - `TestRekeyKeepsLockBlob`: the blob bytes are equal and still open.
  - `TestLockBlobSurvivesBackupRestore`.
  - `FuzzDecodeLockPlain`, with seeds: empty, truncated, n = 129, an oversized length.
- [ ] **Step 2:** `go test ./internal/vault/` → FAIL.
- [ ] **Step 3: Implement** `itemlock.go`. Move Put onto PreparePut / ApplyChange.
- [ ] **Step 4:** `go test ./... && go vet ./...` → PASS.
- [ ] **Step 5:** Commit `feat(vault): item locks (Argon2id per item, no escrow)`.

### Task 4: Audit entry format v2 (field, action, version)

**Files:**
- Modify: `internal/audit/audit.go`
- Test: `internal/audit/audit_test.go`

**Interfaces:**
- Produces (added to `Event` after `Key`, so v1 entries stay canonical):
```go
Field  string `json:"field,omitempty"`  // field name for reveal, copy and use; never a value
Action string `json:"action,omitempty"`
V      int    `json:"v,omitempty"`      // entry format; absent = 1
const EntryVersion = 2
var entryVersion = EntryVersion // test hook: 0 writes v1 entries
const (KindTOTP = "totp"; KindItemLock = "item-lock")
const (ActionReveal = "reveal"; ActionCopy = "copy"; ActionTOTP = "totp"; ActionSSHSign = "ssh-sign"; ActionGitCredential = "git-credential"; ActionExport = "export"; ActionLockSet = "lock-set"; ActionLockChange = "lock-change"; ActionLockRemove = "lock-remove"; ActionLockFailed = "lock-failed"; ActionPut = "put"; ActionDelete = "delete"; ActionTypeChange = "type-change"; ActionFieldProtectionChange = "field-protection-change")
```
- `write` sets `V = entryVersion` and caps `Field` and `Action` with `capField`.
- `scanEntries` refuses, with `tampered(...)`:
  - `V ∉ {0, 2}`: "unsupported entry version";
  - `V == 0` with `Field` or `Action` set: "v1 entry with v2 fields";
  - `V == 0` after a `V == 2` entry: "entry version downgrade".

- [ ] **Step 1: Write the failing tests.**
  - `TestV2EntriesWritten`: every appended entry has `v: 2`, and `Field`/`Action` round-trip.
  - `TestV1LogStillVerifies`: written with `entryVersion = 0`, then verified with the v2 reader.
  - `TestMixedV1ThenV2Verifies`.
  - `TestV1AfterV2Tampered`.
  - `TestUnknownVersionTampered`: the entry is rewritten with `v: 3` and a recomputed MAC, so the version check fires and not the MAC.
  - `TestV1EntryWithFieldTampered`.
  - `TestFieldActionCapped`.
- [ ] **Step 2:** `go test ./internal/audit/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./...` → PASS. The existing audit, agent and cli tests stay unchanged.
- [ ] **Step 5:** Commit `feat(audit): entry format v2 with field and action`.

### Task 5: Wire protocol v2 and typed agent ops (plain and secret fields)

**Files:**
- Create: `internal/agent/parts.go`, `internal/agent/fields.go` (`useField` and the field ops)
- Modify:
  - `internal/agent/{protocol.go,ops.go,mutate.go,server.go,ssh.go,client.go}`;
  - `internal/policy/policy.go` (reasons);
  - `internal/cli/{items.go,secrets.go,gitcred.go}`: `m.Fields[k]` → `m.Plain(k)`, with behaviour unchanged.
  - `run`'s `resolveEnvSpec` / `runCommand`: a plain field is read from `show`; a secret field is released through `RevealField` (prompted and audited); a missing field is an error. A locked field asks for the lock password from Task 10 on.
- Test: `internal/agent/parts_test.go`, `internal/agent/fields_test.go`, and the existing agent tests (`get` → `reveal-field`)

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
```go
// parts.go: several secrets in one Request.Secret / Response.Secret (never through encoding/json)
type Part struct{ Name string; Value []byte }
func encodeParts(ps []Part) []byte                     // u16 count | count × (u8 nameLen | name | u32 len | value)
func decodeParts(sec []byte) (map[string][]byte, bool) // strict; values alias sec; names 1..80 bytes, unique; count ≤ 300
const (partLock = "lock"; partNewLock = "new-lock"; partValuePrefix = "value.")

// protocol.go
const maxRequestSecret = vault.MaxFileValue + 64<<10       // 1,114,112: one maximum-size file field plus framing and small fields
const maxLine = (maxRequestSecret+2)/3*4 + 256<<10         // 1,747,628 bytes (base64 of maxRequestSecret + 256 KiB JSON/args)
const auditShowLine = 1 << 20                              // audit-show keeps its old 1 MiB answer bound (maxAuditShowBytes = auditShowLine/2)
type FieldMeta struct {
    Name, Kind, Level string
    Value         string `json:"value,omitempty"`      // plain non-file fields (list and show)
    FileName      string `json:"file_name,omitempty"`  // file fields; file bytes only through reveal-field (a 16 MiB item would exceed maxResponse)
    Size          int    `json:"size,omitempty"`       // plain and secret file fields: byte length
    BelowTemplate bool   `json:"below_template,omitempty"`
}
type ItemMeta struct { // replaces the compat view
    ID, Name, Type string; Tags []string
    Fields      []FieldMeta `json:"fields,omitempty"`
    Locked      bool        `json:"locked,omitempty"`
    LockVersion uint64      `json:"lock_version,omitempty"`
    Unavailable []string    `json:"unavailable,omitempty"` // filled in Task 7
    Policy string; GraceMinutes int; Version uint64; Created, Updated time.Time
}
func (m ItemMeta) Plain(name string) string
func (m ItemMeta) Field(name string) (FieldMeta, bool)
type FieldSpec struct{ Name, Kind, Level, From, FileName string }
type PutArgs struct { ID, Name, Type string; Tags []string; Policy string; GraceMinutes int; Fields []FieldSpec } // Fields nil: field list unchanged
type FieldInfo struct{ Item ItemMeta; Field FieldMeta } // Data of reveal-field / copy-field (FieldMeta without Value; the value is in Response.Secret)
type TypeMeta struct{ Type, Main string; Fields []FieldMeta } // Name, Kind, Level only
func (c *Client) Types() ([]TypeMeta, error)
func (c *Client) Put(p PutArgs, values map[string][]byte, lockPass, newLockPass []byte) (ItemMeta, error)
func (c *Client) RevealField(nameOrID, field string, lockPass []byte) ([]byte, FieldInfo, error) // field "" = Main
func (c *Client) CopyField(nameOrID, field string, lockPass []byte) ([]byte, FieldInfo, error)
func (c *Client) Get(nameOrID string) ([]byte, error) // RevealField(nameOrID, "", nil)

// fields.go
type fieldReq struct {
    nameOrID, field string
    kind, action    string     // audit Kind / Action (table below)
    keyFP           string     // ssh-sign
    use             policy.Use // Action/Reason/Detail; Graceable only for ssh-sign
    note            string
    lockPass        []byte     // Task 6
    purpose         string     // "" | "git-credential" (Task 7)
}
func (s *Server) useField(ctx context.Context, r policy.Requester, q fieldReq, check SecretCheck) (vault.Item, []byte, error)
```
- **Wire args:**
  - put: `fields` is the comma-joined ordered names, present iff `PutArgs.Fields != nil`. Each field has `field.<name>` = `<kind>:<level>[:<from>]`, and `filename.<name>` for file fields.
  - **All** field values travel as `value.<name>` parts in `Secret`, plain ones included. Plain values (≤ 64 KiB) exceed the 16 KiB arg bound.
  - reveal-field, copy-field and totp take `name`, `field` and `purpose`.
  - `maxArgs` 256 → 320.
- **Ops:**
  - `list`: `[]ItemMeta`, with no file bytes and no secret values.
    - Optional filter args (spec §8): `type`, `tag`, and `text`.
    - `text` is a case-insensitive substring match on the name, the tags and plain non-file values.
    - Client: `List(f ListFilter) ([]ItemMeta, error)` with `type ListFilter struct{ Type, Tag, Text string }`.
  - `show`: plain non-file values and every descriptor, with file names and sizes but no file bytes.
  - `types`, `reveal-field`, `copy-field`, `put`, `delete`.
  - The old `get` op is removed; `Client.Get` and `Server.Use` reveal the Main field.
- **Field release (`useField`):**
  - plain: answered under `s.mu` with no prompt and no audit, since plain is shown in lists. This also covers plain file bytes.
  - secret: the existing `use` flow (B-07 re-check, gate, then `RevealField`, then a keyed audit entry).
  - locked: `ErrBadRequest` until Task 6.
  - `Use` and `UseSSHKey` become wrappers.
- **Prompt reasons:**
  - reveal: "reveal field"; copy: "copy field"; ssh-key `private-key` reveal: "EXPORT private key".
  - `use.Detail` = `<field> of`.
- **Audit table (pinned; Tasks 6–8 add their rows):**

| Operation | Kind | Action | Field |
|---|---|---|---|
| reveal-field | reveal | reveal (an ssh-key `private-key`: export) | the field |
| copy-field | reveal | copy | the field |
| SSH signature | ssh-sign | ssh-sign | private-key |
| put | put | type-change if the type changed, else field-protection-change if any level changed, else put | the field, when exactly one level changed |
| delete | delete | delete | — |
| refusals | denied | the attempted action | the field |

- **Put validation before the prompt** (`validArgs` / `plan`), any failure giving `ErrBadRequest` with no prompt:
  - kinds and levels parse, and names pass `ValidFieldName`;
  - every `value.*` names a listed or existing field;
  - decoded `Secret` ≤ `maxRequestSecret`;
  - a file value ≤ `MaxFileValue`;
  - `ValidateValue` passes.

- [ ] **Step 1: Write the failing tests.**
  - `TestPartsRoundTrip`.
  - `FuzzDecodeParts`, with seeds: empty, a duplicate name, a truncated length, count 301.
  - `TestFileFieldLineLimit`:
    - a 1 MiB file put, then reveal-field, gives identical bytes;
    - 1 MiB+1, and a put with two 1 MiB parts, give `ErrBadRequest` with `countingPresence` at 0;
    - the `list` answer is under 4 KiB.
  - `TestPlainValue64KiBOverWire`.
  - `TestPlainFieldNoPromptNoAudit`.
  - `TestSecretFieldEveryRevealPrompts`: two reveals give 2 prompts and 2 `reveal` entries with `Field=password`, `Action=reveal`.
  - `TestCopyFieldAction`.
  - `TestSSHPrivateKeyRevealIsExport`.
  - `TestPutTypedItemAndLevelChange`: password secret→plain gives `Action field-protection-change, Field password`; a type change gives `type-change`.
  - `TestTypesOpMatchesCatalogue`.
  - `TestListFilter`: type, tag and text each narrow the list, and `text` never matches a secret value.
  - `TestUseRevealsMainField`.
  - `TestShowNoFileBytes`: an item with a 1 MiB plain file gives a `show` answer under 8 KiB, and reveal-field returns the bytes with no prompt.
  - cli `TestRunEnvSecretField`: `coffer run --env X=web:password` releases through reveal-field. A field that does not exist fails with `item has no field "…"`, never an empty value.
- [ ] **Step 2:** `go test ./internal/agent/` → FAIL.
- [ ] **Step 3:** Implement. Remove the Task 2 compat view, and update the CLI mechanically.
- [ ] **Step 4:** `go test ./... && go vet ./...` → PASS. The existing cli tests pass unchanged.
- [ ] **Step 5:** Commit `feat(agent): typed field ops, multi-part secrets, line limit for file fields`.

### Task 6: Locked fields in the agent: check order, backoff, item-lock ops

**Files:**
- Create: `internal/agent/itemlock.go`
- Modify: `internal/agent/{fields.go,mutate.go,server.go,protocol.go,client.go}`, `internal/policy/policy.go`
- Test: `internal/agent/itemlock_test.go`, `internal/policy/policy_test.go`

**Interfaces:**
- Consumes: Task 3's Prepare\*/ApplyChange/RevealLocked/CheckLockPassword/TouchesLock, Task 5's `useField`, and the parts.
- Produces:
```go
var (
    ErrLockPasswordRequired = errors.New("lock password required") // no prompt was shown
    ErrWrongLockPassword    = errors.New("wrong lock password")
    ErrItemLocked           = errors.New("item locked")            // detail code (": <why>"); used by Task 7
)
// All three are added to `codes`; ErrItemLocked is also added to `detailCodes`.
// fail() maps:
//   vault.ErrWrongLockPassword  → ErrWrongLockPassword
//   vault.ErrLockPasswordNeeded → ErrLockPasswordRequired
//   vault.ErrFieldLocked        → ErrLockPasswordRequired
//   vault.ErrItemChanged        → ErrConflict
//   vault.ErrNoField            → ErrNotFound with detail text "item has no field"
// Server
LockKDF   vault.LockKDF          // zero: vault.DefaultLockKDF()
lockFails map[string]*lockFail   // item id → {n int; next time.Time}; s.mu; reset in attach (an unlock with the passphrase)
lockKDFMu sync.Mutex             // one item-lock derivation at a time. Lock order: lockKDFMu before s.mu; never acquire lockKDFMu while holding s.mu; s.mu is held only briefly inside it, never across the derivation
lockNow   func() time.Time       // tests; nil = wall clock
lockDeriveHook func()            // tests: runs while a derivation is under way
func lockBackoff(n int) time.Duration       // 1s << (n-1), at most 15 min
func (s *Server) lockGateLocked(id string) error // ErrLockedOut + detail: "wait Ns" or "blocked after 10 failed lock passwords; lock and unlock the vault to reset"
func (s *Server) lockResultLocked(id string, ok bool) // success resets; failure n++ (n ≥ 10: blocked)
func (c *Client) ItemLockSet(nameOrID string, fields []string, newPass []byte) error
func (c *Client) ItemLockChange(nameOrID string, oldPass, newPass []byte) error
func (c *Client) ItemLockRemove(nameOrID string, pass []byte) error
// policy
type Use struct{ …; Locked bool } // never graced: graceWindow returns 0 and no grant is recorded
```
- **Locked release order (spec §5 Q5):**
  1. **Under `s.mu`.**
     - No `lock` part: `ErrLockPasswordRequired`, with no prompt and no audit.
     - `lockGateLocked` refuses: a rate-limited unkeyed `denied` entry with `ItemID`, `Field`, `Action` and Decision `lock-backoff` / `lock-blocked`.
  2. **`gate.Authorize`** with `Use{Locked: true, Graceable: false}`. Reasons are prefixed `"LOCKED "`.
  3. **Under `s.mu`:** epoch and version re-check (B-07), then keyed entry A: the action's Kind/Action/Field, Decision `presence-approved`, Method `<method>; lock password next`.
  4. **Under `lockKDFMu`:** re-check `lockGateLocked` under `s.mu` briefly, then call `RevealLocked` without `s.mu`.
  5. **Under `s.mu`:** re-check the epoch; a lock meanwhile means wipe and `ErrLocked`.
     - `ErrItemChanged` → `ErrConflict`.
     - Wrong password → `lockResultLocked(false)` and entry B: Kind `denied`, Action `lock-failed`, Decision `wrong-lock-password`, then `ErrWrongLockPassword`.
     - Success → reset, entry B: Decision `allow`, Method `lock password ok`.
- **Mutations:**
  - **Lock-touching puts** (`TouchesLock`), **item-lock-change** and **item-lock-remove**:
    - `mutate` checks `lockGateLocked` in `plan`, and a missing `lock` part gives `ErrLockPasswordRequired`, both before the prompt;
    - Confirm, then (`s.mu`) re-check and entry A (Kind `put` / `item-lock`, Decision `presence-approved`);
    - then (`lockKDFMu`, no `s.mu`) `Prepare*`;
    - then (`s.mu`) epoch re-check, `ApplyChange`, and entry B through `appendKeyed`, which saves;
    - a wrong password follows the release path's failure handling.
  - **item-lock-set** (`fields` arg, `new-lock` part) is a single-entry mutation: Confirm, then Prepare, then Apply. It is recorded as Kind `item-lock`, Action `lock-set`.
  - **A new item put with locked template fields and `new-lock`** writes the put entry and then an `item-lock`/`lock-set` entry.
- **`validArgs`:** `CheckLockPassword(new-lock, lock)` runs before any prompt. Its error text is fixed and never echoes the password.
- **Audit rows added:**
  - entry A: as in step 3;
  - lock-failed: as in step 5;
  - `item-lock` / `lock-set` / `lock-change` / `lock-remove`.

- [ ] **Step 1: Write the failing tests** (`Server.LockKDF = vault.LockKDF{Memory: 8192, Time: 1, Threads: 1}`).
  - `TestLockedRevealOrderPresenceThenPassword`:
    - denied presence → 0 derivations (hook counter) and `denied`;
    - approve with the wrong password → entries `[reveal presence-approved, denied lock-failed]`, in that order;
    - approve with the right password → `[presence-approved, allow]`.
  - `TestLockPasswordRequiredBeforePrompt`.
  - `TestLockedFieldEveryUsePrompts`: two successful reveals give 2 prompts and 2 derivations.
  - `TestLockBackoff` (injected `lockNow`):
    - after 1, 2 and 3 failures, an attempt inside 1 s, 2 s and 4 s gives `ErrLockedOut` with 0 extra prompts;
    - after 10 failures it is still refused 16 min later;
    - lock and unlock clears it;
    - a success resets the count.
  - `TestLockGuessesSerializedAndBackedOff`: two concurrent wrong attempts give at most 1 derivation at a time (hook), `n == 2`, and a third attempt at once gives `ErrLockedOut`.
  - `TestLockedRevealConflictDuringKDF`:
    - `lockDeriveHook` makes another client edit the item: `ErrConflict`, no value, no allow entry;
    - a variant locks the vault: `ErrLocked`.
  - `TestItemLockOps`: set, change (the old password fails afterwards) and remove, with their audit entries. A wrong old password counts as a failure.
  - `TestPutTouchingLockedFieldNeedsPassword`.
  - `TestNewLockPasswordRulesBeforePrompt`.
  - `TestNoSecretsInAuditOrErrors`: after the above, `audit.log` bytes and every `Response.Err` contain no lock password and no field value.
  - policy `TestLockedUseNeverGraced`: a live grant for (item, exe, sign, dest) exists; `Use{Locked: true}` still prompts and records no grant.
- [ ] **Step 2:** `go test ./internal/agent/ ./internal/policy/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./... && go vet ./...` → PASS.
- [ ] **Step 5:** Commit `feat(agent): locked fields: presence then lock password, backoff, item-lock ops`.

### Task 7: SSH and git refuse locked items; status and show say why

**Files:**
- Modify:
  - `internal/sshagent/sshagent.go`;
  - `internal/agent/{ssh.go,fields.go,ops.go,protocol.go,client.go}`;
  - `internal/vault/catalogue.go` (`SSHUsable`);
  - `internal/cli/{gitcred.go,admin.go,items.go}` (status and show lines).
- Test: `internal/sshagent/sshagent_test.go`, `internal/agent/ssh_test.go`, `internal/cli/gitcred_test.go`

**Interfaces:**
- Produces:
```go
// sshagent.Backend (signature change; "" when no item matched)
SSHRefused(r policy.Requester, itemID, fingerprint, reason string)
const RefusedItemLocked = "item-locked"
// vault
func SSHUsable(it Item) (ok bool, why string) // ssh-key, public-key plain, private-key secret; why e.g. "private key is locked"
// agent
func gitField(it vault.Item) (field string, ok bool, why string) // login → password, api-token → token; why "password is locked"
type Status struct{ …; SSHUnavailable, GitUnavailable []string } // "name: why" (at most 20 each), unlocked only
func (c *Client) RevealForGit(nameOrID string) ([]byte, error) // reveal-field, purpose=git-credential, Main/gitField
```
- **SSH:**
  - `sshAgent.List` offers only `SSHUsable` items.
  - A `Sign` whose public key matches an unusable item calls `SSHRefused(r, it.ID, fp, RefusedItemLocked)`. That gives a rate-limited `denied` entry with `ItemID`, `Field=private-key`, `Action=ssh-sign` and Decision `item-locked`.
  - `UseSSHKey` also refuses a locked `private-key` with `ErrItemLocked`, as a backstop.
- **Git:** `purpose=git-credential` on a locked field gives an unprompted refusal: `ItemID`, `Action git-credential`, Decision `item-locked`, and `ErrItemLocked: the password is locked with an item lock; git cannot be given it`.
  - A `lock` part together with this purpose is `ErrBadRequest`.
  - An allowed release is audited with `Action git-credential`.
- **CLI gitcred:**
  - Matches `login` and `api-token` items through `m.Plain("url")` and `m.Plain("username")`, so migrated tokens match through their custom fields.
  - On `ErrItemLocked` it prints the reason to stderr, answers nothing and exits 0, so git falls back to its next helper.
- **show:** `ItemMeta.Unavailable` holds `"ssh: private key is locked"` / `"git: password is locked"`. `coffer status` prints the two lists.

- [ ] **Step 1: Write the failing tests.**
  - `TestListSkipsLockedKey`.
  - `TestSignLockedKeyRefusedAndAudited`: the entry has `ItemID` and Decision `item-locked`, with 0 prompts.
  - `TestSSHListsMigratedKey`: an item shaped like the migrated `deploy`.
  - `TestGitLockedPasswordRefused` (agent).
  - `TestGitCredMigratedToken` (cli): an `api-token` with custom `url` and `username` is answered.
  - `TestGitCredLockedAnswersNothing` (cli).
  - `TestStatusAndShowSayUnavailable`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./...` → PASS.
- [ ] **Step 5:** Commit `feat: SSH and git refuse locked items, with audit and status`.

### Task 8: TOTP

**Files:**
- Create: `internal/totp/totp.go`
- Modify: `internal/vault/kinds.go` (KindTOTP), `internal/agent/{fields.go,ops.go,protocol.go,client.go,server.go}`
- Test: `internal/totp/totp_test.go`, `internal/agent/totp_test.go`, `internal/vault/kinds_test.go`

**Interfaces:**
- Produces:
```go
package totp
type Key struct{ Secret []byte; Algorithm string /* "SHA1" "SHA256" "SHA512" */; Digits int; Period time.Duration }
func Parse(b []byte) (*Key, error)                      // otpauth://totp/…?secret=&algorithm=&digits=&period= or bare base32
func (k *Key) Code(t time.Time) (code string, left time.Duration)
func (k *Key) Wipe()
// agent
type TOTPInfo struct{ SecondsLeft, Digits, Period int }
func (c *Client) TOTP(nameOrID, field string, lockPass []byte) (code []byte, info TOTPInfo, err error) // field "" = first totp field
Server.totpNow func() time.Time // tests; nil = wall clock
```
- **Parse rules (spec §13, RFC 6238 and Key Uri Format):**
  - Base32 is case-insensitive, with spaces and `-` ignored and padding optional.
  - The secret is 10–128 bytes.
  - `digits` is 6 or 8; `period` is 1–300 s with default 30; `algorithm` defaults to SHA1.
  - `otpauth://hotp` and unknown algorithms are refused. Other parameters (issuer, image) are ignored.
- `ValidateValue(KindTOTP)` calls `totp.Parse`.
- **The `totp` op:** the seed is revealed, as secret or locked, through `useField` with a check, and never leaves the agent.
  - `Response.Secret` = the code, and Data = `TOTPInfo`.
  - Audit: Kind `totp`, Action `totp`, with the Field.
  - The prompt reason is "show TOTP code".

- [ ] **Step 1: Write the failing tests.**
  - `TestRFC6238Vectors` (RFC 6238 Appendix B, 8 digits).
    - Seeds: ASCII `"12345678901234567890"` (SHA1), its 32-byte extension `"12345678901234567890123456789012"` (SHA256), and its 64-byte extension (SHA512).

      | T | SHA1 | SHA256 | SHA512 |
      |---|---|---|---|
      | 59 | 94287082 | 46119246 | 90693936 |
      | 1111111109 | 07081804 | 68084774 | 25091201 |
      | 1111111111 | 14050471 | 67062674 | 99943326 |
      | 1234567890 | 89005924 | 91819424 | 93441116 |
      | 2000000000 | 69279037 | 90698825 | 38618901 |
      | 20000000000 | 65353130 | 77737706 | 47863826 |

    - Check these against the RFC text before committing.
  - `TestParseOtpauthURI`.
  - `TestParseLenientBase32` (`"jbsw y3dp ehpk 3pxp"`, lower case, no padding).
  - `TestParseRejects`: hotp; digits 7; period 0; a 9-byte secret; bad base32.
  - `TestCodeSecondsLeft`: T = 59, period 30 → 1 s left.
  - `TestTOTPOpSeedNeverLeaves`: `Response.Secret` has 6 digits, and the audit has Kind `totp`.
    - The raw response line and `audit.log` contain none of: the seed in base32 (as stored), the decoded seed bytes in base64, or the code.
  - `TestTOTPLockedNeedsPassword`.
  - `TestPutRejectsBadTOTPSeed`.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implement with `crypto/hmac` and `crypto/sha1`/`sha256`/`sha512`.
- [ ] **Step 4:** `go test ./...` → PASS.
- [ ] **Step 5:** Commit `feat: TOTP codes without revealing the seed`.

### Task 9: Per-item history with gap markers

**Files:**
- Create: `internal/audit/history.go`
- Modify: `internal/audit/audit.go` (a verification pass that collects entries), `internal/agent/{ops.go,protocol.go,client.go}`
- Test: `internal/audit/history_test.go`, `internal/agent/history_test.go`

**Interfaces:**
- Produces:
```go
package audit
type Record struct {
    Source string    `json:"source"`         // "audit.log" or a side log's file name
    Gap    string    `json:"gap,omitempty"`  // set: a gap marker (why history is missing here); Event nil
    Time   time.Time `json:"time"`
    Event  *Event    `json:"event,omitempty"`
}
type History struct{ ItemID string `json:"item_id"`; Records []Record `json:"records"`; Truncated bool `json:"truncated,omitempty"` }
func ItemHistory(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string, since time.Time, limit int) (History, error)
func SideLogs(path string) ([]string, error) // <base>.tampered-*, <base>.before-restore-*, <base>.previous-* in path's directory, sorted
// agent
func (c *Client) ItemHistory(nameOrID string, since time.Time, limit int) (audit.History, error)
```
- **Current log:** verified in full against the head first. Any failure returns the `ErrTampered` error and no records. Entries are collected only from a fully verified pass.
- **Side logs:** classified with `KeyedBy(p, keys)`. Another vault's log is skipped silently.
  - The `.tampered-*` file named by the current log's `log-rebased` entry is verified against the old head that entry records (Decision = seq, Method = hex MAC).
  - Other side logs of this vault are verified chain and MAC only (head 0).
  - Side logs predate later rekeys, so the end-key rule of `verifyFile` does not fit them.
    - `verifyFile` gains an internal option `anyEndKey`: the last key index may be any index, and rotations still advance and are checked.
    - Side logs are verified with it.
  - A side log that fails gives one gap Record: `"<name>: does not verify (<reason>); its entries are not shown"`.
  - If the named quarantined file is missing: `"earlier history was in <name>, which is not here"`.
- **Gap markers** (per log, from entry 1, and entry 2 for rebases):

| Start of the log | Gap marker |
|---|---|
| `restore` | "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from" |
| `enroll-complete` | "vault adopted from another machine (device transfer); earlier history is in that machine's log, not reachable from here" |
| `log-quarantined` / `log-rebased` | "log quarantined at <T>; earlier history is in <name>" |
| `enroll` | none: the vault was created here |
| any other kind | "history before <T> is not in this log" |

- **Filtering and order:**
  - Match `e.ItemID == itemID`, so a renamed item keeps its history.
  - `since` filters on Time.
  - `limit` (default 100, at most 1000) keeps the newest events and sets `Truncated`. Gap markers are always kept.
  - Side logs come first, ordered by first-entry time, then the current log, each in chain order.
- **The `item-history` op:** runs under `withVault`, with no presence and not audited, like `audit-show`.
  - Args: `name` (name or id; a 32-hex id of a deleted item is accepted), `since` (RFC3339) and `limit`.
  - A tampered log gives `ErrAuditTampered: <detail>`.

- [ ] **Step 1: Write the failing tests.**
  - `TestHistoryFiltersByItemID`: a rename keeps one history.
  - `TestHistoryDeletedItemByID`.
  - `TestHistoryTamperedLogReported`: a flipped byte gives `ErrTampered` and no records.
  - `TestHistoryQuarantinedIncludedAndLabelled`: the agent quarantine flow, as in `TestTamperedLogQuarantinedOnUnlock`, gives a gap marker. Entries come from the quarantined file only if it verifies against the old head; otherwise a "does not verify" marker.
  - `TestHistoryQuarantinedNotVerifying`.
  - `TestHistoryQuarantinedBeforeRekey`: a side log written before two rekeys still verifies and is shown.
  - `TestHistoryGapAfterRestoreGenesis`.
  - `TestHistoryGapAfterEnrollComplete`.
  - `TestHistoryOtherVaultSideLogSkipped`.
  - `TestHistorySinceLimit`.
  - `TestHistoryCoversActions`: reveal, copy, totp, ssh-sign, git-credential, export, lock-set, lock-change, lock-remove, lock-failed, put, type-change, field-protection-change and delete all appear with `Action` set. The history JSON contains no field values.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./...` → PASS.
- [ ] **Step 5:** Commit `feat: per-item history from the verified audit chain, with gap markers`.

### Task 10: CLI

**Files:**
- Create: `internal/cli/typed.go` (field flags, template prompts), `internal/cli/itemlock.go`, `internal/cli/history.go`
- Modify:
  - `internal/cli/{cli.go,items.go,secrets.go,prompt.go,admin.go}`;
  - `internal/cli/cli.go` gains `Env.LockKDF vault.LockKDF`, which `admin.go` passes to `agent.Server`;
  - `cmd/coffer/{main.go,testhooks.go}`: `COFFER_TEST_LOCK_KDF=min` sets `vault.LockKDF{Memory: 8192, Time: 1, Threads: 1}`, testhooks builds only.
- Test: `internal/cli/typed_test.go`, `internal/cli/itemlock_test.go`, `internal/cli/history_test.go` (using `newHarnessOpt` with `Server.LockKDF` set to the minimum)

**Interfaces:**
- Consumes: the Client methods from Tasks 5–9.
- **Commands** (exact usage strings in `commands`):

| Command | Usage |
|---|---|
| `add` | `<name> --type T [--field f=v]... [--file f=PATH]... [--level f=plain\|secret\|locked]... [--custom f:kind[:level]]... [--stdin] [--no-lock] [--tag t]... [--grace N]` |
| `edit` | `<name> [--name N] [--type T] [--field f=v]... [--file f=PATH]... [--set f]... [--level f=L]... [--custom f:kind[:level]]... [--rm-field f]... [--rename-field old=new]... [--tag t]... [--grace N\|--confirm] [--secret\|--stdin]` |
| `get` | `<name> [--field f] [--reveal\|--copy [--no-clear]]` |
| `copy` | `<name> [--field f] [--no-clear]` |
| `totp` | `<name> [--field f]` |
| `item-lock` | `<name> [--fields f,g] \| --change \| --remove` |
| `history` | `<name>\|<id> [--since RFC3339\|duration] [--limit N]` |
| `types` | |

- **Field values:**
  - `--type` accepts `vault.LegacyType` aliases.
  - `add` prompts, in template order, for each template field and `--custom` field not given by a flag: plain ones with `ReadLine` (empty skips), secret and locked ones with `ReadSecret` (empty skips).
    - Prompts go through `e.ReadSecret` / `e.ReadLine`, which in testhooks builds read piped lines.
  - With `--stdin`, only the Main field is read (all of stdin), and other fields come only from `--field` / `--file`.
  - On a release build with stdin not a terminal and no `--stdin`, the prompts fail as `ReadSecret` does today.
  - Secret values never come from flags: `--field` only sets plain fields, and is refused for others with the error "use the prompt, --stdin or --set".
  - A put whose parts exceed the agent's bound is refused before sending: "add large files one per edit (`coffer edit NAME --file F=PATH`)".
- **Lock prompts:**
  - New lock password: asked twice, at least 12 runes, with the line "Use a password different from the vault passphrase.".
  - Then it must be confirmed by typing exactly `I understand` in answer to "A forgotten lock password means these fields are lost for good. Type I understand to continue: ".
  - `item-lock` (set) always asks for it, as does `--level f=locked` on an item without a lock.
  - `add` asks for it when the template has locked fields with values, unless `--no-lock` is given. With `--no-lock` those fields are stored secret, and `show` notes "below its template level (locked)".
  - When a descriptor (from `Show`) is locked, the CLI asks "Lock password for <item>: " and wipes the answer after the one request.
- **Output:**
  - `show` lists `name (level): value | (secret) | (locked)` and the `Unavailable` lines.
  - `ls` gains a `LOCK` column.
  - `totp` prints `<code> (<n> s left)` on a terminal and the code alone otherwise.
  - `history` prints a table `TIME SOURCE KIND ACTION FIELD REQUESTER DECISION`, with gap rows `---- gap: <text>`.
  - `types` prints each type with its fields' kind and level.
- **Errors:**
  - `ErrWrongLockPassword` → "wrong lock password", `ExitDenied`.
  - `ErrItemLocked` → its detail, `ExitDenied`.
  - `ErrLockedOut` keeps `ExitLockedOut`.
- `get NAME` and `copy NAME` with no `--field` use the Main field, as today.

- [ ] **Step 1: Write the failing tests.**
  - `TestAddLoginPrompts`.
  - `TestAddLegacyTypeAlias`: `--type token` gives `api-token`.
  - `TestAddCardLockNeedsIUnderstand`: a wrong phrase aborts with nothing stored.
  - `TestAddCardNoLockShowsBelowTemplate`.
  - `TestFieldFlagRefusesSecretField`.
  - `TestGetLockedFieldAsksPassword`.
  - `TestGetSecretFieldRefusedOnTTY`.
  - `TestGetCopyField`.
  - `TestItemLockSetChangeRemove`.
  - `TestTOTPCommandOutput`.
  - `TestHistoryOutputShowsGaps`.
  - `TestTypesOutput`.
  - `TestShowUnavailable`.
  - `TestEditTwoLargeFilesRefused`.
  - `TestWrongLockPasswordExitCode`.
  - The existing `TestAddGetToken`, `TestEditAndRm`, `TestSSHKeys` and `TestGitCredentialGet` pass unchanged.
- [ ] **Step 2:** FAIL.
- [ ] **Step 3:** Implement. Move `cmdCopy`'s clipboard part into `copyToClipboard(e *Env, secret []byte, noClear bool) error`, shared with `get --copy`.
- [ ] **Step 4:** `go test ./... && go vet ./...` → PASS.
- [ ] **Step 5:** Commit `feat(cli): typed add/edit, field get/copy, totp, item-lock, history, types`.

### Task 11: Documentation and help text

**Files:**
- Modify: `docs/security/known-limitations.md` (status summary rows and new §§ 33–40), `docs/security/verification-status.md` (a row for this project), `internal/cli/cli.go` (help text)
- Test: `internal/cli/cli_test.go` (`TestUsageListsItemCommands`)

- [ ] **Step 1: Write the failing test.**
  - `TestUsageListsItemCommands`: `coffer help` lists `totp`, `item-lock`, `history` and `types`.
  - The `exitCodesHelp` text says exit 3 includes "wrong item lock password".
- [ ] **Step 2:** FAIL.
- [ ] **Step 3: Write the sections** (one each, in the doc's existing style, with "new in items v2" in the summary):
  - **§33 Item lock replay by a VDK holder** (Q8): an older salt and blob put back reopen with the old password, because nothing outside the VDK anchors `lockVersion`.
  - **§34 Item-lock guessing.**
    - The failure counter lives in the agent's memory; an agent restart or an unlock with the passphrase resets it.
    - Offline guessing by someone holding the VDK is bounded only by Argon2id at 256 MiB, t=4.
    - There is no check against the vault passphrase (Q2/Q9).
  - **§35 No escrow:** a forgotten lock password loses the fields, including from backups and transfers.
  - **§36 Locked items are not usable by SSH or git** (Q1). The desktop one-use unlock is a project 2 question.
  - **§37 History reach.**
    - Logs on other machines are out of reach.
    - Side logs that do not verify are not shown.
    - Rate-limited refusals that were suppressed are counted, not listed per item.
    - The history read itself is not audited.
  - **§38 No downgrade:**
    - v2 vault bodies are not readable by older coffer;
    - an older binary refuses v2 audit entries and would quarantine the log;
    - keep backups taken before upgrading.
  - **§39 Size limits:** 1 MiB per file field, 16 MiB per vault, and one file per request.
  - **§40 Field names are in the audit log:** names, never values.
- [ ] **Step 4:** `go test ./internal/cli/` → PASS. Check that every new § has a summary row.
- [ ] **Step 5:** Commit `docs: items v2 limitations and help`.

### Task 12: End-to-end

**Files:**
- Create: `e2e/items_test.go` (build tag `e2e`)
- Modify: `e2e/e2e_test.go` (`machine.env()` adds `COFFER_TEST_LOCK_KDF=min`)
- Test: as created

- [ ] **Step 1: Write the e2e tests** against the real binary (`go test -tags e2e,testhooks ./e2e/`).
  - `TestTypedItemsEndToEnd`:
    - init, then add a login (`--field username=… --stdin`) and a `totp-seed` (`JBSWY3DPEHPK3PXP`);
    - `show` displays levels;
    - `get --field username`;
    - `totp` prints 6 digits.
  - `TestItemLockEndToEnd`:
    - `add c1 --type card --field cardholder=E2E`, with piped stdin lines in prompt order:
      1. `4111111111111111` (number);
      2. `12/29` (expiry);
      3. `123` (cvv);
      4. `0042` (pin);
      5. the lock password, twice;
      6. `I understand`.
    - `cardholder` is given by `--field`, so it is not prompted.
    - `get --field pin` with the right password;
    - a wrong password gives exit 3;
    - `item-lock --change`;
    - `history` lists lock-set, lock-failed and lock-change;
    - `audit verify` is ok.
  - `TestLegacyCommandsKeepWorking`: the existing `addToken` and `getEquals` helpers, `gen-ssh-key` with `show` listing `public-key`, and `git-credential get` for a token with `url`.
  - `TestMigratedV1VaultEndToEnd`:
    - copy `internal/vault/testdata/v1/{vault.coffer,counter2.json}` into a fresh `COFFER_HOME`;
    - unlock with the fixture passphrase; the slot names backend `none`, resolved through `hw.Lookup`;
    - `get web` prints `fixture password`, and `show deploy` lists `public-key`.
  - `TestHistoryAcrossRestore`: restore on a second machine; its `history` shows the restore gap marker.
- [ ] **Step 2:** Run them. Expect each to fail only for a real gap; fix the gap in the owning package with a unit test first.
- [ ] **Step 3:** Run `go test ./...`, `go vet ./...` and the two cross-builds → all PASS.
- [ ] **Step 4:** Commit `test(e2e): typed items, item locks, TOTP, history, v1 migration`.
