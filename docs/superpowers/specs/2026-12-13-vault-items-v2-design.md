# Vault items v2: typed items, per-field protection, item locks, per-item history

Status: draft for approval. Project 1 of 2. Project 2 (the desktop app)
builds on the agent API defined here and gets its own design.

Parent spec: `2026-12-10-local-vault-design.md`. Every rule there still
holds unless this document says otherwise: Go stdlib plus vendored
`golang.org/x/{crypto,sys,term}` only, no network code (R16), every release
and every change gated by presence through the agent (R15), the whole-file
rollback counter, the keyed audit chain, NIS2 / ISO 27001 auditability.

## 1. Intent

coffer must hold every kind of sensitive information a person or a small
team has. That includes logins, SSH keys, tokens and notes, and also cards,
bank details, identity documents, 2FA seeds, recovery codes, certificates,
database and Wi-Fi credentials, licences and small files. The user must be
able to protect a single item, or a single part of an item, more strongly
than the rest of the vault, and see the full history of each item.

Why: the vault is about to be used by colleagues and through a desktop app.
Some items are crown jewels: production root keys, a bank login, a
company's recovery codes. They must stay closed even when the vault is
unlocked and the machine is being used, and an auditor must be able to see
who used each one and when.

## 2. Goals

1. **Typed items.** A catalogue of item types. Each type is a template of
   named fields, and custom fields are allowed on every type.
2. **Per-field protection.** Each field has one of three protection levels
   (section 5). The level is chosen per field, with sensible defaults per type.
3. **Item locks.** Any item can be given its own lock password. Fields
   marked `locked` are encrypted under a key derived from that password, and
   nothing else can open them: not the unlocked vault, the vault passphrase,
   the recovery key, a backup, or coffer itself.
4. **Use without reveal** where the type allows it:
   - TOTP codes come from a 2FA seed without showing the seed;
   - SSH signing and git credentials work as today;
   - a field can be copied to the clipboard without being shown.
5. **Per-item history.** A view of every audited event for one item, taken
   from the existing tamper-evident audit chain. It covers create, edit,
   each field reveal or copy, TOTP, SSH sign, git credential, lock
   set/change/remove, failed lock attempts, export and delete.
6. **Agent API** for all of the above, used by the CLI now and the desktop
   app later.

## 3. Non-goals (this project)

- The desktop app (project 2).
- Sync, sharing, browser autofill, any network feature.
- Recovering a forgotten item lock password.
- Large files: attachments are capped (section 4).

## 4. Item types

Each type is a fixed set of fields with default protection levels. The
user can add custom fields, and change a field's level within the rule
that a field can always be raised to `locked`.

Field kinds, used for validation and display:

| Kind | Notes |
|---|---|
| `text` | single line |
| `multiline` | |
| `url` | |
| `email` | |
| `password` | |
| `totp` | otpauth URI or base32 seed |
| `ssh-private-key` | |
| `ssh-public-key` | |
| `pem` | certificate or key |
| `card-number` | Luhn-checked |
| `expiry` | MM/YY |
| `pin` | |
| `date` | |
| `file` | bytes plus a file name |
| `pgp-private-key` | later addition: one ASCII-armored `PGP PRIVATE KEY BLOCK` (BEGIN and matching END line, optional armor headers, base64 data, optional CRC24 line; packets are not parsed) |
| `pgp-public-key` | later addition: the same for a `PGP PUBLIC KEY BLOCK` |

Types and their default fields. The protection level follows each field:
`p` plain, `s` secret, `l` locked (section 5).

| Type | Default fields |
|---|---|
| `login` | username p, password s, url p, totp s, notes s |
| `ssh-key` | private key s, public key p, passphrase s, comment p |
| `api-token` | token s, issuer p, scopes p, expires p |
| `secure-note` | body s |
| `card` | cardholder p, number s, expiry s, cvv s, pin l |
| `bank-account` | bank p, holder p, iban s, swift p, online login s, online password s |
| `identity` | full name p, document type p, document number s, issued/expires p, scan (file) s |
| `totp-seed` | issuer p, account p, seed s |
| `recovery-codes` | service p, codes s |
| `certificate` | subject p, certificate (pem) p, private key (pem) s, passphrase s |
| `database` | engine p, host p, port p, database p, username p, password s, connection string s |
| `wifi` | ssid p, security p, password s |
| `software-licence` | product p, licensee p, key s |
| `file` | file s, description p |
| `pgp-key` | private key (pgp-private-key) s, passphrase s, public key (pgp-public-key) p, fingerprint p, user id p, expires (date) p |
| `cloud-credential` | provider p, account p, key id p, secret key s, key file (file) s, region p |
| `oauth-client` | issuer (url) p, client id p, client secret s, redirect uri (url) p, scopes p |
| `encryption-key` | algorithm p, key id p, key (multiline) s, purpose p |
| `disk-recovery-key` | device p, system p, key id p, recovery key s |
| `crypto-wallet` | wallet p, address p, recovery phrase (multiline) l, password s |
| `vpn` | server p, username p, password s, pre-shared key s, config (file) s |
| `custom` | no defaults |

*Later additions (2026-12-15):* the seven types from `pgp-key` to `vpn` and
the two `pgp-*` kinds. Their main fields are `private-key`, `secret-key`,
`client-secret`, `key`, `recovery-key`, and `password` for `crypto-wallet`
and `vpn`. The wallet's main field is its password, not the recovery
phrase, so a plain `get` or copy never puts the seed phrase on the
clipboard.
Type and kind ids are stored in vaults and never change. The body format
version was not bumped for them: a coffer that predates them refuses a
vault holding one as malformed (known-limitations §38).

Rules:
- *Default `locked` fields with no lock yet (Q4):* `add` for a type whose
  template has a `locked` field asks for a lock password, with the
  `I understand` confirmation. `--no-lock` stores those fields as `secret`
  and `show` notes that they are below their template level. An item
  without a lock never holds `locked` fields.
- *Changing levels and editing (Q7):*
  - raising any field needs presence;
  - lowering `secret` to `plain` needs presence;
  - lowering `locked` to anything needs presence and the lock password.

  The names and kinds of `locked` fields are shown in descriptors, and are
  also stored inside the blob, where they are checked on every decrypt. A
  VDK holder who renames, reorders or drops them outside the blob is
  detected (the blob then fails as tampered).

  Any edit that touches a `locked` field needs the lock password: adding,
  renaming or removing one, or changing its value, and also changing the
  type of an item that has a lock. Edits to `plain` and `secret` fields
  need presence only.
- Existing items migrate to these types:
  - `password` becomes `login`;
  - `ssh-key` stays `ssh-key`;
  - `note` becomes `secure-note`;
  - `token` becomes `api-token`.

  Each old single secret becomes the type's main secret field, and the old
  `Fields` map becomes plain text fields.
- `file` fields: at most 1 MiB each and 16 MiB per vault, because the
  whole vault is decrypted into memory.
- Names, tags and plain fields are stored inside the encrypted vault body,
  as today. They are not visible without unlocking.

## 5. Protection levels

| Level | Encrypted under | Released when |
|---|---|---|
| `plain` | the vault body (VDK) | vault unlocked; shown in lists |
| `secret` | per-field seal under the VDK (as item secrets are today) | vault unlocked and a presence gesture. Grace applies exactly as today: only to session-bound SSH signatures of `ssh-key` items (audit fixes B-01/B-03). Every reveal, copy, TOTP and git credential is confirmed |
| `locked` | the item lock key (section 6), then sealed again under the VDK | vault unlocked, a presence gesture **every time** (grace never applies), **and** the item lock password |

A `locked` field is never released by a grace window and never by an
earlier approval of another field or action. The rule is the same for
copy, reveal and TOTP.

*Decision (builder check Q1):* a `locked` field is released only through
the control socket, where the lock password can travel:
- The SSH agent socket and the git credential helper carry no password
  channel.
- A `locked` SSH private key is therefore not offered as an identity, and
  is refused if asked for by fingerprint.
- A `locked` login password is not returned to git.

Both cases are audited, and `coffer status` and `show` say why the item is
unavailable there. A one-use SSH unlock from the desktop app is a project 2
question.

*Order of checks (Q5):*
1. Presence gesture first, so every lock-password guess costs a gesture.
2. Then the lock password.

A wrong password after an approved gesture writes two truthful entries:
the presence approval and a `lock-failed`.

## 6. Item locks (cryptography)

- **Key.** One lock password per item. The derivation is:
  `itemKEK = Argon2id(password, salt16, t=4, m=256 MiB, p=4)`.
  - The parameters are stored per item, so they can be raised later.
  - The parameters are deliberately stronger than the vault KDF: an attacker
    who already has the VDK, for example from the memory of an unlocked
    agent, gets the locked blob and can only guess offline.
- **Encryption.** The locked fields of the item are serialised together and
  encrypted with AES-256-GCM under `itemKEK`. AAD is `"coffer item lock v1" ‖ vaultID ‖ itemID ‖ lockVersion`.
  - A blob therefore cannot be moved to another item or vault, or replayed
    from an older lock version.
  - The resulting blob is stored in the item, and the vault body around it
    is sealed under the VDK as today.
  - Vault-wide key changes (rekey, rotate-recovery, passwd, device upgrade)
    re-encrypt only the outer layer and never need item passwords.
- **Check value.** None. A wrong password is detected only by the GCM tag
  failing.
- **Change password.** Changing an item's lock password needs the old
  password. The locked fields are decrypted, then encrypted again with a
  new salt and `lockVersion+1`.
- **Remove lock.** Removing the lock also needs the password. The fields
  then fall back to `secret`.
- **Lock password rules.**
  - At least 12 characters, as for the vault passphrase.
  - On change, the new password must differ from the old one; both are
    present, so they are compared directly in constant time.
  - *Decision (Q2, Q9):* there is no check against the vault passphrase
    and no history of older lock passwords. The agent does not keep the
    passphrase. Testing a candidate against the device slot would raise
    hardware prompts or count toward the TPM lockout, and any stored
    verifier would be a new offline guessing target. The prompt tells the
    user to use a password different from the vault passphrase.
- **Where the derivation runs.** The agent derives the key and decrypts. The
  password travels over the existing user-only IPC channel as a secret and is
  wiped after use. Only the released field leaves the agent, and the key is
  never cached.
- **Failed attempts.**
  - The agent counts failures per item in memory, with exponential backoff:
    1 s, 2 s, 4 s and so on, up to 15 min.
  - Every failure is audited (`lock-failed`, with item and requester).
  - Ten failures in a row lock that item until the vault is unlocked again
    with the vault passphrase.

  This limits only guessing through coffer; offline guessing is covered by
  the Argon2id cost.
- **No escrow.** No other copy of the key or the locked data exists, by
  design. A forgotten lock password means the locked fields are lost. Every
  "set lock" asks the user to type `I understand` as confirmation.
- **Replay by a VDK holder (Q8, accepted residual).** `lockVersion`, salt
  and blob live inside the VDK-sealed body. Someone who already holds the
  VDK can put back an older salt and blob together, so that an older lock
  password opens the item again; changing a leaked lock password therefore
  does not protect against an attacker who already has the VDK and the old
  blob. Nothing outside the VDK can anchor the version without a hardware
  monotonic counter per item. This is documented in known-limitations.
- **Transfer and backup.**
  - Locked blobs travel unchanged in backups and in device transfers.
  - The recipient needs the lock password, shared out of band.
  - Restoring to a new machine keeps the blobs.

## 7. Per-item history

- **Event fields.** Audit events gain two fields: `field` (the field name
  for reveal, copy and use) and `action`. The action values are `reveal`,
  `copy`, `totp`, `ssh-sign`, `git-credential`, `export`, `lock-set`,
  `lock-change`, `lock-remove`, `lock-failed`, `put`, `delete`, `type-change`
  and `field-protection-change`.
  - Existing kinds stay. New kinds are added only where none fits.
  - The audit chain format version is bumped, and the reader accepts both
    versions.
- **Query.** `coffer history NAME [--since T] [--limit N]` and the agent op
  `item-history` filter the verified chain by `item_id`. History survives
  renames because it is keyed by ID, not name. The chain is verified first.
  A tampered or quarantined log is reported as such, never shown as clean.
- **Gaps (Q6).** `item-history` reads the current log. It also reads every
  quarantined or moved-aside log in the data directory that verifies,
  labelled with its source. Where the chain was started fresh or rebased
  (new device, restore, quarantine, log rebase), it shows an explicit gap
  marker saying why and when, so missing history is never silent. Logs on
  other machines are out of reach and named as such.
- **Delete.** Deleting an item keeps its history in the log. `history`
  accepts a deleted item's ID.
- **Privacy.** Audit entries never contain field values, lock passwords or
  TOTP codes.

## 8. Agent API (control socket)

These are new or changed ops. All go through the existing presence and
audit pipeline. Mutations are R15-gated and checkpoint the counter.

| Op | Request | Response |
|---|---|---|
| `list` | filter (type, tag, text) | items with metadata, field descriptors (name, kind, level), lock state; **no secret values** |
| `show` | item | plain fields and descriptors |
| `reveal-field` | item, field, lock password if `locked` | field value |
| `copy-field` | as `reveal-field`; the CLI or app puts the value on the clipboard | value |
| `totp` | item, field, lock password if `locked` | current code and seconds left; the seed never leaves the agent |
| `put` | typed item with fields and levels; changing `secret` and `plain` fields needs presence; changing `locked` fields needs the lock password | |
| `item-lock-set` / `item-lock-change` / `item-lock-remove` | item, passwords | |
| `item-history` | item ID or name, since, limit | events |
| `types` | | the type catalogue (so the app shows the same templates) |

Lock passwords and secret values use the existing `Secret` channel of the
wire format, and are bounded and wiped as today.

## 9. CLI

- `coffer add NAME --type T`: prompts for each field of the template;
  `--field name=…` for plain fields; secret fields always prompt or come
  from stdin.
- `coffer get NAME [--field F] [--reveal|--copy]`.
- `coffer totp NAME`.
- `coffer lock NAME` / `coffer lock NAME --change` / `coffer unlock-item NAME --remove`
  (wording to be settled in the plan).
- `coffer history NAME`.
- `coffer types`.

Existing commands keep working on migrated items.

## 10. File format

- **Version.** The vault body format version is bumped.
  - On open, a v1 body migrates in memory, and the next save writes v2. It
    is a structural counter checkpoint, as Plan 1 migration was.
  - The header format is unchanged.
- **Per item.** Each item stores:
  - `type`;
  - `fields`: an ordered list of `{name, kind, level, value | sealed | (in lock blob)}`;
  - `lock`: `{kdf params, salt, lockVersion, blob}` or absent;
  - `policy`, `version`, `created`, `updated`.
- **Limits.**
  - field names: 64 bytes; values: 64 KiB, except `file`;
  - 128 fields per item;
  - item lock blob: 2 MiB.

## 11. Approaches considered

1. **Item password as an agent-side gate.** The agent asks for the
   password before release, but the data stays under the VDK. It is simple,
   but anything that controls the unlocked agent, or has the vault file
   plus the passphrase, reads the item. Rejected: not real separation.
2. **Item password as separate encryption, with recovery-key escrow.** It
   gives real separation from the unlocked vault, but the recovery-key
   holder can open every item. Rejected: the user asked for the most secure
   option.
3. **Separate encryption, no escrow (chosen).** Locked fields need their
   own password, always. The cost, losing the fields if the password is
   forgotten, is stated at every "set lock".

Granularity: a lock per item, with the fields to lock chosen inside the
item, rather than a password per field. This covers "protect sensitive
information within the sensitive information" with one password per item.
A password per field multiplies passwords without a clear gain.

## 12. Anti-goals

These would make the project a failure even if it works:

- Any path where the unlocked vault, a grace window or an earlier approval
  releases a `locked` field.
- Any copy of an item key or lock password outside the agent's memory, and
  any such copy kept beyond the one operation.
- History that can be edited or truncated without the chain verification
  showing it.
- Secret values or lock passwords in audit entries, logs, errors or command
  lines.
- New third-party dependencies.

## 13. Settled after the builder check (controller's calls)

These were decided without the user, who delegated the calls:
- Q1 SSH and git: section 5.
- Q2 and Q9 lock password rules: section 6.
- Q3 grace: section 5.
- Q4 and Q7 template defaults and edits: section 4.
- Q5 order of checks: section 5.
- Q6 history gaps: section 7.
- Q8 replay residual: section 6.

The smaller points:
- TOTP parsing follows RFC 6238 and the Key Uri Format: SHA-1, SHA-256 and
  SHA-512; 6 or 8 digits; a 30 s default period.
- The IPC line limit is raised just enough for one maximum-size file
  field plus framing.
- Migration maps old `Fields` keys (username, url, comment, public key)
  onto the matching template fields instead of duplicating them.
- "Transfer" means device transfer and backups. There is no
  user-to-user transfer yet.

## 14. Left to the builder

- Exact Go type names and wire field names.
- The internal layout of the lock blob (serialised list of fields).
- CLI flag spelling and prompts, kept consistent with the existing commands.
- Test strategy, which follows the existing TDD and e2e patterns.
