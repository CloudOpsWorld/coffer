# Local credential vault + agent — design

Date: 2026-12-10 · Status: approved for planning (owner delegated open decisions to the designer) · Working name: **coffer** (placeholder)

## 1. Intent and why

The team needs a local password manager / credential agent that it builds and owns itself. Off-the-shelf tools (1Password, Bitwarden, KeePassXC, etc.) are not acceptable because the tool must pass **NIS2** and **ISO 27001** audits, and the team wants to be able to show auditors every line of code, every dependency, and every cryptographic choice. Minimising externally maintained code is a first-class requirement, not a nice-to-have.

It stores SSH keys, passwords, secure notes, PATs and other API tokens, encrypted at rest, and serves them through a background agent. Every credential release requires the user's presence: Touch ID on macOS, Windows Hello on Windows, fingerprint or PIN on Linux.

Colleagues will use it too, but **this phase is local-only**: one person, one or more machines, no server.

## 2. Goals, non-goals, anti-goals

**Goals (this phase)**
- Secret types: SSH private keys, passwords (with username/URL), secure notes, tokens (PATs, API keys), with free-form tags and fields.
- SSH agent compatible with stock OpenSSH clients on macOS, Linux and Windows.
- A CLI to add, list, get, edit, delete and rotate items, and to hand secrets to other tools.
- Per-use user-presence confirmation (biometric where available).
- Encryption at rest; the vault file is hardware-bound to the device.
- Encrypted backup and restore, and moving to a new machine, that work when the original device is gone.
- A tamper-evident local audit log of every credential use.
- Runs on macOS, Windows and Linux from the first release.
- Minimal dependencies: Go standard library plus Go-team-maintained `golang.org/x/*` modules only, vendored and pinned.

**Non-goals (this phase; the format must not block them later)**
- A central server, sync, or central backup storage.
- Shared team secrets.
- Admin-assisted recovery or central policy.
- Browser autofill, mobile apps, a GUI beyond the OS prompts.

**Anti-goals (failure even if it "works")**
- Any home-made cryptographic primitive or construction where a standard one exists.
- Secrets written to disk unencrypted, to logs, or to swap where avoidable.
- Silent credential release without a presence check, except where the user configured a grace window on that item.
- A dependency tree the team cannot list and justify to an auditor.
- A vault that becomes unrecoverable when a laptop dies.

## 3. Constraints

- **Language:** Go, using the current stable release, pinned in `go.mod` with a `toolchain` line.
- **Allowed dependencies:** Go standard library, `golang.org/x/crypto` (Argon2id, `ssh`, `ssh/agent`) and `golang.org/x/sys` (Windows and Unix syscalls). Both are vendored (`go mod vendor`) and reviewed at each bump. Nothing else without a written justification.
- **macOS:** Secure Enclave keys need the keychain access-group entitlement, which needs an embedded provisioning profile. So the binary must ship **inside a signed `.app` bundle** (with a `coffer` symlink or helper on `PATH`), signed with an **Apple Developer ID** (paid Apple Developer Program). *(Decided: §11.3.)* cgo is required for Security.framework and LocalAuthentication.framework.
- **Windows:** no cgo; use `golang.org/x/sys/windows` to call NCrypt, the Windows Hello key provider and WinRT/COM as needed.
- **Linux:** TPM 2.0 is accessed directly through `/dev/tpmrm0`, and fingerprint through `fprintd` over D-Bus. Both are hand-written minimal clients (see §6), not third-party libraries.
- **Cryptography:** where possible, use Go's FIPS 140-3 module (`GOFIPS140`). Primitives outside it (X25519, Argon2id) are listed explicitly in the compliance notes (§10).

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Passphrase-derived key; biometric is only an "are you there?" prompt | Simple and portable, but a stolen vault file can be brute-forced offline forever, and the biometric adds no cryptographic protection. |
| **B** | **Hardware-bound key (TPM / Secure Enclave) + passphrase + offline recovery key** | **Chosen.** A stolen file is useless off-device; no offline guessing. The recovery key enables backups and moving to a new machine. Costs more platform-specific code. |
| C | Hardware-bound only, no passphrase | Most convenient, but anyone who can pass the biometric or Windows Hello PIN on an unlocked laptop gets everything. Weak audit story. |

The user asked for the strongest option; **B** was picked by the designer on that basis.

## 5. Key hierarchy (the core of the design)

```
                    ┌──────────────────────────┐
 Items  ◄── AEAD ── │ Vault Data Key (VDK)     │  random 256-bit, never stored in clear
                    └──────────▲───────────────┘
                               │ wrapped independently in "slots"
       ┌───────────────────────┼─────────────────────────────┐
  Device slot(s)          Recovery slot                (future) Team/admin slots
  needs: this device's    needs: offline Recovery Key   same mechanism, later phase
  TPM/SE key + passphrase (hybrid PQ: ML-KEM-768 + X25519)
```

- **VDK:** 32 random bytes from `crypto/rand`. Each item is encrypted with AES-256-GCM under a per-item key derived as HKDF-SHA-256(VDK, item-id). The AAD binds the vault id, item id, item version and type, so items cannot be swapped between positions or vaults.
- **Item rollback:** the AAD alone does not stop someone putting back an old item ciphertext, because the old ciphertext carries its old version in its own AAD. So the header also carries a **manifest** (item id → version → ciphertext hash), authenticated by HMAC-SHA-256 under a key derived from the VDK. Any item that does not match the manifest is rejected.
- **Whole-file rollback** (an old copy of the entire vault put back by a sync tool or an attacker): a monotonic generation counter is stored outside the file, in an OS-protected place, and compared on unlock. The place is a TPM NV index on Linux and Windows where available, a Keychain item on macOS, and a DPAPI-protected file otherwise. On a mismatch, the vault refuses to open and warns the user. *(Designer's call.)*
- **Device slot:** `wrap = AES-256-GCM(KEK, VDK)` with `KEK = HKDF(hw_secret ‖ Argon2id(passphrase, salt))`, where:
  - **macOS:** `hw_secret` = an ECDH result with a Secure Enclave P-256 key. The access control is `privateKeyUsage` + (`biometryAny` **or** `devicePasscode`), with the `.or` flag set explicitly. `biometryAny` is used instead of `biometryCurrentSet` so that adding a fingerprint does not destroy the key and force a recovery; the passphrase is still required on a cold unlock. *(Designer's call.)*
  - **Windows:** the public Windows Hello API (`KeyCredentialManager`) can only sign. So `hw_secret` = HKDF over the Hello key's **signature on a fixed per-vault challenge** (RSA PKCS#1 v1.5, which is deterministic). That signature can only be produced after a Hello gesture, using the key held in the TPM. A Hello key backed only by software (no TPM) is treated as "no TPM". *(Designer's call: a widely used technique, documented in the compliance notes.)*
    - WinRT is called from Go through hand-written COM vtables over `x/sys/windows`.
    - Prompts are parented to a hidden window owned by the agent, through the `...Interop` interfaces, so they come to the foreground.
    - This is sizeable work; schedule it early.
  - **Linux:** `hw_secret` = a TPM 2.0 sealed object.
    - PCR-free by default, so it survives kernel updates.
    - authValue = HKDF(Argon2id(passphrase)): the passphrase is the only secret.
    - Unseal uses a salted session with parameter encryption, so the secret never crosses the TPM bus in the clear.
    - Fingerprint is a presence check only (see §6.3). *(Designer's call.)*
  - **No TPM present:** the device slot falls back to passphrase only. This is flagged at enrollment and recorded in the audit log as a weaker configuration.
- **Recovery slot:** VDK encapsulated to the **Recovery Public Key** with a hybrid KEM (ML-KEM-768 from `crypto/mlkem` + X25519 from `crypto/ecdh`), combined via HKDF over both shared secrets, both ciphertexts and both public keys (X-Wing-style). If the pinned Go version ships `crypto/hpke` with an ML-KEM-768+X25519 suite, use that instead of hand-combining.
- **Recovery Key:** 32 random bytes shown once at vault creation, as grouped base32 with a checksum, for printing or storing offline (safe or sealed envelope). The ML-KEM seed and the X25519 private key are derived from it with HKDF. Only its public half is stored in the vault.
- **Passphrase change:** rewrap the device slot only. **Recovery key rotation:** generate a new one and rekey (a new VDK and audit-log key, every item re-sealed, the device and recovery slots wrapped anew), so the old key, even with an older backup or transfer file, reads nothing written afterwards (audit finding A-01). **VDK rotation:** re-encrypt all items (`coffer rekey`).

### Answer to "how do we back up or move a hardware-bound vault?"

The hardware binding is only on the **device slot**. The vault file always carries the **recovery slot** as well, so:

- **Backup:** `coffer backup --out <file>` writes a consistent snapshot of the vault: the same encrypted items plus the slots, with the device slots stripped and a backup manifest (timestamp, item count, generation, hashes). The file is safe to store on a NAS, USB drive or other backup media, since it can only be opened with the offline Recovery Key.
- **Backup verification:** the manifest is signed with an Ed25519 **backup-signing key**. Its private half is kept inside the vault, encrypted under the VDK. Its public half is in the header, and is also printed alongside the Recovery Key.
  - `coffer backup verify <file>` checks the signature and all the hashes. This proves the file is intact and authentic, without the Recovery Key and without decrypting anything.
  - `coffer backup verify --deep` does a full test restore. It needs the Recovery Key and serves as the periodic drill.
- **Restore after a lost or dead laptop:** on the new machine, `coffer restore <file>` asks for the Recovery Key, opens the VDK, then enrolls a new device slot (new TPM/SE key + passphrase). It then prompts the user to rotate the Recovery Key.
- **Moving to a new machine while the old one still works:** *(Designer's call: this avoids importing keys across TPMs, and the old machine never needs the new machine's passphrase.)*
  1. On the new machine, `coffer enroll-request` generates a **short-lived hybrid KEM key pair** (ML-KEM-768 + X25519). It is held in memory only and expires after 15 minutes. The command prints the public key plus a short fingerprint.
  2. On the old machine, `coffer enroll-approve <request>` shows a biometric prompt, and the user checks that the fingerprint matches on both screens. It then adds a temporary **transfer slot** that encrypts the VDK to that short-lived key.
  3. The user copies the vault file across.
  4. On first open, the new machine unlocks with the transfer slot, immediately creates its own device slot (its own TPM/SE key + passphrase), and deletes the transfer slot.

  The Recovery Key never leaves the safe.

  **Transfer channel (user requirement, 2026-12-11): end-to-end encrypted, no HTTP, no network code.** *(Designer's call.)*
  - `coffer` opens **no network connection** for a transfer: no HTTP, no TLS, no listening port, no relay or cloud service. The only things that cross between machines are two files the user carries (USB stick, AirDrop, an internal file share, …): the request code (`--code-file`) and the approved vault copy (`enroll-approve --out`).
  - Security does not rely on the carrier, because both files are protected end to end:
    - **The request code** holds only the ephemeral X-Wing *public* key. Reading it gives an attacker nothing.
    - **The vault copy** holds the VDK only inside the transfer slot. There it is encapsulated with hybrid post-quantum X-Wing (ML-KEM-768 + X25519) to a private key that never leaves the new machine; its seed is sealed on disk and expires after 15 minutes.
    - **The items** stay AES-256-GCM under the VDK.
    - An attacker who reads either file in transit learns nothing. To break it they would need to break **both** ML-KEM-768 and X25519, so harvest-now-decrypt-later does not help.
  - Tampering in transit is detected. The new machine shows the vault fingerprint, which is authenticated by the vault's own keys, and refuses unless the user confirms it matches the old machine's screen. The old machine shows the request fingerprint in its biometric prompt. So a substituted code or a substituted vault is refused.
  - **Scope:** this is one person moving their own vault between their own machines. Sharing credentials *between different users* (colleagues) is the later team phase (§5 team/admin slots). It will use the same mechanism, encapsulating to the colleague's enrolled public key with a fingerprint check, and also adds no network channel to the local tool.

## 6. Components

One static binary, `coffer`, with subcommands. The long-running part is `coffer agent`.

1. **Vault store:** a single file per user (location following each OS's conventions), written atomically (temp file, fsync, rename) and protected by a lock file. Versioned binary header (magic, format version, vault id, KDF params, slots), then item records. The format reserves slot types for later team/admin use.
2. **Agent (`coffer agent`):** holds the unlocked VDK in memory after the cold unlock (device slot: hardware + passphrase). Re-locks after an idle timeout (default 8 h), on screen lock or sleep where the OS reports it, and on `coffer lock`. Listens on:
   - the **SSH agent socket**: a Unix socket at `$SSH_AUTH_SOCK` on macOS/Linux, and the named pipe `\\.\pipe\openssh-ssh-agent` on Windows (the built-in Windows `ssh-agent` service must be stopped). Implements the agent protocol via `x/crypto/ssh/agent`, with signing done inside the agent. Supported key types: Ed25519, ECDSA and RSA (SHA-2 signatures).
   - a **control socket/pipe** for the CLI, restricted to the same OS user: a 0700 directory on Unix, a pipe DACL for the current user SID on Windows. The peer process is identified (PID and executable path, via `SO_PEERCRED`/`LOCAL_PEERPID`/`GetNamedPipeClientProcessId`) for the prompt text and the audit log.
3. **Presence prompt:** before any secret is released or any SSH signature is made, show the OS prompt naming the item and the requesting program: LocalAuthentication on macOS, Windows Hello `UserConsentVerifier` on Windows, on Linux, fprintd when the request comes from the active local session (polkit only allows it there). Otherwise Linux uses a short **presence PIN** checked by the TPM: it is the authValue of a separate sealed object, so wrong guesses hit the TPM's dictionary-attack lockout.
   - **Policy per item:** `confirm-every-use` (default for tokens, passwords and notes) or `grace N minutes` (allowed for SSH keys, so a `git pull` does not prompt five times).
   - **Grace window:** keyed on **(item, peer executable path)**, which in practice means per key for SSH. The agent walks the parent-process chain (best effort) only to *show* the user which program is asking, such as "git → ssh"; it does not use the chain for the grace decision. *(Designer's call.)* Since audit F-B (P4/P5) a grant is also keyed on the action: only SSH signing can create or use one, and only on a connection with a valid, non-forwarded `session-bind@openssh.com` binding; forwarded signing always prompts and names the destination host key (known-limitations §7, §26).
4. **CLI** (talks to the agent; starts it if it is not running):
   - `init`, `unlock`, `lock`, `status`
   - `add` / `edit` / `rm` / `ls` / `show` (metadata only); `import-ssh-key`, `gen-ssh-key`
   - `get <item> [--field f]` to stdout, `copy <item>` to the clipboard with an auto-clear after 30 s, `run --env NAME=item -- cmd` to inject a secret into a child process's environment
   - `git-credential` helper mode, so PATs are served to git directly
   - `backup`, `backup verify`, `restore`, `enroll-request`, `enroll-approve`, `rotate-recovery`, `rekey`, `passwd`
   - `audit show` / `audit verify`
5. **Audit log:** an append-only local file. Each line is a JSON record (time, event, item id/name, requester PID and executable, decision, method) It never contains secret values. *(Designer's call.)*
   - **Threat model:** malware running as the same user is in scope.
   - **Protection:** the log is protected by an HMAC chain under a log key derived from the VDK. The current log head (sequence number + MAC) is stored in the vault header, so `audit verify` detects truncation, deletion and rewriting.
   - **While locked:** events that happen while the vault is locked (failed unlocks, refused requests) are written with a plain hash chain. They are sealed into the keyed chain at the next successful unlock.
   - **Honest limit:** malware running as the user *while the vault is unlocked* can still read memory. The log proves the history is intact; it does not stop a live compromise.
   - Remote shipping is out of scope; the format is chosen so a SIEM forwarder can be added later.
6. **Linux TPM and D-Bus clients:** minimal hand-written code implementing only the TPM2 commands needed, and only the D-Bus calls fprintd needs. The TPM2 commands are:
   - StartAuthSession (salted, with parameter encryption), PolicyAuthValue
   - CreatePrimary, Create, Load, Unseal, FlushContext
   - NV_DefineSpace, NV_Increment, NV_Read (for the rollback counter)
7. **Linux install step:** `/dev/tpmrm0` normally belongs to the group `tss`. The installer, run once with sudo, adds the user to `tss` or installs a udev rule. The agent itself always runs unprivileged. *(Designer's call.)* The trade-off versus taking `go-tpm`/`godbus` as dependencies is noted in §9.

## 7. Memory hygiene

Secrets are held in `[]byte`, never `string`, wherever possible, and overwritten after use. Where the OS allows, they are kept in pages excluded from swap and core dumps (`mlock` on Unix; `VirtualLock` on Windows; `PR_SET_DUMPABLE=0` on Linux). The agent never logs secret material. This is best-effort: the compliance notes must say that Go's garbage collector may leave copies.

## 8. Testing

- Unit tests for the format, slots, AEAD binding and hash chain, including negative tests: tampered item, swapped item, rolled-back item, truncated log.
- Known-answer tests against published vectors for every primitive and construction used.
- A software "fake hardware" backend for CI; real-hardware integration tests on one machine per OS before each release.
- SSH interop tests against stock OpenSSH clients on all three OSes.
- A backup → wipe → restore drill as an automated test, and documented as a periodic manual procedure (ISO 27001 A.8.13 evidence).

## 9. Left to the builder

- The exact binary layout of the vault file and the encoding of records.
- Whether to use `crypto/hpke` or the hand-combined hybrid KEM, depending on the pinned Go version.
- Argon2id parameters: proposed m = 256 MiB, t = 3, p = 4, tuned so unlock takes about 1 s on the slowest target laptop, and stored in the header.
- How Linux re-locks on screen lock (logind D-Bus signal vs. polling).
- Whether to hand-write the Linux TPM2/D-Bus clients or take `go-tpm`/`godbus` as dependencies. The default is to hand-write them; switching needs a written justification.
- Packaging and signing per OS (Developer ID + notarization on macOS, Authenticode on Windows, signed release checksums on Linux).

## 10. Compliance notes (for the auditor pack, written alongside the code)

- A dependency inventory (SBOM generated from `go.mod`/vendor) and the justification for each module.
- A cryptography inventory: each primitive, where it is used, its standard, and whether it is inside Go's FIPS 140-3 boundary (AES-GCM, HKDF, SHA-2/3, ML-KEM: yes; X25519, Argon2id: no, used as hybrid or KDF components). This supports ISO 27001 A.8.24 and the NIS2 Art. 21(2)(h) cryptography policy.
- Known limitations, stated plainly: Linux fingerprint is a presence check only; the no-TPM fallback is weaker; memory wiping in Go is best-effort; the SSH keys themselves are classical (Ed25519/RSA), and post-quantum SSH authentication is a separate, server-side change.
- Backup and restore procedure, plus the drill record template (A.8.13); recovery key custody procedure (A.5.17).

## 11. Decisions on the former open questions (owner delegated these to the designer)

1. **Several machines, one person → a separate vault per machine.** After a transfer (§5), each machine owns its own vault and they drift apart. File-sync of one vault is **not supported**: the whole-file rollback counter deliberately refuses a vault that a sync tool has replaced with an older copy. `coffer` warns if the vault path is inside a known sync folder (OneDrive, iCloud Drive, Dropbox). Keeping vaults in step across machines comes with the future central-server phase.
2. **OS-supplied helper programs → allowed, executed but never linked or bundled.** They are part of the operating system baseline the auditors already assess, so they add nothing to our SBOM; they are listed in a separate "runtime OS components" table in the compliance pack. Linux uses `pinentry` (or `systemd-ask-password`) for the PIN dialog, and `wl-copy` or `xclip` for the clipboard. If a helper is missing, that feature is disabled with a clear message: `coffer copy` falls back to `get`/`run`. macOS and Windows need no helpers.
3. **macOS → ship as a signed, notarized `.app` bundle under a paid Apple Developer Program account** (about USD 99/year, organisation enrollment). This is the only supported way to get Secure Enclave keys. `coffer` on `PATH` is a symlink into the bundle. *Action for the organisation: enroll in the Apple Developer Program before the macOS release.* Until then, development builds use a local development signing identity.
