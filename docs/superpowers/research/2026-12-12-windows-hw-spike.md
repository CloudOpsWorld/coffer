# Windows TPM / Windows Hello spike (Plan 2, Task 1)

Date: 2026-12-12. Machine: the user's own Windows 11 Pro (build 26300).

This document answers the questions in Task 1 so that Tasks 8 and 9 are designed from facts. Every claim cites a source. Where Microsoft does not document something, the document says so, and the answer comes from the probe (`cmd/cofferprobe`, build tag `realhw`). The controller runs the probe with the user present. Its output goes in the last section.

Source labels:
- **[MS]**: Microsoft Learn (first-party).
- **[TCG]**: Trusted Computing Group specification.
- **[3rd]**: third-party or unofficial (open-source code, a forum post, a book). These sources are evidence, not a contract.

---

## (a) TBS from a standard-user process, and command blocking

**Findings**

- **Standard users can open TBS.** Since Windows 8, TBS allows access to standard users and administrators, and it restricts commands through Command Blocking [MS: https://learn.microsoft.com/windows/win32/tbs/using-tbs].
- **TPM 2.0 uses an allow-list.** A command that is not on the list is blocked [MS: https://learn.microsoft.com/windows/win32/tbs/command-blocking].
  - Administrators and users have separate lists: `AllowedW8Commands` for administrators, `AllowedW8UserCommands` for users [same page].
  - **Since Windows 10 1809, the allowed TPM 2.0 commands are fixed in the TPM driver** and can no longer be changed through the registry [same page]. Group Policy block lists apply to TPM 1.2 commands [MS: https://learn.microsoft.com/windows/security/hardware-security/tpm/manage-tpm-commands].
- **Microsoft does not publish the TPM 2.0 user allow-list.** No Learn page lists which TPM 2.0 ordinals a standard user may send. So it is not documented whether a standard user may send these:
  - `TPM2_NV_DefineSpace` (0x12A)
  - `TPM2_NV_Increment` (0x134)
  - `TPM2_CreatePrimary` (0x131), under owner or endorsement
  - `TPM2_Unseal` (0x15E)

  **The probe output is the evidence for each of these.** Run it from a non-elevated terminal; the probe prints whether the process is elevated.
- **How to read the probe output.**
  - A blocked command shows up either as a non-zero `Tbsip_Submit_Command` result, or as a response code of `0x80280400` (`TPM_E_COMMAND_BLOCKED`, from winerror.h) in the response header. The probe checks both.
  - `Tbsip_Submit_Command` returns `TBS_SUCCESS` even when the TPM itself fails the command; the TPM error is then in the result buffer [MS: https://learn.microsoft.com/windows/win32/api/tbs/nf-tbs-tbsip_submit_command]. TBS error codes are listed at [MS: https://learn.microsoft.com/windows/win32/tbs/tbs-return-codes].
- **Context parameters.** A TPM 2.0-only client passes `TBS_CONTEXT_PARAMS2` with `version = TPM_VERSION_20` (2) and `includeTpm20 = 1` (bit 2) [MS: https://learn.microsoft.com/windows/win32/api/tbs/ns-tbs-tbs_context_params2].

## (b) Owner authorization on Windows 10/11 (`OSManagedAuthLevel`)

**Findings**

- **Windows owns the TPM.** Windows initializes the TPM and takes ownership automatically [MS: https://learn.microsoft.com/windows/security/hardware-security/tpm/trusted-platform-module-overview].
- **The owner password is not kept by default.** Starting with Windows 10 1607, Windows does not retain the TPM owner password: it is "set to a random high entropy value and then discarded". The default `OSManagedAuthLevel` is 5 on versions newer than 1703 [MS: https://learn.microsoft.com/windows/security/hardware-security/tpm/change-the-tpm-owner-password].
- **What level 5 means for TPM 2.0.** It means "keep the lockout authorization" [MS: https://learn.microsoft.com/windows/security/hardware-security/tpm/trusted-platform-module-services-group-policy-settings].
  - The same page has a table of what each level keeps. At levels 2 and 4, Windows keeps `StorageOwnerAuth` (needed to create the SRK) and `EndorsementAuth`. At level 4 it also keeps `LockoutAuth`.
  - **The docs do not say whether `ownerAuth` is empty at level 5.** Microsoft's "random value, then discarded" wording describes the owner password in general and is written mostly in TPM 1.2 terms.
- **Reading back what Windows holds.** `Tbsi_Get_OwnerAuth` with `TBS_OWNERAUTH_TYPE_STORAGE_20` (13) or `TBS_OWNERAUTH_TYPE_ENDORSEMENT_20` (12) returns the value if Windows keeps it in the registry, or `TBS_E_OWNERAUTH_NOT_FOUND` if not [MS: https://learn.microsoft.com/windows/win32/api/tbs/nf-tbs-tbsi_get_ownerauth]. The probe calls both and prints only the status and the length, never the value.
- **The authoritative answer comes from the TPM.** `TPM2_GetCapability(TPM_PROPERTIES, TPM_PT_PERMANENT)` returns `TPMA_PERMANENT` [TCG Part 2]. Its bits:
  - `ownerAuthSet` is bit 0
  - `endorsementAuthSet` is bit 1
  - `lockoutAuthSet` is bit 2
  - `inLockout` is bit 9

  The probe reads and prints these. It also **gates every owner and endorsement step on them**: if `ownerAuthSet=1`, it skips CreatePrimary under owner and all NV steps, so it never tries an auth it does not know.
- **DA parameters.** Windows configures TPM 2.0 lockout as max count 32 with a 10-minute healing time [MS: https://learn.microsoft.com/windows/security/hardware-security/tpm/manage-tpm-lockout]. The probe prints `TPM_PT_LOCKOUT_COUNTER`, `MAX_AUTH_FAIL`, `LOCKOUT_INTERVAL` and `LOCKOUT_RECOVERY`.

**Unverified hypothesis, which the probe settles.** The hypothesis is `ownerAuthSet=0` and `endorsementAuthSet=0`, with `lockoutAuthSet=1` (level 5 keeps only a lockout authorization). No source above confirms it. If it holds, owner-hierarchy commands (CreatePrimary, NV_DefineSpace) need only an empty password session.

## (c) Windows Hello keys through NCrypt (`MS_NGC_KEY_STORAGE_PROVIDER`)

**Findings**

- **Provider name.** The provider is "Microsoft Passport Key Storage Provider" [MS: https://learn.microsoft.com/uwp/api/windows.security.cryptography.certificates.keystorageprovidernames.passportkeystorageprovider].
  - Keys made by `KeyCredentialManager` live in this provider, and `certutil -csp "Microsoft Passport Key Storage Provider" -user -key` lists them [3rd: unanswered Microsoft Q&A post, https://learn.microsoft.com/answers/questions/2100684/undocumented-usage-of-ncrypt-api-for-microsoft-pas].
  - That post also states plainly that **using this provider through NCrypt is undocumented**.
- **Key name format: undocumented by Microsoft.** The only working evidence is KeePassWinHello [3rd: https://github.com/sirAndros/KeePassWinHello/blob/dbd7434cf540984f2ee0c255dbcd30ff62173a48/src/AuthProviders/WinHelloProvider.cs]. It builds the name as `<user SID>//<Domain>/<SubDomain>/<Name>`, for example `S-1-5-21-…//KeePass//KeePass` with an empty subdomain.
  - The probe uses `<SID>//coffer-probe-<16 hex>//coffer-probe-<16 hex>`.
  - Deletion is allowed only when the domain component carries this run's random `coffer-probe-` value.
- **Creation.**
  - Call `NCryptCreatePersistedKey(prov, "RSA", name, 0, flags=0)`. Without `NCRYPT_OVERWRITE_KEY_FLAG`, an existing name returns `NTE_EXISTS` rather than being overwritten [MS: https://learn.microsoft.com/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey].
  - Then set `Length`=2048 and `Key Usage`=`NCRYPT_ALLOW_SIGNING_FLAG` [MS: https://learn.microsoft.com/windows/win32/seccng/key-storage-property-identifiers], and call `NCryptFinalizeKey`.
  - The probe times `NCryptFinalizeKey` and tells the user to note whether Hello prompted at creation.
- **UI policy and caching.**
  - `NCRYPT_UI_POLICY_PROPERTY` is documented, but only as the generic "strong key protection" structure [MS: key-storage-property-identifiers].
  - The NGC-specific caching switch is **undocumented**. KeePassWinHello sets `NgcCacheType` (falling back to `NgcCacheTypeProperty`) to `1` (`NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG`), which makes every use require a gesture [3rd: KeePassWinHello source above]. The Q&A post above reports that it fixed a missing biometric prompt [3rd].
  - `NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY` **is not documented on Learn**; a Learn search for it returns nothing. Its string value `L"PinCacheIsGestureRequired"` comes from KeePassWinHello, which sets it to 1 before each use [3rd: KeePassWinHello source above].
  - The probe sets both, prints each `SECURITY_STATUS`, reads them back, and signs twice so the user can report whether the second signature prompted.
- **`NCRYPT_USE_CONTEXT_PROPERTY` (`L"Use Context"`)** [MS: key-storage-property-identifiers].
  - It is documented as a string describing the operation, which the KSP relays to the user in any UI it shows. It is not persisted, and it can be set on the provider (before `NCryptOpenKey`) or on the key (before use).
  - This is where `policy.Clean`-ed "coffer: <Reason> <Item> for <Requester>" goes.
  - The docs give no length limit. The global constraint's 256-character cap stays a coffer-side rule.
- **`NCRYPT_WINDOW_HANDLE_PROPERTY` (`L"HWND Handle"`)** [MS: key-storage-property-identifiers].
  - It is documented as a pointer to the HWND to use as the parent of any UI. Microsoft "strongly recommend[s]" that a KSP not show UI unless it is set.
  - For a background agent, this means owning a (hidden) window and passing its HWND. The spec §5 already plans this.
- **Deterministic RSA PKCS#1 v1.5 signing.**
  - Call `NCryptSignHash` with `BCRYPT_PKCS1_PADDING_INFO{pszAlgId="SHA256"}` and `BCRYPT_PAD_PKCS1`. PKCS#1 v1.5 signing is deterministic by construction: no randomness enters EMSA-PKCS1-v1_5 [RFC 8017 §9.2, https://www.rfc-editor.org/rfc/rfc8017#section-9.2].
  - The probe signs a fixed challenge twice and compares the results. It also verifies both signatures with Go's `rsa.VerifyPKCS1v15` against the exported `BCRYPT_RSAPUBLIC_BLOB`.
- **Telling a TPM-backed key from a software one.**
  - When a TPM is present, Hello keys are created in the TPM; without one, "the OS will create the key pair in code" [MS: https://learn.microsoft.com/windows/apps/develop/security/windows-hello].
  - The documented discriminator is **attestation**: `KeyCredential.GetAttestationAsync` returns `KeyCredentialAttestationStatus.NotSupported` when no attestation is possible, and "Attestation is only available for devices with a TPM chip that's version 2.0 or later" [MS: https://learn.microsoft.com/uwp/api/windows.security.credentials.keycredentialattestationstatus, https://learn.microsoft.com/windows/apps/develop/security/windows-hello].
  - On the NCrypt side, `NCRYPT_IMPL_TYPE_PROPERTY` (`NCRYPT_IMPL_HARDWARE_FLAG` 0x1, `NCRYPT_IMPL_SOFTWARE_FLAG` 0x2) is documented for providers [MS: key-storage-property-identifiers]. Whether the NGC KSP reports it on the provider or the key handle is untested. The probe reads `Impl Type` on both.
  - **Combined check.** The TBS probe already shows whether a TPM 2.0 is present and ready (`Tbsi_GetDeviceInfo`, GetCapability). Treat a Hello key as hardware only if:
    1. TBS shows a TPM 2.0, **and**
    2. the NGC provider or key reports the hardware flag (if the probe shows the KSP reports it).

    Otherwise classify it as software. That matches the spec's rule that a software-only Hello key counts as "no TPM".

## (d) `KeyCredentialManager` (spec §5) compared with NCrypt

| | KeyCredentialManager (WinRT) | NCrypt + Passport KSP |
|---|---|---|
| Documented for this use | Yes [MS: https://learn.microsoft.com/uwp/api/windows.security.credentials.keycredentialmanager.requestcreateasync] | No: undocumented key name format and NGC properties [3rd] |
| Key | RSA 2048 [MS: RequestCreateAsync remarks] | RSA 2048, set explicitly |
| Signature | `KeyCredential.RequestSignAsync` [MS: https://learn.microsoft.com/uwp/api/windows.security.credentials.keycredential.requestsignasync] | `NCryptSignHash`, with padding chosen explicitly (PKCS#1 v1.5, SHA-256) |
| Prompt text | none per call | `Use Context` [MS] |
| Prompt parent window in a desktop app | **No documented interop.** Learn documents interop with an HWND parameter for `UserConsentVerifier` (`IUserConsentVerifierInterop`) but lists none for `KeyCredentialManager` [MS: https://learn.microsoft.com/windows/apps/desktop/modernize/winrt-com-interop-csharp, https://learn.microsoft.com/windows/apps/develop/ui/display-ui-objects]. The Q&A poster asks how to handle the CoreWindow and prompt-message issues, and reports that `NgcCacheType` fixed a missing biometric prompt in their NCrypt code [3rd: Q&A post above] | `HWND Handle` [MS] |
| Calling it from Go without cgo | Hand-written COM vtables: `RoInitialize`, `RoGetActivationFactory`, HSTRINGs, `IAsyncOperation` completion handlers, `IBuffer` access. That is several hundred lines | About 10 flat `ncrypt.dll` exports through `NewLazySystemDLL`. The probe's NGC part is under 300 lines |
| TPM vs software | `GetAttestationAsync` [MS] | Impl Type property, plus the TBS check (see (c)) |
| Underlying store | Passport KSP [3rd: Q&A] | Passport KSP (the same keys) |

**Conclusion.** The NCrypt route reaches the same keys in the same provider and is much smaller. It also has documented prompt-text and parent-window properties, which KeyCredentialManager lacks for desktop apps. **Its cost is reliance on undocumented details:** the key name format and `NgcCacheType`. Microsoft could change them; the Q&A post asking whether they are supported has no answer.

**Mitigation.**
- Task 9 checks `NgcCacheType` (or `PinCacheIsGestureRequired`) on the key it opens, as KeePassWinHello does with its `VerifyPersistentKeyIntegrity`.
- It fails closed to "no TPM" if the provider rejects the name format.
- The compliance notes record the use of undocumented properties.

## NV index for the coffer counter (R19)

**Correction to the global constraints.** The constraints say "owner range `0x01000000–0x013FFFFF`". **That is not the owner range.** In the TCG Registry, Table 2 assigns the ranges as follows:

| Range | Assigned to |
|---|---|
| `0x01000000–0x013FFFFF` | **TPM manufacturer** |
| `0x01400000–0x017FFFFF` | Platform manufacturer |
| **`0x01800000–0x01BFFFFF`** | **Owner** |
| `0x01C00000–` | TCG-assigned: EK certificates, OEM ranges, … |

Sources:
- [TCG: Registry of Reserved TPM 2.0 Handles and Localities v1.1 r1.00 (published 2019-02-06), §2.2.2 Table 2, https://trustedcomputinggroup.org/wp-content/uploads/RegistryOfReservedTPM2HandlesAndLocalities_v1p1_pub.pdf]
- Also the v1.9 RC1 draft of 2026-06-22, Table 2 and Table 4 [TCG: https://trustedcomputinggroup.org/wp-content/uploads/Registry-Of-Reserved-TPM2-Handles-And-Localities_V1p9-RC1-22June2026-1.pdf]

Further facts from the registry:
- The TPM does **not** enforce these conventions (§2.2.2 NOTE).
- Indices in the unassigned ranges defined by one owner "may or may not be the same as" another's (§2.2.2.1.1). Collisions are possible by design.
- The draft v1.9 Table 4 lists known usages:
  - Dell at `0x01400000–0x0140FFFF` and `0x01700000–0x0170FFFF` (platform range)
  - **Microsoft at `0x01820000–0x0188FFFF`** (owner range)
  - everything else is "Unclaimed"

  Table 4 is informative and comes from a draft.
- Tools pick indices automatically: `tpm2_nvdefine` uses the first free index when none is given [3rd: https://man.archlinux.org/man/extra/tpm2-tools/tpm2_nvdefine.1.en]. That favours low and round values near range starts, so coffer should stay away from them.

**Recommendation: R19 = `0x01AC0FFE`.**
- It is in the owner range.
- It is inside the "Unclaimed" block `0x01890000–0x01BFFFFF`, far from the Microsoft block `0x0182–0x0188xxxx`.
- It is far from range starts and from round values.
- It is mnemonic ("A C0FFE"), which helps spot it in `tpm2_getcap handles-nv-index` output.

The probe defines only the adjacent test index **`0x01AC0FFF`**, never the R19 value. It lists every NV index that exists on the machine (`GetCapability(TPM_CAP_HANDLES, 0x01000000)`), which gives local collision evidence.

**Collision handling (for Task 8).** An index that is already defined counts as coffer's only if its public area matches coffer's template exactly:
- nameAlg SHA-256
- attributes `COUNTER|AUTHREAD|AUTHWRITE|NO_DA` (+`WRITTEN`)
- empty authPolicy
- dataSize 8

Otherwise coffer must refuse and fall back. It must never undefine an index it did not create (global constraint).

**Counter semantics that Task 8 must assume** [TCG Part 1/3 via reference implementation `NV_Increment.c`, https://android.googlesource.com/platform/external/tpm2/+/716a46a/NV_Increment.c; 3rd: Arthur, Challener, Goldman, *A Practical Guide to TPM 2.0*, ch. 11 "NV Indexes", https://link.springer.com/chapter/10.1007/978-1-4302-6584-9_11]:
- On the first increment (while `TPMA_NV_WRITTEN` is clear), a counter starts at **the largest value any counter on this TPM has ever had**, not at 0 or 1.
- So an undefine plus redefine **cannot roll the value back**.
- The probe prints the first value and checks that the second read is exactly one higher.

## R18 risk: empty owner auth

Assume the probe confirms `ownerAuthSet=0`. Then **any process can call `TPM2_NV_UndefineSpace` on coffer's index**, or undefine it and redefine it with an auth value of its own choosing. Undefining needs only owner auth (TCG Part 3, NV_UndefineSpace).

Consequences for Task 8:
- **Verify the public area on every Read.** A redefined index with a different authValue would fail the AUTHREAD/AUTHWRITE check or show different attributes, so this check catches it.
- **Treat a missing index after enrollment as tampering.** A missing index is not "counter = 0". The vault header records that a hardware counter was in use, so its absence is detectable.
- **Rollback stays bounded.** Because of the counter semantics above, an attacker who redefines the index cannot make it show a *lower* value than before. They can only destroy it (denial of service, which is detected).

## Recommendations

- **R17 (device-key route): NCrypt with the Microsoft Passport KSP**, pending the probe.
  - Smaller than WinRT, with no COM, HSTRINGs or async.
  - Documented prompt text and parent HWND, which KeyCredentialManager lacks for desktop apps.
  - Same keys and the same TPM protection.
  - If the probe shows that the `<SID>//…` name format or finalize fails, fall back to KeyCredentialManager through WinRT COM (spec §5 as written).
- **R18 (counter): the TBS NV counter**, provided the probe shows these succeed from a non-elevated process with an empty owner password session:
  - `NV_DefineSpace`, `NV_Increment`, `NV_Read`, `NV_ReadPublic` and `NV_UndefineSpace`

  If `NV_DefineSpace` is blocked for standard users but allowed when elevated, define the index once from an elevated `coffer init --machine-counter` step; Increment and Read stay unprivileged. If the counter commands are blocked outright, or `ownerAuthSet=1`, use the DPAPI-file fallback, flagged `StrengthSoftware`.
- **R19 (NV index): `0x01AC0FFE`**, in the TCG owner range `0x01800000–0x01BFFFFF`. This **amends the global constraint's range**, which names the TPM-manufacturer range.

## How the probe stays safe (R21)

- **No wrong auth, ever.**
  - Every authorized command uses one password session with an empty value.
  - Owner and endorsement steps run only if `TPMA_PERMANENT` says that auth is empty. The probe stops before any authorized command if `inLockout=1`.
  - Every object it creates (primaries, the sealed object, the NV index) is `noDA` / `TPMA_NV_NO_DA`.
  - It never touches lockout, `DictionaryAttackLockReset` or PINs.
- **Cleanup in the same run.**
  - Transient objects are flushed as soon as they have been used.
  - The NV index is undefined only if this run's `NV_DefineSpace` succeeded **and** the public area still matches the probe template, ignoring `WRITTEN`.
  - The NGC key is deleted through the handle this run created, after a name-prefix check.
  - All of these are registered as cleanups. They run when the function returns, on error paths, and on Ctrl-C.
  - Before defining, the probe reads the index's public area. If the index exists, it leaves it alone.
- **Loud failures.** If a cleanup cannot remove something, the probe prints a `LEFTOVER:` line and exits with code 3. For example, `NV_UndefineSpace` (0x122) has its own TBS allow-list entry and could be blocked even when DefineSpace is allowed.
- **`-cleanup` mode** removes leftovers of an interrupted run under the same checks. It deletes only NGC keys named `<SID>//coffer-probe-*`, and undefines `0x01AC0FFF` only if it matches the template.
- **The owner/storage auth that Windows holds is never printed.** `Tbsi_Get_OwnerAuth` output is reduced to status and length, then wiped.
- **Read-only modes.** `-skip-hello` runs the TPM part without a Hello prompt. `-tpm-read-only` runs only GetCapability and ReadPublic. `-skip-tpm` runs only the Hello part.

## Probe output

**To be filled by controller.**

Build:
```
GOOS=windows go build -tags realhw -o C:/Users/iuras/AppData/Local/Temp/claude/s/312620399023/scratchpad/cofferprobe.exe ./cmd/cofferprobe
```

Run from a **non-elevated** terminal, in this order:
1. `cofferprobe.exe -skip-hello`: TPM only, no prompt.
2. `cofferprobe.exe -skip-tpm`: Hello only, one or more prompts. Note whether creation prompted and whether *each* of the two signatures prompted.
3. If either run was interrupted or printed a `LEFTOVER:` line: `cofferprobe.exe -cleanup`. If `NV_UndefineSpace` was blocked non-elevated, run it from an **elevated** terminal. The process exits with code 3 when anything was left behind.
4. If the Hello prompt did not appear or appeared behind other windows, retry run 2 with `-hwnd console`. The default is `-hwnd foreground`; the probe prints both handles and whether each is visible.

Paste the output of each run, and the prompt observations, below.

```
(run 1 output)
```

```
(run 2 output, plus: prompt at create? y/n; prompt at sign 1? y/n; prompt at sign 2? y/n)
```

## Probe output (run by controller 2026-12-12, non-elevated)

### TPM (-skip-hello)
```
    0x01820002
    0x01880001
    0x01880011
  8 NV indices

== GetCapability(TPM_CAP_HANDLES) persistent objects 0x81000000.. (read-only)
  GetCapability(handles): TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
    0x81000001
    0x81000002
    0x81000009
    0x81010001
    0x81800000
    0x81800001
  6 persistent objects

== ReadPublic 0x81000001 (Windows SRK, if persisted) (read-only)
  ReadPublic: TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  type=0x0001 nameAlg=0x000B objectAttributes=0x00030472

== CreatePrimary under TPM_RH_OWNER (empty auth, ECC P-256 storage template)
  CreatePrimary: TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  primary handle 0x80FFFFFF (127ms)

== Create + Load + Unseal a sealed 32-byte object under the owner primary
  Create(sealed): TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  Load: TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  Unseal: TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  unsealed 32 bytes, equal to sealed secret: true
  FlushContext(0x80FFFFFE): TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  FlushContext(0x80FFFFFF): TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS

== CreatePrimary under TPM_RH_ENDORSEMENT (empty auth)
  CreatePrimary: TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS
  primary handle 0x80FFFFFD (126ms)
  FlushContext(0x80FFFFFD): TBS=0x00000000 TPM rc=0x00000000 TPM_RC_SUCCESS

== NV counter at test index 0x01AC0FFF
  NV_ReadPublic: TBS=0x00000000 TPM rc=0x0000008B TPM_RC_HANDLE
  attributes requested: 0x02040014 (COUNTER|AUTHREAD|AUTHWRITE|NO_DA), empty authValue, no policy
  NV_DefineSpace: TBS=0x00000000 TPM rc=0x80280400 TPM_E_COMMAND_BLOCKED (blocked by TBS)
TPM part stopped: NV_DefineSpace failed (see rc above)

(skipping Windows Hello / NGC part: -skip-hello)
cleanup: close TBS context
  Tbsip_Context_Close = 0x00000000
```

### Windows Hello (-skip-tpm)
```
cofferprobe (Plan 2 Task 1 spike) 2026-12-12T12:14:18+02:00

== system
  Windows 10.0 build 26300
  process elevated: false (run this probe from a NON-elevated terminal)
  user SID: S-1-5-21-3921716979-3310199972-3027590894-1001
  HKLM\SOFTWARE\Policies\Microsoft\TPM OSManagedAuthLevel = 5

== Windows Hello: open Microsoft Passport Key Storage Provider
  NCryptOpenStorageProvider = 0x00000000 ERROR_SUCCESS
  provider "Impl Type" = 0x00000003 (3)
  provider "Version" = 0x00010000 (65536)
  provider "Max Name Length" = 0x00000433 (1075)

== NGC key create: S-1-5-21-3921716979-3310199972-3027590894-1001//coffer-probe-1a70360d32430f2b//coffer-probe-1a70360d32430f2b
  NCryptCreatePersistedKey = 0x00000000 ERROR_SUCCESS
  NCryptSetProperty("Length", 4 bytes) = 0x00000000 ERROR_SUCCESS
  NCryptSetProperty("Key Usage", 4 bytes) = 0x00000000 ERROR_SUCCESS
  NCryptSetProperty("NgcCacheType", 4 bytes) = 0x00000000 ERROR_SUCCESS
  GetForegroundWindow = 0x300F6 (visible=1), GetConsoleWindow = 0x0 (visible=0), -hwnd=foreground
  prompt parent HWND = 0x300F6
  NCryptSetProperty("HWND Handle", 8 bytes) = 0x00000000 ERROR_SUCCESS
  NCryptSetProperty("Use Context", 82 bytes) = 0x00000000 ERROR_SUCCESS
  NCryptFinalizeKey: a Windows Hello prompt may appear now
  NCryptFinalizeKey = 0x00000000 ERROR_SUCCESS (4m6.391s)

== NGC key properties
  key "Name" = "S-1-5-21-3921716979-3310199972-3027590894-1001/6c8a2b87-29ad-46cb-9962-4e88df569312/coffer-probe-1a70360d32430f2b//coffer-probe-1a70360d32430f2b"
  key "Unique Name" = "S-1-5-21-3921716979-3310199972-3027590894-1001/6c8a2b87-29ad-46cb-9962-4e88df569312/coffer-probe-1a70360d32430f2b//coffer-probe-1a70360d32430f2b"
  key "Algorithm Name" = "RSA"
  key "Length" = 0x00000800 (2048)
  key "Key Usage" = 0x00000002 (2)
  key "Export Policy" = 0x00000000 (0)
  key "Impl Type": 0x80090029 NTE_NOT_SUPPORTED
  key "NgcCacheType" = 0x00000001 (1)
  key "NgcCacheTypeProperty": 0x80090029 NTE_NOT_SUPPORTED
  key "PinCacheIsGestureRequired" = 0x00000001 (1)
  key "Key Type": 0x80090029 NTE_NOT_SUPPORTED
  NCryptExportKey(RSAPUBLICBLOB) = 0x00000000 ERROR_SUCCESS, 283 bytes
  public key: RSA 2048 bits, e=65537

== sign the fixed challenge twice (RSA PKCS#1 v1.5, SHA-256)
  NCryptSetProperty("PinCacheIsGestureRequired", 4 bytes) = 0x00000000 ERROR_SUCCESS
  NCryptSetProperty("Use Context", 84 bytes) = 0x00000000 ERROR_SUCCESS
  sign 1 at 12:18:25.073: a Windows Hello prompt may appear (note whether it does)
  NCryptSignHash #1 = 0x80280082 (1h48m52.165s), 0 bytes
  NCryptDeleteKey(coffer-probe-1a70360d32430f2b) = 0x00000000 ERROR_SUCCESS
NGC part stopped: sign failed
cleanup: free NGC provider handle
```

Notes: key create prompt answered after ~4 min. Sign #1 returned 0x80280082 after 1h48m: the prompt went unanswered (user away), so determinism is not yet confirmed; rerun -skip-tpm with the user present. The probe key was deleted.
