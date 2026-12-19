# Team sharing: tiered team collections, approvals, and a blind relay server

Status: draft for approval. Project 2 of 3. Project 3 (the Windows desktop
app) builds on the agent and team APIs defined here and gets its own design.

Parent specs: `2026-12-10-local-vault-design.md` and
`2026-12-13-vault-items-v2-design.md`. Every rule in them still holds unless
section 15 of this document changes it. The most important changes are:

- coffer gets network code for the first time, but only in the team module;
- an item lock can now be opened by admins, but only if its owner opts in;
- item locks move to a "lock set" key format (§8.1).

Decisions marked *(designer's call)* are ones the owner delegated ("use the
best approach", "you make the decisions"). Everything else was decided by
the owner in conversation on 2026-12-13. A builder check (a fresh reviewer
reading this as if building it) raised 13 questions. Their resolutions are
folded in here and listed in §18.

## 1. Intent

coffer is moving from one person's vault to a tool for a whole organisation.
The owner gave sizes from 10–30 people to 1–2000, then asked for the design
to scale without limit. Teams may change drastically in size over the
years, so admin arrangements must be **flexible settings, not fixed
numbers**. People must be able to:

- keep a **personal collection** with every feature coffer has today;
- use **team credentials managed by admins**, after an admin approves;
- **share** personal items with each other.

Team credentials come in **tiers**. The more sensitive the tier, the more
it takes to open:

- a normal user always needs an admin's explicit approval;
- an admin also needs approval, from a different admin;
- the top tier also needs real proof of the person: a physical security key.

Anyone can protect a set of items with **their own password**. Admins
cannot open such a set unless its owner switches that on, which is itself a
special, audited operation. When someone receives a password-protected item
in a share, they must set their own password or code before they can open it.

Why: the owner's words were "unbreakable" and "it should never NEVER ever
end up in a data-leak situation". No honest design can promise "never". This
one aims at the strongest standard a design can actually meet:

- **No single failure leaks anything.** None of these, on its own, opens
  anything that person was not already allowed to open:
  - a stolen server, or a stolen laptop;
  - a stolen password;
  - a rogue admin;
  - a rogue server operator.
- **Every leak path needs several independent failures**, and each use is
  detected and attributed.
- **The blast radius of any one failure is as small as possible**: one item
  version, one time window, one person.

Section 13 lists honestly what no design can prevent, and how this one
limits each of those risks.

## 2. Goals

1. **Personal collections, unchanged.** Each user's local vault keeps every
   feature: typed items, field levels, item locks, history, SSH, git, TOTP.
2. **Team collections.** Shared spaces of items, organised under **scopes**
   (a team, department or project). Each item has one of three tiers:
   `standard`, `sensitive` or `top`.
3. **Approval-gated access.** The tier's approval policy (§6.5) says how
   many admins must approve. Which rules are enforced by cryptography and
   which by the server is stated exactly in §6.3. A modified coffer cannot
   skip any rule that §6.3 marks as cryptographic.
4. **Flexible, secure-by-default approval policy.** The number of
   approving admins, grant ceilings, and reason and security-key
   requirements are settings per tier and per scope. They change as the
   team grows or shrinks. The defaults are the most secure that keep the
   owner's rules (§6.5).
5. **Time-boxed grants.** The approving admin sets the duration: one use, a
   number of hours or days, or until revoked. Each tier has a ceiling.
   Revocation is possible at any time, and the server enforces expiry for
   anything it has not already delivered.
6. **Personal item locks for everyone**, in personal collections. They are
   closed to admins by default. The owner may opt in to admin opening (§8).
7. **Sharing** of personal items between people. A shared
   password-protected item forces the recipient to set their own lock
   password or code before it can be opened. Team items are never
   re-shared; access to them goes through requests only.
8. **A blind, silent relay server**:
   - it never holds anything readable, nor any key that alone grants access;
   - it gives no reply of any kind to anyone who does not hold the current
     team knock key.
9. **Membership you can trust.** Joining needs two admins, each comparing
   the newcomer's screen fingerprint themselves. The server cannot add,
   remove or impersonate a member.
10. **A tamper-evident, attributed audit trail**, on every client and on the
    server, co-signed by independent witnesses. It covers who asked, who
    approved, for how long, every use, every revocation and every
    administrative change.
11. **Detection and response.** Alerts on unusual patterns, optional decoy
    items, and a two-admin emergency stop.
12. **Scale without a built-in ceiling.** No part of the design has a fixed
    limit: capacity grows by adding server shards (§10.6). The cost of
    using an item or making a grant does not grow with the team's size.
    Three things grow, and each is bounded by its own size, not the
    team's:
    - changing a group's membership grows with that group;
    - changing a scope's admins grows with that scope's items;
    - rotating the knock key grows with the member count, as a background
      job.

    "Unlimited" is stated precisely: the limit is the hardware deployed,
    not the design. The tested target is §14's scale test.
13. **Resilience.** Laptops keep working offline with what they already
    hold. Each shard has encrypted backups and a standby.

## 3. Non-goals (this project)

- The desktop app. That is project 3; this project delivers the agent API
  and `coffer team ...` CLI commands it will use.
- Browser autofill, mobile apps, a web interface of any kind.
- Directory sync (Active Directory, Entra ID, LDAP, SSO). Membership is
  managed in coffer only. A later project may import from a directory, but
  a directory may never vouch for a member on its own.
- Federation between separate organisations.
- Recovering a forgotten item lock password that was not opted in to admin
  opening.
- Item locks on team items: the tiers do that job (§6.6).

## 4. Anti-goals (failure even if it "works")

- The server, its operator, or anyone who steals it, can read a secret or
  grant access.
- Any single person can open a team item without at least one other person
  having approved it.
- The server answers a stranger in any way that reveals it is coffer.
- A home-made cryptographic primitive, or a home-made secure channel where
  a standard one exists.
- New outside dependencies beyond the Go standard library and
  `golang.org/x/{crypto,sys,term}`.
- Network code in the personal vault, the local agent socket, SSH or git
  paths.
- A guarantee claimed as "cryptographic" when it is a server check, or the
  reverse.
- Marketing words in the documentation. "Unbreakable" and "untraceable"
  are not used. Each guarantee is stated with its exact assumption.

## 5. Approaches considered

### 5.1 How requests and approvals travel

| | Approach | Trade-off |
|---|---|---|
| A | Shared folder on a company file share | coffer itself opens no connections, but it depends on the file share's security and locking. Approvals propagate slowly, and the server-held key part (§6.3) is impossible without a live service. |
| B | Files carried by hand (email, USB) | Works offline, but is unusable for daily approvals across thousands of people. |
| **C** | **A small coffer relay server** | **Chosen by the owner.** It is the only option that can enforce expiry and revocation centrally (§6.3). Its cost is network code, contained as described in §15. |

### 5.2 The encrypted channel

| | Approach | Trade-off |
|---|---|---|
| **A** | **TLS 1.3 from Go's standard library, mutual authentication with pinned keys, post-quantum hybrid key exchange, our own non-HTTP framing** | **Chosen by the owner.** No new code to trust, and a construction auditors recognise. |
| B | A custom protocol on X-Wing (as used by the vault) | The smallest code, but a home-made channel is where real-world breaks happen, and an auditor will flag it. |
| C | The SSH transport from the vendored `x/crypto/ssh` | Mature and post-quantum, but it carries much machinery we would not use. |

### 5.3 "Use a dynamic port so it can't be traced"

The owner asked for a listening port that changes, so the server is
neither traceable nor breakable. That is replaced by a **silent server on a
fixed, deployment-chosen port** *(designer's call; explained to the owner
2026-12-13)*:

- A port scan of all 65 535 ports takes seconds, so changing ports does not
  hide a server.
- The clients must learn the current port, and whatever tells them becomes
  a new target.
- Instead, the server answers nothing at all, not even a TLS handshake,
  until the first bytes prove the sender holds the current team knock key
  (§10.2). A scanner sees a port that accepts a connection and then never
  speaks.

### 5.4 Admin access to password-protected sets

Admins could always open every lock, or never open any. The owner chose:
**never by default; the owner of a set may opt in; opting in and each admin
opening are special audited operations** (§8).

### 5.5 How many admins must approve

When the item key is shared among admins so that one admin cannot open it,
every grant needs that many admins, including a member's grant. The owner's
rule is that one admin approves a member. The owner asked for this to be
**flexible for each team's admin setup, as secure as possible, keeping
their rules**. So the number of approvers is a setting per tier and per
scope, with defaults in §6.5 *(designer's call)*.

## 6. Roles, tiers and the access rule

### 6.1 Roles

- **Member.** Has a personal collection, can be given grants, and can share
  personal items.
- **Scope admin.** An admin for one scope (a department, team or project).
  They approve requests for that scope's items and manage its items.
- **Team admin.** An admin over all scopes. Team admins also manage scopes,
  scope admins and team-wide settings. In every rule below, "the admins of
  a scope" means its scope admins plus the team admins.
- **Witness.** A process, run by a team admin on a host other than the
  server's, that checks and co-signs the logs (§9.3). It holds no keys to
  items.
- **Server operator.** Runs the server hosts. This is not a coffer role:
  the operator gets no keys. The organisation should make sure the operator
  is not also an admin (§13).

A person can be an admin and also a member who uses items. The rules below
apply to the person, whatever hat they wear.

### 6.2 Tiers

| Tier | What it takes | Default approvers `k` (§6.5) | Default grant ceiling |
|---|---|---|---|
| `standard` | `k` admins' grant + the user's usual presence (Windows Hello, Touch ID, fingerprint or PIN) | 1 | until revoked |
| `sensitive` | as `standard`, plus a written reason in the request and in each approval | 1 | 7 days |
| `top` | as `sensitive`, plus each approving admin's and the user's **security key** (touch + PIN). Each grant's end flags the item's underlying credential for **rotation**. | 2 | 24 hours |

**Group grants.** A grant may name a group instead of a person. Every
member of the group then gets the same access. Group membership is
governed like membership itself (§9.1).

### 6.3 Key layout, and exactly what is cryptographic

Each team item has **versions**. Every edit, tier change, scope move or
rotation creates a new version with fresh keys *(designer's call, builder
check Q3)*. Version `v` of an item has three keys:

- **`D_v`, the data key.** 32 random bytes. The version's content is
  AES-256-GCM under `D_v`. The AAD carries the team id, item id, version
  and tier, as in the local vault. Field levels from items v2 apply inside.
- **`a_v`, the admin part.** 32 random bytes, split `k`-of-`N` with Shamir
  secret sharing over GF(2^8), byte by byte, among the `N` admins of the
  item's scope. With `k` = 1, each admin's share is `a_v` itself.
  - Each share is encrypted to that admin's identity key (X-Wing).
  - For `top`, each share is also encrypted to the admin's top-tier key
    (§7.3), so the admin's physical security key is needed to open it.
- **`W_v`, the server part.** `W_v` = AES-256-GCM(HKDF(`a_v`, info = "coffer
  team wrap" ‖ team-id ‖ item-id ‖ v), `D_v`). The server stores `W_v`
  (also under its storage key at rest, §10.5). It gives `W_v` out only
  against a **valid grant**, encrypted end to end to the grantee's key.

Opening version `v` needs `a_v` (from `k` shares) **and** `W_v` (from the
server). The server is the one who checks grants. A grant is valid when:

- it carries `k` approvals, each signed by a different admin of the scope,
  none of whom is the grantee or a member of the grantee group;
- it is within its `not-before` / `not-after` window, under its use count,
  and not revoked;
- for `sensitive` and `top`, every approval carries a reason;
- for `top`, every approval carries a fresh security-key assertion bound to
  the grant's hash.

Every client checks the same rules again before using a grant.

Which rules hold against whom:

| Rule | Against one dishonest person (or a modified coffer) | Against the server alone | Against an admin **plus** the server host |
|---|---|---|---|
| A member without a grant cannot open | cryptographic: no shares, no `W_v` | cryptographic: the server never has `a_v` | `k` = 1: **not held**. `k` ≥ 2: cryptographic (needs `k` shares) |
| An admin cannot open without other admins | `k` = 1: **server-enforced** (the admin holds `a_v`; the server refuses `W_v` without another admin's approval). `k` ≥ 2: cryptographic for `k`−1 other admins, and the server enforces the full `k` | cryptographic | `k` = 1: **not held**. `k` ≥ 2: cryptographic for `k`−1 other admins |
| `top` needs the security keys | cryptographic: shares and deliveries are under top-tier keys | cryptographic | cryptographic |
| Expiry and revocation | server-enforced for anything not yet delivered; see §6.4 for what a delivered version means | — | not held |
| Only the group's members open a group grant (§20, P3-4; decided 2026-12-15) | A member outside the group: cryptographic (the approvers' shares are sealed to the group key, which a member makes and wraps only to members). An admin outside the group: as the admin rows above (they hold their own share, never the group key) | cryptographic: the server never holds the group key or `a_v` | An admin outside the group: as the admin rows above. A member removed from the group: **not held** for the versions granted to the group while they were in it (they kept the old key and the host holds `W_v`; P3-16, known limitations §82) |
| One admin cannot create a member to grant to | cryptographic: membership needs 2 admins' signatures, checked by every client | cryptographic (the server cannot sign log entries) | cryptographic |

This is why the default for `top` is `k` = 2. No single admin, even one who
controls the server host, can open a version of a `top` item that they did
not write themselves. Whoever creates or edits a version knows it, because
they wrote it. For `standard` and
`sensitive`, the owner's rule (one admin approves a member) means a single
admin who also compromises the server host could open that scope's items.
That risk is documented in §13, and §6.5 lets a team raise `k` for those
tiers too.

### 6.4 How a grant is used

1. The member asks: `coffer team request <item> --for 8h --reason "…"`. The
   request is signed and lands in the scope admins' inboxes on the server.
2. Each of `k` admins approves: `coffer team approve <request> --for 4h`. An
   admin may shorten the duration but not exceed the tier ceiling; the
   grant's window is the shortest any approver allowed. Each approver's
   coffer:
   - opens its share of `a_v` (with presence, plus its security key for
     `top`);
   - encrypts the share to the requester's key (for `top`, the requester's
     top-tier key, §7.3; for a group, the group key);
   - signs its approval `{item, version, grantee, not-before, not-after,
     uses, rights, reason, approver}` and uploads it.
3. When `k` approvals are present, the grant is valid. On use, the
   member's agent:
   - combines the shares into `a_v`;
   - fetches `W_v`, then derives `D_v` and decrypts the item;
   - serves it through the usual paths (reveal, copy, SSH, git, TOTP).

   Each use raises the usual presence prompt and is audited on both sides.
4. **Expiry.**
   - For `top` items and one-use grants, the honest agent fetches `W_v` for
     each use and keeps nothing afterwards.
   - For `standard` and `sensitive`, the agent may keep `a_v` and `W_v`
     encrypted in the local vault until `not-after`, so the item works
     offline. At `not-after` it deletes them.
   - **What expiry means against a modified coffer:**
     - It can keep `D_v`, which is content it was already shown.
     - It cannot read any later version: each has new keys, and the server
       will not release them.
     - It cannot read any other item.

     So a grant exposes at most the versions that were current during the
     grant. That is why every edit creates a version, and why `top` grants
     flag the underlying credential (the real password or token) for
     rotation.
5. **Revocation.**
   - Any admin of the scope revokes on the server, and the server stops
     releasing `W_v` at once.
   - An honest agent drops its cached parts at its next contact. Clients
     contact the server at least every 15 minutes while online *(designer's
     call)*.
6. **Rotation.** This means a new version, and also changing the credential
   at its source when the item holds one for another system. coffer lists
   the items to rotate; it cannot change other systems' passwords by
   itself.

**Edits.** A grant states its rights: `use` or `use+edit`. An editor holds
`D_v`, so they create version `v+1`:

- a new `D_{v+1}` and a new `a_{v+1}`, split to the current admin set;
- the server generates nothing.

The editor knows the new version, because they wrote it. The server
accepts a new version only from a holder of a valid `use+edit` grant for
the current version, or from the scope admins in §9.1 operations. It
records which version each grant covers.

### 6.5 Approval policy: flexible, secure by default

Per scope and per tier, two team admins can set:

| Setting | Default | Allowed |
|---|---|---|
| `k`, approving admins needed | `standard` 1, `sensitive` 1, `top` 2 | `standard`/`sensitive`: 1 to `N`−1. `top`: 2 to `N`−1 |
| Grant ceiling | `standard` until revoked, `sensitive` 7 days, `top` 24 hours | any shorter value; `top` never longer than 7 days |
| Reason required | `sensitive`, `top` | may be added to `standard` |
| Security key required | `top` | may be added to `sensitive` |
| Lock-opening approvers (§8) | 2 | 2 to `N`−1 |

Rules that keep this safe as teams change:

- **There must always be someone to approve.** A scope needs at least
  `k`+1 admins (with security keys, for `top`) for a tier to accept new
  grants. If admins leave and the count drops below that, the tier stops
  accepting new grants. Existing grants keep working. Every admin is told
  which scopes are stuck. Team admins count as admins of every scope, so a
  small team can run with only team admins. A change that would leave a
  tier with fewer than `k` admins (an admin removal, a scope admin removal,
  a policy change) is refused outright (§19, P2-7), and the server also
  refuses one that would leave a current version with fewer than its `K`
  share holders who are admins (§19, P2-9).
- **Weakening needs more than strengthening.**
  - Raising `k`, shortening a ceiling or adding a requirement takes 2 team
    admins.
  - Lowering any of them takes 2 team admins with their security keys, and
    every admin is notified. Until security keys exist (plan 4), every
    weakening is refused.
  - `top`'s `k` can never go below 2.
  - Deleting a scope keeps its policies, and a scope re-created under the
    same name inherits them, so deleting and re-creating a scope is not a
    way to weaken it (§19).
- **Changing `k` or the admin set re-shares the current versions** in the
  background, with no one ever rebuilding `a_v`. A re-share keeps or
  raises `K`, never lowers it, and every agent refuses a job that would
  (§19). Until a version is re-shared, a grant of it needs max(policy `k`
  now, its share epoch's `K`) approvals (§19, P2-15). Re-share never
  changes `a_v`: a version that ever had a `K` = 1 epoch stays open to
  whoever held `a_v` then until it is re-versioned (§19):
  - With `k` ≥ 2, at least `k` current shareholders run the share
    redistribution protocol of Desmedt–Jajodia (1997) on the Shamir shares
    over GF(2^8). It is linear, so it needs no new dependency. Old shares
    stop combining with new ones.
  - That protocol is **not verifiable**. The verifiable variants need
    homomorphic commitments over a prime-order group, which byte-wise
    GF(2^8) shares do not allow, and the standard library has no public
    API for that group arithmetic. So:
    - a dishonest old shareholder can hand out bad sub-shares;
    - they learn nothing from it, but they can make the new shares useless
      (a denial of service);
    - that is detected at the next combine, when the GCM check on `W_v`
      fails;
    - the scope's admins then recover by writing a fresh version through a
      normal grant *(designer's call)*. The sub-shares' signatures prove
      who sent which bytes, not which bytes were bad, so a corrupt epoch
      is attributed to its frozen sender set as a whole (and, for a
      grant, to its approvers, any of whom could have sealed a bad share),
      never to one sender (§19, P2-17).
  - With `k` = 1, any one admin encrypts `a_v` to an added admin.
  - The cost grows with the scope's item count. Large scopes are split to
    bound it (§10.6).

### 6.6 What else a team item cannot do

- **No item locks on team items** *(designer's call, builder check Q13)*.
  A team item has many grantees and admins; one person's password would
  shut out the rest. The tiers and `k` do that job.
- **No re-sharing of team items** *(builder check Q9)*. Honest clients
  refuse to share a team item; access goes through requests. A modified
  coffer could copy what its user was granted: §13 covers that.

## 7. Identities and keys

### 7.1 Member identity

When a person joins a team, their coffer creates an **identity**. The
private halves are items in that person's local vault, under the same
hardware-bound protection as everything else. The identity has:

- an **encryption key**: X-Wing (ML-KEM-768 + X25519), as already used for
  recovery and transfer;
- a **signing key**: Ed25519. Signatures stay classical in this project.
  - Go's standard library has no post-quantum signature in a public API
    yet.
  - A future quantum computer could forge signatures, but it could not
    read data recorded today. So the "harvest now, decrypt later" risk
    applies to encryption only, and encryption is post-quantum.
  - The signature format carries an algorithm field, so a hybrid ML-DSA
    signature can be added when `crypto/mldsa` (or an equivalent) is public
    and stable *(designer's call)*.
- a **TLS client certificate**: self-issued, with the Ed25519 key. It is
  checked against the team directory, never against a certificate
  authority.

### 7.2 Security keys (FIDO2)

- Every admin registers **two** security keys, a main and a spare. Members
  who may be granted `top` items register at least one.
- Registration uses the operating system's own WebAuthn API, so nothing is
  added to coffer's dependencies:
  - **Windows:** `webauthn.dll` (`WebAuthNAuthenticatorMakeCredential` /
    `WebAuthNAuthenticatorGetAssertion`). It has the `hmac-secret` / PRF
    extension (`pHmacSecretSaltValues`, `WEBAUTHN_HMAC_SECRET_SALT`).
  - **macOS:** AuthenticationServices, security-key provider. Whether it
    supports PRF must be confirmed in the spike (§16).
  - **Linux:** the OS has no FIDO2 service. coffer will speak CTAP2
    directly over `/dev/hidraw*`: a minimal hand-written client, like the
    TPM and D-Bus clients, and no `libfido2`. This is to be confirmed in
    the spike.
- Each credential requires user verification (the key's PIN) and presence
  (touch), and is created with `credProtect` = user verification required.
- The relying-party id is a fixed per-team string, `coffer:<team-id>`.

### 7.3 Security keys in the encryption, not just as a check

For each registered key, coffer derives

```
P = PRF(credential, salt = SHA-256("coffer top v1" ‖ team-id ‖ member-id))
```

through the PRF extension. `P` wraps (AES-256-GCM, via HKDF) a **top-tier
encryption key**: a separate X-Wing key pair whose private half is useless
without one of that person's security keys.

- An admin's shares of `a_v` for `top` items are encrypted to that top-tier
  key, so opening one needs the physical key plus its PIN.
- A member's `top` grants deliver shares to their top-tier key in the same
  way.
- With two registered keys, the private half is wrapped once under each
  key's `P`.

A modified coffer cannot skip this: without the physical key there is no
`P`, and without `P` there is no share.

## 8. Item locks and admin opening

Item locks (items v2, §5–6) work in personal collections: an item's lock
password is the only key, and admins cannot open it.

### 8.1 The lock-set format (a change to items v2)

To let several items share one lock, and to let an opted-in lock be
escrowed, item locks move to a **lock set** *(builder check Q5)*:

- A lock set has a random 32-byte **set key `L`**.
- The locked fields of every item in the set are encrypted under keys
  derived from `L`, using the items-v2 per-field rules with `L` in place of
  `itemKEK`.
- `L` is wrapped (AES-256-GCM) under `Argon2id(lock password, set salt)`,
  with the items-v2 Argon2id parameters and guessing limits.
- An item lock of today becomes a set of one, converted the next time its
  owner opens it with its password. A vault that holds sets cannot be
  opened by an older coffer (as with items-v2 §38).

### 8.2 Opting in to admin opening

The owner of a lock set may switch on **admin-openable**. It is a special
operation:

- **What it needs:**
  - the set's lock password;
  - the owner's presence (Windows Hello or equivalent);
  - a typed confirmation that names the set ("allow admins to open
    payroll-keys").
- **Where it is recorded:** in the set's history and in the team log.
  Every admin of the owner's scope is notified.
- **What happens:**
  - coffer uploads an **escrow copy** of the set to the owner's scope
    shard. The escrow copy is the set's items, encrypted under `L` as
    above. This is the only case where personal items leave the laptop,
    and the server cannot read it.
  - `L` is split `m`-of-`N` (Shamir, as in §6.3) among that scope's admins
    with security keys. `m` is the lock-opening approvers setting, default
    2 and never below 2.
  - Each share is encrypted to an admin's top-tier key.
  - When the owner edits the set, coffer refreshes the escrow copy.
- **Switching it off** is the same operation. coffer deletes the escrow
  copy and re-keys the set under a fresh `L`, so the shares become useless.
  An admin who opened the set before already knows what it held then.
- **When the scope's admins change**, the owner's coffer re-splits `L` the
  next time the owner opens the set. It asks the owner first.
  - Until then, the server stops serving the escrow copy to removed
    admins.
  - A removed admin who kept their share could still combine it with `m`−1
    current admins. That is collusion among admins, and §13 lists it.

### 8.3 An admin opening an opted-in set

- One admin, the **opener**, starts a signed, time-limited **open request**
  that names the set and gives a reason.
- `m`−1 other admins approve, each touching their security key and entering
  its PIN. Each sends their share to the opener's top-tier key.
- The opener's coffer combines the shares into `L`, fetches the escrow
  copy, and shows the set to the opener only.
- The owner is notified, and the event is in the set's history and the
  team log.
- The set is then marked **opened**. The owner's coffer re-keys it (a new
  `L`, a new escrow copy, new shares) the next time the owner unlocks it,
  so the opener's knowledge ends with what the set held then.

Without the owner's opt-in there is no escrow copy and no shares, so admins
have nothing to combine.

### 8.4 Sharing a locked personal item

When anyone shares a personal item or set that has an item lock:

- the sender opens it with its lock password;
- the item travels encrypted to the recipient's identity key, marked
  **must-lock**;
- the recipient's coffer will not store it, and will not show any of it,
  until the recipient sets their own lock password or code. The same
  Argon2id rules and minimum strength as item locks apply. The item is then
  sealed into a new lock set of the recipient's;
- the sender's lock password never travels;
- the share, its acceptance and the new lock are all audited.

Must-lock is enforced by the recipient's honest coffer. A recipient who has
modified their coffer could open the item without setting a lock. That
risk is accepted: the item was shared with that person on purpose, and §13
says so.

## 9. Team governance: who is a member, who is an admin

### 9.1 The team log

All governance changes are entries in an append-only **team log**. Each
entry is signed by the admins its rule requires. Clients accept only
entries whose signatures check out against the admin set in force at that
point in the log. So the server stores and relays the log, but cannot
write to it. "Admins of the scope" includes team admins.

| Change | Signatures required |
|---|---|
| Create the team (first entry) | **2 founding team admins**, who first compare each other's identity fingerprints in person *(builder check Q2)* |
| Add or remove a member | 2 admins of the member's scope, each having compared the newcomer's fingerprint themselves (§9.2) |
| Add or remove a group member; create or delete a group | 2 admins of the group's scope. Adding members needs max(2, the scope's highest `standard` or `sensitive` `k`) of them (§20, P3-20) |
| Add or remove a scope admin | 2 team admins |
| Add or remove a team admin | 2 team admins. A team can never have fewer than 2. |
| Create, rename, split or delete a scope | 2 team admins. A scope with a live group cannot be deleted (§20, P3-11) |
| Approval-policy changes (§6.5) | 2 team admins (with security keys when weakening) |
| The node set and shard map (§10.6) | 2 team admins |
| Witness keys and the witness quorum (§9.3) | 2 team admins (with security keys when lowering the quorum); the quorum is never below 1 |
| Create an item | 1 admin of the scope (they know what they create) |
| Raise an item's tier | 1 admin of the scope, through an edit |
| Lower an item's tier | 2 admins of the scope; with security keys if it leaves `top` |
| Move an item to another scope | 2 admins: one of each scope, or team admins |
| Mark or unmark a decoy (§11.2) | 2 admins of the scope. Not a log entry: a record signed by both, held by the server and shown only to the scope's admins (§21, P6-13) |
| Alert thresholds (§11.2) | 2 team admins; making a rule less sensitive also needs security keys, so only tightening is possible until plan 4. Not a log entry: a record signed by both, held by the server and shown only to team admins (§21, P6-9) |
| Emergency stop, and undoing it (§11.3) | 2 team admins with security keys. Refused until security keys exist (§21, P6-1) |

Item creation, tier changes and moves are recorded in the scope's shard
chain (§11.1), not in the team log. Clients check the signatures the same
way.

### 9.2 Joining the team

This mirrors the device transfer, which people already know:

1. The newcomer runs `coffer team join <invite-code>`.
   - The invite code is made by an admin. It carries:
     - the front-node addresses;
     - the team-id;
     - the hash of the first log entry;
     - a recent tree head with its witness co-signatures (§9.3);
     - a one-time token.
   - The newcomer's coffer pins all of these, and from them learns the
     node set (§10.6). It never trusts a server or a team on first use
     alone.
2. The newcomer's coffer shows a short fingerprint of their new identity.
3. **Each of the two admins compares it themselves**, in person or on a
   video call where they can see each other, and then signs *(builder check
   Q2: no signing on someone else's comparison)*.
   - For onboarding at scale, an admin may sign a batch, but only of joins
     they compared themselves.
   - The team can appoint more admins for onboarding busy periods, then
     remove them.
4. The newcomer's coffer verifies the team log through proofs, without
   downloading all of it (§9.3).

### 9.3 The log as a verifiable tree, with witnesses

So that verification does not grow with the team, the team log is a
**Merkle tree** (the append-only structure of RFC 6962 / RFC 9162, built on
SHA-256 from the standard library):

- The server publishes a signed **tree head** (size, root hash) after each
  batch of entries.
- A client proves what it needs with **inclusion proofs** (this entry is in
  the log) and **consistency proofs** (this log extends the one I saw
  before). Each proof's size is logarithmic in the log's size.
- A client keeps the **current state** it needs, each part with an
  inclusion proof under a tree head it has checked:
  - the admin set and directory entries for its scopes;
  - the groups it is in;
  - the members it shares with.
- The signature rules of §9.1 are checked on every entry a client relies
  on.

**Witnesses** stop the server from showing different logs to different
people (a fork) *(builder check Q10)*:

- A witness is a `coffer-server witness` process. A team admin runs it on a
  host the server operator does not control. Its key is in the team log.
- It follows the whole log and checks every entry's signatures against
  §9.1. It **co-signs** a tree head only if that head is consistent with
  every head it has co-signed before.
- **A team cannot be created without a witness.** The founders start at
  least one, on a host the server operator does not control. Clients
  accept a tree head only with co-signatures from the **witness quorum**:
  - the quorum is a team setting, at least 1, with 2 recommended on
    separate hosts;
  - lowering it is a weakening change (§6.5 rules).
- A fork would need honest witnesses to co-sign two inconsistent heads,
  which they never do. A witness that sees a rule broken raises an alarm
  to every team admin.
- The shard chains (§11.1) are co-signed the same way: each chain's size
  and root ride in the team log's tree head, so one co-signature covers
  both (§21, P6-3).

**Fresh heads.** A server that stops advancing could freeze a client's view
and hide a removal. So a client accepts a tree head only if its time is at
most 15 minutes old and at most 5 minutes in the future (clock skew). The
server publishes a freshly co-signed head at least every 5 minutes, even when
no entry was added, and a witness refuses to co-sign a head whose time is
more than 5 minutes from its own clock. A client that cannot get a fresh head
treats its team state as stale (the offline rules of §10.7 apply).

The age limit applies only to the newest head a client acts on. Each
witness change needs a head co-signed by both the old and the new witness
quorum, and the server keeps every such handover head. A client that is
behind (or joining, starting from the state after the genesis entry) walks
the handover heads in order. It checks their signatures, quorums and
consistency with no age limit, but still refuses one dated more than
5 minutes in the future. It then checks the newest head, which must be
fresh.

### 9.4 Leaving, and losing a laptop

- **Removing a member**:
  - revokes all their grants and takes them out of every group;
  - re-keys those groups (§10.6);
  - flags for rotation every item version they obtained `W_v` for in the
    last 90 days *(designer's call)*.

  The server records each `W_v` release, so the list is exact against an
  honest server *(builder check Q8)*. A colluding server host is the §13
  risk.
- **Removing an admin**:
  - re-shares every current version in their scopes, in the background
    (§6.5);
  - flags the item versions they obtained `W_v` for, as above.

  Items for which they only held a share are not flagged. With `k` ≥ 2, the
  re-share makes their old share useless, but only for a version shared
  with `K` ≥ 2 for as long as they were an admin. A version that had a
  `K` = 1 epoch while they were an admin (written while `k` was 1, and `k`
  raised later) gave them `a_v` itself, and re-share does not re-key it:
  it stays open to them, with `W_v`, until an admin writes a new version
  (`coffer team edit`, §19). With `k` = 1, the residual risk is
  that they still hold `a_v` and could collude with the server host. That
  is listed in §13, and the scope's admins can rotate those items in bulk.
- **A lost laptop** is a lost device, not a lost person.
  - The person's identity sits in their vault, so it is restored from their
    backup with the recovery key, as today.
  - If the identity cannot be restored, the person joins again with a new
    identity (two admins), and their grants are re-approved.

## 10. The relay server

### 10.1 What it is

`coffer-server`: a separate Go binary from the same repository, with the
same dependency rules. It runs on Linux (preferred: TPM-sealed keys) or
Windows, as a front node, a shard, the log shard, or a witness.

What it stores:

- the team log;
- the member directory, derived from the log;
- encrypted team items, with each version's encrypted shares and `W_v`;
- escrow copies of opted-in lock sets (§8.2);
- requests, approvals, grants, shares and notices: **mailboxes**, all
  signed and mostly end-to-end encrypted;
- its own shard audit chains.

What it can see, unencrypted (metadata):

- who connects and when;
- the opaque item, version and grant ids each request touches;
- sizes;
- each grant's not-before, not-after and use count;
- tiers, scope ids and roles.

What stays encrypted from it:

- item names, field names and contents;
- request and approval reasons;
- share and escrow contents.

*(Designer's call: the server needs tiers and times to enforce expiry and
ceilings; it does not need names.)*

### 10.2 Silence: the knock

Before TLS, a client sends exactly **one fixed-size, 96-byte "knock"**:

```
version (1) ‖ reserved (7) ‖ unix-time-seconds (8) ‖ random nonce (32) ‖ tag (48)
tag = HMAC-SHA-384(knock-key, first 48 bytes)
```

- **The knock key** is a team-wide symmetric key. Because every member
  shares it, a knock does not reveal *which* member is connecting.
- **Who makes and holds it** *(builder check Q6)*:
  - The log shard generates it and gives it to the front nodes over their
    mutual-TLS link.
  - It puts it in each member's mailbox, encrypted to that member's
    identity key. That costs one wrap per member, as a background job.
    Nothing goes into the team log.
- **When it rotates:**
  - every 30 days;
  - at an emergency stop;
  - within an hour of any member removal. Removals in the same hour share
    one rotation.

  Old keys stay valid for 24 hours, so offline laptops can catch up.
- **What a removed member can still do:** pass the knock until the next
  rotation. Mutual TLS refuses them at once, because their key is no longer
  in the directory.
- **How the server checks a knock.** It reads exactly 96 bytes, with a
  3-second deadline, and accepts the knock only if:
  - the timestamp is within ±90 seconds of the server clock;
  - the nonce has not been seen in the last 180 seconds (an in-memory
    cache per front node, bounded per source address);
  - the HMAC verifies in constant time against a current key.

  Otherwise it closes the connection **without sending a single byte**.
  The cost of rejecting a knock is one or two HMACs and one cache lookup.
- **Binding the session to the knock.** After a valid knock, TLS starts.
  Once the handshake completes, both sides send `HMAC(knock-key,
  ExportKeyingMaterial("coffer knock bind", nonce, 32))`. That ties this
  TLS session to this knock.
- **Limits.** Per-source rate limits and a global cap on half-open
  connections apply. Excess connections are closed silently too.
- **If the knock key leaks**, the only loss is silence: the port answers
  TLS to whoever has the key, until the next rotation. Mutual TLS and every
  other check still apply.

### 10.3 TLS

- **Version and key exchange.** `crypto/tls` from the standard library,
  TLS 1.3 only. `CurvePreferences` is set to `X25519MLKEM768` only, so the
  key exchange is post-quantum hybrid.
  - A peer that cannot do it is refused. All peers are coffer, so this
    costs nothing.
  - The certificate signatures are Ed25519, which is classical (§7.1).
- **Authentication.** Both sides present Ed25519 self-issued certificates.
  Verification is custom (`VerifyPeerCertificate` and
  `VerifyConnection`):
  - the server's key must be in the current **node set** (§10.6);
  - the client's key must be a current member's key in the verified
    directory.

  No certificate authorities and no system roots are used.
- **ALPN** `coffer/1`. There is no HTTP anywhere.
- **Framing.** Length-prefixed binary messages, capped at 1 MiB for control
  messages. Item blobs are capped at the vault's item limits. Every message
  is a signed envelope from its author, so messages relayed through the
  server stay attributable and checkable end to end.

### 10.4 The port

One TCP port, set in the deployment's configuration, defaulting to a
randomly chosen high port at install time. Clients learn it from the
invite code and the node set. Moving it is a node-set change.

### 10.5 Server keys and storage

- **Node TLS keys:** each node has its own Ed25519 key, sealed by the
  host's TPM when available (the Linux TPM client already exists),
  otherwise a file readable only by the service account.
- **Storage key**, one per shard: 32 bytes that protect `W_v` and escrow
  copies at rest, sealed the same way.
- **Backups** of each shard are complete and encrypted.
  - The shard's storage key is included only as 2-of-N shares among the
    team admins, encrypted to their top-tier keys. So a restore that can
    release `W_v` needs two team admins with their security keys.
  - A backup without the shares restores the logs and the ciphertext, but
    no `W_v`. The items' admins then re-issue them as new versions.
- **Standby.** Each shard has a standby that receives a signed copy of
  every write. A standby is read-only until 2 team admins promote it.

### 10.6 Scaling out

There is no single node that every operation must pass through, and no
per-use step whose cost grows with the team's size *(designer's call)*:

- **Shards by scope.** Each scope lives on one **shard**: a primary and a
  standby.
  - A shard holds that scope's items, versions, `W_v`, grants, mailboxes,
    escrow copies and its audit chain.
  - Adding capacity means adding shards and moving scopes onto them.
  - Large scopes are split into sub-scopes. That keeps both load and
    admin-change re-sharing (§6.5) bounded.
- **The log shard** holds the team log and the knock key. It sees only
  governance changes, so its write rate grows with joins and admin changes,
  not with use.
- **Each shard has its own storage key**, so compromising one shard's host
  exposes only that shard's encrypted `W_v`. That is still useless without
  shares.
- **Front nodes** accept connections, handle the knock and TLS, and forward
  each request to its shard over mutual TLS between nodes.
  - They are stateless, so any number can run behind a plain TCP (layer-4)
    load balancer, which never sees inside TLS.
  - A knock replayed to another front node gets past its knock check, but
    the session binding and mutual TLS still refuse it.
- **The node set** lists every front node, shard and witness, with each
  one's key and role. It is in the team log, signed by 2 team admins, and
  it is what clients pin *(builder check Q7)*. **The shard map**, which
  scope lives on which shard, is part of it. So no node or attacker can
  redirect a client to a fake node.
- **A compromised front node is in the threat model.** It sees metadata and
  can drop or delay traffic. It cannot read secrets, because `W_v`, shares
  and shares-to-groups are all encrypted end to end to their recipients.
  It cannot forge anything, because every message is signed by its author.
- **Clients cache** their own grants, the directory slices they need, and
  co-signed tree heads. Sync fetches only what changed since the client's
  last tree head and mailbox cursor.
- **Groups** have one X-Wing key pair each, whose private half is wrapped
  to every member. Only a member's agent makes the key, wraps it and
  re-wraps shares to it (§20, P3-4).
  - A grant to a group delivers each approver's share once, to the group
    key. So a grant to 50 000 people costs the same as a grant to one.
  - Removing a member makes a new group key, with one wrap per remaining
    member, and re-wraps the shares of the group's current grants.
  - That cost grows with the group's size and its grant count, not the
    team's. It runs as a background job.
- **Failover.** Promoting a standby takes 2 team admins. Automatic failover
  would need a consensus protocol, which is a large amount of home-made
  distributed code. It is left out on purpose and recorded as a ruling.
  The cost: a shard is read-only until promoted. Cached grants keep working
  meanwhile.

### 10.7 Clients when the server is unreachable

- Local items, SSH and git keep working.
- `standard` and `sensitive` grants with cached parts keep working until
  their not-after.
- `top` items and one-use grants do not work while offline. That is the
  price of server-enforced expiry.

## 11. Detection and response

### 11.1 Audit

- Every client keeps its existing keyed local audit chain, with new event
  types: request, approve, deny, grant used, revoke, share, accept, opt-in,
  admin open, membership change, version created.
- Each shard keeps an append-only Merkle **shard chain** of every
  authenticated action on its scopes. Its tree heads are co-signed by the
  witnesses, like the team log's (§9.3).
- Every client entry about a team item is also sent to the shard, signed by
  the member. So an auditor can see the same use from both sides.
- Admins can export the team history of one item, one person or one scope
  as a signed report for auditors.

*Plan 6 (§21) builds one chain on the single server (P6-2), checked by
the members' own receipts (P6-6); the share, accept, opt-in and admin-open
events come with plan 5 (P6-19).*

### 11.2 Alerts

The server raises alerts to every admin of the scope. Each rule has a
threshold that 2 team admins can tune:

- a member requests many items in a short time;
- a grant is used outside the member's usual hours;
- most of a grant's uses happen just before its expiry;
- the same item is requested repeatedly after denials;
- many failed knocks or TLS refusals from one source;
- a `top` item is used;
- a scope's tier stops accepting grants for lack of admins (§6.5);
- a witness raises an alarm.

**Decoy items** (optional): two admins mark an item as a decoy. Any request
or use of it raises an alert at once, and it is never shown in any normal
list.

*Plan 6 (§21): alerts are signed by the server and capped (P6-8); the
thresholds and their bounds are P6-9; the `top` rule waits for plan 4
(P6-17); a witness alarm keeps its own mail (P6-8); decoys are P6-13; a
wrap or re-wrap that does not open is reported and alerted (P6-15).*

### 11.3 Emergency stop

Two team admins, each with their security key, can trigger it. Then:

- every shard stops releasing `W_v` and escrow copies at once;
- every grant is revoked, and the knock key rotates;
- every client is told, at its next contact, to drop all cached parts and
  lock its vault;
- a rotation list of every item version released in the last 90 days is
  produced.

Undoing the stop takes 2 team admins with their security keys.

*Plan 6 (§21, P6-1): both need security keys, which do not exist yet, so
the stop is refused until plan 4. The rotation list of every version
released in the last 90 days is available now (`coffer team rotate-list
--released`, P6-16).*

## 12. Client side

- The agent gains a **team module**, in a new package tree under
  `internal/team/...`. It is the only code that opens network connections.
  - The local agent socket, the vault file format, SSH and git paths do
    not open connections.
  - The team module reaches the vault only through the agent's existing
    internal interfaces.
- **CLI**:
  - `coffer team join | status | list | request | approve | deny | revoke
    | grants | share | accept | lock-optin | lock-optout | admin-open |
    members | admins | scopes | groups | policy | log | report |
    rotate-list | emergency-stop`;
  - `coffer-server init | serve | witness | backup | restore | promote`.
- **Agent API.** The same operations go on the control socket, for project
  3's app. Approve, deny and every policy change raise their own presence
  prompt, which the app cannot answer for the user.
- **Presence and keys.** Every operation that opens a share, signs an
  approval or log entry, or opens a share from another person raises a
  presence prompt. Operations that touch `top` items, weaken policy, or
  open an opted-in set also need the security key.

## 13. What this design cannot prevent, and how it limits each risk

| Risk | Why no design can stop it | How this design limits it |
|---|---|---|
| An approved person copies or photographs a secret during their grant | They were allowed to see it | Short grants, written reasons, use without display (copy, SSH, git, TOTP), rotation after `top` grants, alerts |
| Malware on an approved person's laptop during use | Whatever can read the screen or memory sees the secret | Per-use presence prompts, items decrypted only on use, secrets wiped on lock (existing §41), screen-capture exclusion in project 3 |
| A modified coffer keeps `D_v` past expiry | Anything once shown can be kept | It gets only the versions current during the grant: every edit is a new version with new keys, and no other item. `top` flags the real credential for rotation. |
| **An admin plus the server host**, for tiers with `k` = 1 | With one approver, the server is the second party (§6.3). A colluding host reads `W_v` from its own storage, so no release is ever logged. | `top` defaults to `k` = 2, and any tier can be raised (§6.5). The server operator must not be an admin. Each shard's storage key is TPM-sealed where possible, so copying the disk is not enough. This risk cannot be detected after the fact, which is why raising `k` is the real control. |
| `k` admins collude; or an admin approves an accomplice | Any `k`-person rule falls to `k` people | Every action is signed and attributed. `top` needs every colluder's security key. Alerts and audit reports. |
| A removed admin keeps an old share and colludes with current admins (re-share pending, or `k` = 1) | They held it legitimately before | Background re-share; bulk rotation; alerts |
| Someone is coerced into unlocking | Cryptography cannot tell consent from coercion | The emergency stop; per-use audit; short grants |
| A recipient bypasses must-lock, or copies a team item, with a modified coffer | Must-lock and no-reshare run on the recipient's machine | Only what that person was given on purpose; shares and grants are audited |
| Metadata seen by the server and front nodes | They must know who may access what, and when, to enforce the rules | Names, fields, contents and reasons stay encrypted; only ids, times, tiers and scopes are visible |
| A flaw in our own code | All code can have bugs | Standard primitives and published protocols only. Every rule is checked by both server and client. An **independent cryptographic review and penetration test** is a release requirement (§16). |

## 14. Testing

- **Unit:** every cryptographic step, against known vectors where they
  exist:
  - `D_v` / `a_v` / `W_v` derivation and wrapping;
  - Shamir split and combine over GF(2^8), and redistribution;
  - approval, grant and log-entry signing;
  - knock MAC, replay cache and export binding;
  - Merkle inclusion and consistency proofs (RFC 9162 vectors).
- **Property tests** for the access rule: for random teams, admins, scopes,
  tiers, `k`, groups and grants, `D_v` is recoverable exactly when §6.3
  says.
  - A harness plays a malicious client that skips every app-level check.
    It must still fail wherever §6.3 says "cryptographic".
  - A second harness plays a malicious server plus one admin. It must
    succeed only where §6.3 says "not held".
- **Policy changes:** raising and lowering `k`, adding and removing admins,
  and dropping below `k`+1 admins. Each re-shares correctly, old shares stop
  combining, and stuck tiers are reported.
- **Server silence:** connecting with nothing, garbage, an old knock, a
  replayed knock, a knock with a skewed clock, or a knock under a retired
  key. Each must get zero bytes back, and the server must close within its
  deadline. A removed member must be refused at TLS at once, and at the
  knock after the next rotation. Fuzz the knock reader and the frame
  reader.
- **TLS:** refuse TLS 1.2, refuse classical-only key exchange, refuse an
  unknown client key, refuse a node key not in the node set.
- **Witnesses:** a forked server is detected; a witness refuses an
  inconsistent head; clients refuse heads below the quorum.
- **End to end**, with real processes and loopback nodes: join, request,
  approve (`k` = 1 and 2), use, expiry, revoke, edit and version, rotation,
  share and must-lock, opt-in and admin open with re-key, emergency stop,
  shard restore with and without shares, standby promotion, adding a shard
  and moving a scope.
- **Security keys:**
  - On Windows, against a real key, with the user present and test-named
    credentials only, which are deleted afterwards. As with Windows Hello,
    the user is told each prompt in order beforehand.
  - Linux CTAP2 against a real key, and a software authenticator in tests.
  - Never a wrong-PIN test on a user's real key, as with the TPM.
- **Race:** `go test -race` on Linux (WSL) for every package, as part of
  the definition of done.
- **Scale:** a synthetic team of 100 000 members, 2 000 scopes on 8 shards,
  1 000 000 items and a 10 000-member group. Pass criteria:
  - using an item, making a grant, sync and log verification stay within a
    small constant of their 1 000-member times;
  - adding a shard raises total throughput roughly in proportion;
  - group, admin-set and knock-key changes complete as background jobs
    whose cost matches §2 goal 12.

  The results are recorded as the design's tested target.

## 15. For auditors: guarantees this project changes

| Earlier statement | Where | Change |
|---|---|---|
| "No network code" (R16); transfers by carried files only | local-vault design §3, §5 transfer channel; items-v2 header | **Changed.** Network code is allowed only in `internal/team/...` and `coffer-server`. It is TLS 1.3 over TCP, with no HTTP and no other protocol. The personal vault, the agent socket, SSH and git still open no connections. Device transfer is unchanged. |
| Non-goals: central server, shared team secrets, admin-assisted recovery, a GUI | local-vault design §2 | Server and shared secrets are **now in scope** (this project). Admin-assisted opening exists only for owner-opted-in lock sets (§8). The GUI is project 3. |
| "No escrow for item lock passwords" | known-limitations §35; items-v2 goal 3 | **Narrowed.** No escrow unless the owner opts in for that set (§8.2). Unchanged for sets that do not opt in. |
| Item lock key derived directly from the password (`itemKEK`) | items-v2 §5–6 | **Changed** to lock sets: a random `L` wrapped under the password-derived key (§8.1). Existing locks are converted when next opened. |
| Personal items never leave the laptop except in backups and transfers | local-vault design | **Narrowed.** An opted-in lock set's escrow copy, encrypted under `L`, is stored on the owner's scope shard (§8.2). |
| Locked items unusable by SSH or git; a desktop-app unlock left to project 2 | known-limitations §36 | Unchanged by this project. Project 3 may add a one-use unlock prompt. |
| Allowed dependencies | local-vault design §3 | Unchanged: the standard library (`crypto/tls` is part of it) plus vendored `x/crypto`, `x/sys`, `x/term`. FIDO2 goes through OS APIs on Windows and macOS, and a hand-written CTAP2 client on Linux. |
| Signature algorithms | — | Ed25519 for identities, approvals, logs and TLS certificates: classical. Encryption and key exchange are post-quantum hybrid. Recorded in the compliance notes, with the migration path in §7.1. |

The known-limitations document gains new sections for the residual risks in
§13, written alongside the code. Each rule's enforcement class
(cryptographic, server-enforced, or not held) is copied from §6.3 into the
auditor pack.

## 16. Delivery order and release requirements

1. **Spike** (throwaway, before the plan is final):
   - Windows `webauthn.dll` MakeCredential and GetAssertion with PRF, from
     a Go program with no cgo, using a real security key;
   - Linux CTAP2 over hidraw, with PRF/hmac-secret;
   - macOS AuthenticationServices security-key PRF;
   - `crypto/tls` with `X25519MLKEM768` only, plus self-issued Ed25519
     certificates and exported keying material.

   The results decide whether any platform needs a different route. Each
   one is recorded as a ruling.
2. Team log, Merkle proofs, witnesses, identities, joining.
3. The server: knock, TLS, mailboxes, storage, backup; then front nodes,
   shards, the node set and the shard map.
4. Team items: versions, `D_v` / `a_v` / `W_v`, approvals and grants with
   `k` = 1, expiry, revocation, rotation lists.
5. Shamir with `k` ≥ 2, redistribution, policy settings.
6. Security keys and the `top` tier.
7. Groups. *Shipped before item 6 (plan 3, ruling P3-1, §20): the
   security-key spike is blocked until the owner has a key, so groups came
   first, without `top`.*
8. Lock sets, sharing and must-lock, opt-in and admin opening.
9. Detection: alerts, decoys, shard chains, emergency stop. *Plan 6
   (§21) builds it before items 6 and 8, as groups were: the emergency
   stop and the `top` alert wait for item 6 (P6-1, P6-17), and the shard
   chain is one chain on the single server until scale-out (P6-2).*
10. Scale test, docs, auditor pack.

**Release requirement:** an independent cryptographic design review and a
penetration test of the server and client, by a party outside the team,
before any real credential is stored in a team collection. Findings are
fixed or documented as rulings.

## 17. Left to the builder

- Wire formats: message types, field encodings, version numbers.
- Storage layout on the server: files or an embedded store written with
  the standard library. No database dependency.
- Default alert thresholds.
- CLI wording and output layout, within the existing CLI's style.
- Shard placement and scope-moving mechanics, within §10.6's rules.
- Sync scheduling details, within the 15-minute contact rule.
- How redistribution jobs are scheduled among admins' agents, provided no
  agent ever reconstructs `a_v`.

## 18. Builder-check resolutions (2026-12-13)

| # | Question | Resolution |
|---|---|---|
| 1 | Two-person rule: cryptographic or server? | §6.3 states the class of every rule. `k` is a flexible setting (§6.5): `top` defaults to 2 (cryptographic against an admin plus the server); other tiers default to 1 (the owner's rule), and a team may raise them. |
| 2 | One person acting as two admins | Two founders with mutual fingerprint checks; both join signers check the newcomer themselves; groups need 2 admins; approvers may not be in the grantee group. Amended by plan 3 (§20, P3-20): adding group members needs as many admins as the scope's highest `k`, at least 2. |
| 3 | `s` fixed per item, so "never cached" did not hold | Every edit or rotation is a new version with new keys; the claim is restated in §6.4 and §13. |
| 4 | Who creates keys for new versions | The creator or editor generates `D` and `a`; the server only stores `W`; uploads need a valid `use+edit` grant or §9.1 rights. |
| 5 | Opt-in did not fit the items-v2 lock format | The lock-set format (§8.1); escrow copy on the shard; the opener combines the shares and the set is re-keyed afterwards; re-split after admin changes. |
| 6 | Knock key versus removed members | Rotation within an hour of removals, every 30 days, and at emergency stop; delivered by mailbox, not the log; the silence test was reworded. |
| 7 | TLS identity with front nodes | A node set in the team log; a front node's compromise is in the threat model. |
| 8 | Rotating everything when an admin leaves | Only versions they obtained `W` for; re-share for the rest. Amended by plan 2 (§19): re-share does not re-key, so a version that had a `K` = 1 epoch while they were an admin also needs a new version. |
| 9 | Re-sharing team items | Not allowed. |
| 10 | Comparing tree heads independently of the server | Witnesses with a co-signature quorum. |
| 11 | Group re-key cost against the scale claim | The claim is restated; the cost is bounded by group size and runs in the background. |
| 12 | Item creation, tier changes, decoys and moves | Added to the §9.1 table. |
| 13 | Item locks on team items | Not allowed; tiers replace them. |

## 19. Plan 2 resolutions: threshold approvals (2026-12-15)

Plan 2 (`k`-of-N Shamir shares, re-share, policies) made the rulings
below. Where one changes a promise made above, the passage above is
amended and points here. The code and
[known limitations §54-§59](../../security/known-limitations.md#54-threshold-approvals-what-the-server-and-clients-check)
follow this section.

| Ruling | Resolution |
|---|---|
| P2-4, final review I-3 | Only strengthening a policy is possible in this release: any weakening is refused by the log rule (`ErrNeedsKeyCheck`), as `top` is (`ErrNotImplemented`). The proposing agent runs the log's rules on its verified state before its presence prompt, so a change the rules refuse gets no prompt and is never sent. |
| P2-7 | A change that would leave any (scope, tier) with fewer than `k` admins (an admin removal, a scope admin removal, a policy change, a scope re-creation) is refused by every client and witness. With exactly `k` admins the tier is stuck: no new approvals, existing grants keep working, admins are told (§6.5). |
| P2-9 | The server also refuses (`CodeReshareFirst`) a log entry that would leave a current version's latest complete share epoch with fewer than its `K` holders who are still admins. `teamlog` cannot see item epochs, so this is server-enforced only: a server that skips it costs availability, never secrecy. It fails closed on an item it cannot read. It skips the items of a deleted scope: no re-share can run for them while the scope is deleted, so counting them would refuse any removal that leaves fewer than `K` of a version's holders as team admins (a compromised admin's included) until the scope is re-created and re-shared; the cost is a re-created scope's version that needs `team edit` (availability only; known limitations §58). |
| P2-15 | A grant needs max(policy `k` now, its share epoch's `K`) approvals from distinct current admins of the scope. Raising `k` ends grants with fewer approvals; members request again. The server binds `K` to its own stored definition of a complete epoch, never to the approvals' claim. |
| P2-17, final review T8 m-1 | Re-share is not verifiable (§6.5). Signatures prove who sent which bytes, not which bytes were bad, so a corrupt epoch is reported with its epoch number, every sender the server froze for it, and the grant's approvers (any of whom could have sealed a bad share to the grantee), as possible sources, blaming none. Recovery is a fresh version (`coffer team edit`). |
| Grants and re-share | A complete grant survives a re-share: it stays valid against the definition of the epoch it was made at, which the server keeps. A pending grant of an older epoch (or version) is dropped and must be approved again at the current epoch. The server completes a pending grant that holds its approvals by itself (at its timer and at start) if an interruption left it pending. |
| `K` = 1-era versions (Task 12 ruling, amended by the final review) | Re-share moves shares but never changes `a_v`. A version written while `k` was 1 gave every admin of that time `a_v` itself, and raising `k` later does not take that away: such a version keeps that exposure (one such admin plus the server host can open it) until an admin writes a new version with `coffer team edit`. There is no automatic re-key. The policy change's description says so where it is shown in full (printed by `team cosign` before its prompt and by `team policy set` after the proposal is sent, listed by `team pending`, kept in the audit record); the OS presence prompt cuts its reason at 48 characters, keeping the scope and tier, so the warning is not in that prompt (known limitations §57). Which current versions are affected is shown by `team list` (a mark per item) and `team status` (a list): the server's item list carries each current version's epoch-0 `K` (follow-up to plan 2; the lowest `K` it ever had, as `K` never goes down). That value is the server's claim, not verified; 0 is unknown and is shown as unknown, never as unaffected (known limitations §57). §9.4 and §18 row 8 are amended accordingly. |
| Re-share never lowers `K` (final review I-1) | Every admin's agent refuses a re-share job whose new `K` is below the old epoch's (it sends no sub-share and derives no share), whatever the server lists. With a lower `K`, the sub-shares would carry more of `a_v` than the old threshold allowed (at `K` = 1, each is its sender's whole share). |
| P2-18 as overturned by the final review (I-1) | Deleting a scope keeps its policies in the team state (a tombstone that every client and witness replays), and a scope re-created under the same name inherits them, so two team admins cannot weaken a policy by deleting and re-creating its scope. The re-creation is refused if the team then has fewer admins than an inherited `k` (P2-7). A name that differs only in case is another scope, with the defaults; the deleted scope's items do not belong to it. |

## 20. Plan 3 resolutions: groups (2026-12-16)

Plan 3 (`docs/superpowers/plans/2026-12-15-team-sharing-3-groups.md`)
built groups (§6.2, §10.6) and made the rulings below. Where one changes a
promise made above, the passage above points here. The code and
[known limitations §80-§84](../../security/known-limitations.md#80-groups-what-the-server-and-clients-check)
follow this section. The plan series was renumbered (P3-1): 1 core slice,
2 threshold approvals, 3 groups, 4 security keys and `top`, 5 lock sets
and admin opening, 6 detection, 7 scale-out.

| Ruling | Resolution |
|---|---|
| P3-1 | Groups come before security keys (§16): the FIDO2 spike is blocked until the owner has a key. Groups refuse `top` everywhere (`ErrNotImplemented`). The seam for plan 4 is the group key's class: `ClassMember` is wrapped to identity keys, `ClassTop` is reserved and refused, and `items.GroupKeyClass(tier)` alone chooses it. |
| P3-2 | `items.Approval`, `items.Request`, store grant metadata, `proto.GrantView` and `proto.PendingGrant` changed in place, with no migration; a cached grant that does not decode is dropped. Testers re-create their test teams. |
| P3-3 | Three log kinds: group create, delete and members, each needing 2 distinct admins of the group's scope (more for an addition, P3-20). A group belongs to one scope, its name is unique there (case-insensitively), its id is 16 random bytes, and a deleted group is a tombstone. A group member must be a member of the scope; an admin role is not enough. One entry adds or removes at most 1024 members. |
| P3-4 (decided 2026-12-15) | Only an agent of a current member generates the group key, wraps it and re-wraps shares to it. The key record is signed by that member; a client accepts it only if the signer is a current member and it names the group's current re-key count in the client's verified state. A member checks its wrap by deriving the public key from the seed. An admin outside the group never holds the private half, so "approvers are not in the grantee group" holds (§6.3 has the group row). Cost: a re-key waits for a member's agent. |
| P3-5 | A group's re-key count starts at 0 and rises by one with every log entry that takes a member out of it (a group removal, or a removal from its scope). Adding members does not re-key: a holder of the current key wraps it to the newcomers. |
| P3-6 | A group grant answers a request a group member signed for that group. The approval binds the group, its re-key count and the key's hash. No approver may be a member of the group, checked at approval, release and use on the state of the time; an approver who joins later ends the grant, and members are told to request again. The requester must be a member at the first approval and need not stay one. The item's scope is the group's scope. |
| P3-7 | Group grants are use only; uses are counted for the whole group; each release records the member; the reason is sealed to the requester and the scope's admins only. |
| P3-8 | Only the requester is mailed. Every member pulls the ids of the group's live grants at each sync, paged at 4096; a cached group grant missing from the list is dropped. A revocation mails the requester only. |
| P3-9 | The first key uploaded for a (group, re-key count) freezes its generator and hash. An attempt not complete within `GroupKeyLife` (1 hour) is abandoned. A key completes when every current member has a wrap and every live grant not approved at that count has re-wraps for each approval; the older counts' keys, wraps and re-wraps are then deleted. A key job is offered to a holder of the latest complete key, or to anyone when there is none. |
| P3-10 | A pending group grant is dropped once its re-key count is no longer the group's, or the group is deleted (`CodeGroupChanged`, retryable). While the current count has no complete key, approvals get `CodeGroupKeyPending`. Complete grants survive a re-key through the re-wraps. |
| P3-11 | A scope with a live group cannot be deleted. A group can be deleted with members, and its grants stop at once. A re-created scope has no groups. |
| P3-12 | Group private keys are never stored: a member fetches its wrap when it needs the key and wipes the key after use. Cached grant parts and offline use work as for personal grants. |
| P3-13 | At most 256 wraps per upload, one grant's re-wraps per list, 64 jobs per list; one store file per wrap batch, never rewritten. A 10 000-member re-key is about 40 frames (measured: 40 frames, 3.03 s). |
| P3-14 | Key and wrap jobs run from the agent's background sync after the re-share jobs, only while the vault is unlocked, with no presence prompt, audited as `team-group-key`. |
| P3-15 | A group grant needs max(policy `k`, epoch `K`) admins of the scope outside the group. Fewer is reported (`team groups`), not prevented by the log. |
| P3-16 | A removal flags nothing for rotation (rotation lists are plan 6) and does not rotate the knock key. **Residual risk:** a removed member kept the old key, so with the server host they can open every version granted to the group while they were in it; this rule is server-enforced only. The remedy is a new version (`coffer team edit`). Plan 6 flags those versions for rotation (§21, P6-16). |
| P3-17 | `State.Clone` shares each group's member map; writes copy the one map they change. |
| P3-18 | An older key whose generator left the group: until the new key completes, members cannot use uncached grants that depend on it, and the client says the group is being re-keyed. Narrowed by T8-1 below. |
| P3-19 (decided 2026-12-15) | When no current member holds a wrap of the latest complete key (everyone who held it was removed), the server revokes the group's live grants, mails each requester, and offers the key job to any member. A whole-group rotation costs a re-request. |
| P3-20 (decided 2026-12-15) | A group entry with any addition needs max(2, the scope's highest `standard` or `sensitive` `k`) distinct admin signatures of the scope; a removal-only entry needs 2. Every client and witness enforces it. Without it, 2 admins could add an accomplice to a group and open an item whose policy needs 3 approvals. |
| PF3-1 | A pending log entry collects co-signatures until its signature rule passes, and only then is appended. `teamlog` reports a shortfall as `SigsError{Have, Need}`; each co-sign raises its own prompt naming the signatures so far and the count needed; `team cosign` prints "Co-signed: H of N signatures". Kinds that need 2 behave as before. |
| PF3-2 | The CLI draws a new group's id once and sends it to both the preview and the real run, so they agree. |
| PF3-3 | Prompts and previews for group changes show each checked value on its own line (change, scope, group id, signatures needed, "re-keys the group" for a removal, each member's fingerprint), ahead of quoted names. A prompt names at most 8 members, then "+N more". A group approval's preview shows the group id, member count, re-key count, key hash and the group name. |
| PF3-4 | A group approval does not check that the requester is still in the scope; each release checks the releasing member instead (scope and group, in the server's current state). A requester who leaves does not end the grant for the group. |
| PF3-5 | The server's completion cache includes the group's latest complete re-key count, so a key completion (which adds no log entry) is seen; the two group codes are never cached; group drops go through the one grant-drop path. |
| PF3-6 | Approvability uses Need = max(policy `k`, epoch `K`); `team groups` has no epoch, counts against the policy `k`, and says so. |
| PF3-7 | The agent persists a grant's group with the field, in the same change. |
| PF3-8 | Pre-flight pins (codes, message types, output wording, fixtures, fuzz targets). |
| PF3-9 | `team request --group` raises no prompt and prints no preview, like any request: the approval is the gate. |

**Rulings made during the build.** These were made while plan 3 was
built, and bind as the ones above do.

| Ruling | Resolution |
|---|---|
| More than 16 signatures | A log entry carries at most 16 signatures, so a group addition in a scope whose `k` is above 16 is refused (fails closed): such scopes cannot add group members. Removals still work. |
| T7-1: orphaned grants | A group grant needs re-wraps at a new re-key count only if it opens from the latest complete key. When a new key completes, every group grant neither approved at that count nor re-wrapped to it is revoked as orphaned (its requester is mailed), so no dead grant can block a later re-key. Cost: a grant frozen by an approver who joined the group during a re-key is lost and must be requested again. |
| T7-2: bounded completion check | The completion check is bounded (a store index, dead grants revoked once, an upload that stores nothing refused without a scan), so the work under the server's lock stays small; measured about 35 ms on the last batch of a 10 000-member re-key. |
| T7-3: a malicious generator | A group member acting as generator can upload wraps or re-wraps that do not open. This is an accepted limit of plan 3: an insider denial of service, attributable (each wrap and re-wrap is signed by its maker), detected by the recipients (a member checks its own wrap; a grant that does not open names the wrapper or re-wrapper and the key's generator). Remedy: remove the member. If the group then stalls (no remaining holder's wrap opens, so nobody can re-wrap), the server falls back after `GroupKeyLife`: the key job makes a fresh key with no re-wraps, and the grants it cannot re-wrap are revoked when it completes, each requester mailed; requesters request again (final review I-1 below). Admins can also delete the group and create it again. Items stay with their owners and nothing is disclosed. Any holder of a complete key, not only the generator, can likewise upload a newcomer's wrap first (the server keeps the first), locking the newcomer out until the next re-key; also attributable, since the wrap is signed. Detection at upload is a plan 6 follow-up (known limitations §81); plan 6 rules it impossible at the server and moves it to the recipients' reports (§21, P6-15). |
| T7-4: abandoned generator | After an attempt is abandoned, its generator is not offered the next attempt at that re-key count for one `GroupKeyLife` while another eligible member exists, so one fast-polling member cannot hold the group not ready. Cost: slower recovery when only that member is online. |
| T7-5: a start in the future | An attempt whose start is in the future (a clock set back) counts as expired and is abandoned: fail safe. |
| T8-1: older keys | A key at a re-key count below the group's current one is accepted for opening and re-wrapping a grant when that grant's approvals pin its hash; its generator need not be a current member. A member's own wrap of it is accepted when it opens to the pinned public key. The current count's key still needs a current-member generator (a generator leaving always raises the count). Without this a generator who left would stall the group for good; the removed generator already held the seed, which is why the re-key happens. |
| T8-2: clock-skew grace | A key job re-wraps grants that expired up to 10 minutes ago by the member's clock, so a slow clock does not leave a grant the server still counts as live without re-wraps. Cost: a few extra re-wraps. |
| T8-3: older re-wraps | At a re-key count below the current one, a re-wrap is accepted without its re-wrapper being a member when it binds to the grant (team, grant, item, version, approver, group, count, key hash) and to the key at that count. A key at that count is trusted if the grant's approvals pin it (T8-1) or the grant's re-wraps name it and their combined shares open the item. Integrity comes from the item's authenticated encryption: a forger cannot make valid shares. |
| T8-3a (amends T8-3) | The open check runs only where `W_v` is at hand (a use; a key job for a cached unlimited grant); fetching `W_v` would count a use. Elsewhere bound older re-wraps, including those of members who have left, are accepted unchecked and re-wrapped onward; garbage is **detected at use, not prevented**, and the use names the re-wrappers and the key's generator. Confidentiality is unchanged. Follow-ups for plan 6: a commitment to `a_v` so re-wraps can be checked without `W_v`, provenance beyond one hop, and an audit record of unchecked onward re-wraps. Plan 6 adds the commitment, which makes the other two moot (§21, P6-15). |
| Lagging state is not tampering (Task 11) | A group key signed by someone who is not a member in the client's verified state may come from a member added since its last sync. The approve path and `team groups --keys` refresh the state once before refusing; a key above the state's re-key count reads "group changed, sync and try again". A key signed by someone never in the team, or under a departed member's id with a bad signature, is refused; so is an older key, wrap or re-wrap accepted on a pin (T8-1, T8-3) whose signer has left the team and whose signature does not verify against the key history of the verified log, or whose signer was never in the team (final review I-2). Other paths (use, jobs) do not refresh and can see one spurious refusal until the next sync. |
| I-1: a stalled re-key falls back (final review) | When a key job from the latest complete key has been offered for `GroupKeyLife` with no key stored (every remaining holder fails to open its wrap, e.g. after a malicious generator was removed), the server offers the key job from no earlier key to any member: a fresh key with no re-wraps. When it completes, the grants it did not carry are revoked as orphans (T7-1) and their requesters mailed. The server logs the fallback. The wait is kept in memory: a restart starts it again. Cost: holders who are only slow for more than an hour after the first offer also trigger it, and grants that could have been re-wrapped are revoked. |
| I-2: departed signers checked (final review) | An older key, wrap or re-wrap whose signer has left the team is checked against the key history of the verified log (removed members' keys included). A bad signature, or a signer never in the team, is refused. A name whose signature failed or was not checked is marked "(unverified)" in errors and audit records. |
| I-4: bounds against the server (final review) | One group grant listing holds at most 65 536 ids in at most 1024 pages (more is refused, and drops nothing from the cache); one key job fetches at most 16 384 grants (more skips the job, audited). |
| M-4: revoking a group grant (final review) | The requester may revoke a group grant only while it still holds it (a member of the group and its scope); the scope's admins always may. |
| M-6: re-key count limit (final review) | A removal that would raise a group's re-key count to 0xffffffff, the protocol's "latest" and "none" marker, is refused (fail closed): delete and re-create the group. |
| Log replay cost (Task 11) | Verifying the log applies each entry to a copy of the whole state, so the cost grows with entries × members. Measured at 10 000 members: server start about 17 s, a client's first sync about 16 s, a new witness about 45 s. Not a groups regression and not a local fix: deferred to plan 7 (scale-out). |

## 21. Plan 6 resolutions: detection (2026-12-17)

Plan 6 (`docs/superpowers/plans/2026-12-17-team-sharing-6-detection.md`)
builds detection (§11, §16 item 9) before security keys (item 6) and lock
sets (item 8), and makes the rulings below. Where one changes a promise
made above, the passage above points here. The code and
[known limitations §85-§89](../../security/known-limitations.md#85-the-shard-chain-what-it-proves)
follow this section. Each ruling took the most secure option open
without a security key.

| Ruling | Resolution |
|---|---|
| P6-1 | **The emergency stop is refused until plan 4.** §9.1 and §11.3 require two team admins' security keys for the stop and for undoing it, and none exist. As R11 and P2-4 refuse key-gated changes, the log kinds `emergency-stop` (16) and `emergency-resume` (17) are reserved and every client and witness refuses them with `ErrNeedsKeyCheck`; `coffer team emergency-stop` refuses before any prompt. Plan 4 changes only those two rules. Rejected: a stop with presence only, which two compromised admins could trigger for good while the undo stays key-gated. Cost: no coercion response until plan 4 (§13 row unchanged); the stop's rotation list exists now (P6-16). |
| P6-2 | **One shard chain, on the single server.** There are no shards yet (§10.6, plan 7). The one server keeps one chain. Its id is derived from the team id, SHA-256("coffer chain log\0" ‖ team id), not from the server's node key. — Why: a chain reference may never disappear from the heads (P6-3), and two admins may replace the log node's key with a node set; an id tied to that key would make every later head a "chain rollback" to the witnesses and clients, with no recovery. A head's chain ids must be known ids of the team (today only this one). Plan 7 gives each shard its own chain and id. |
| P6-3 | **The chain rides in the log's tree head.** `TreeHead` gains a list of chain references (shard id, size, root), changed in place with no migration (P2-1). One co-signature, one freshness rule and the handover heads cover both, so a chain head cannot be confused with a log head: there is no separate chain head. A witness checks that each chain only grows (a consistency proof from the chain it co-signed last) and that its id is a known chain id of the team (P6-2); it cannot see the records, so it checks append-only, never meaning. A client refuses a head whose chain is shorter than in the head it accepted before. Chain growth alone does not make a new head: a record is covered within `RepublishAfter`. |
| P6-4 | **What the chain records:** accepted versions, requests, approvals, completed grants, releases of `W_v` (with the member), revocations, denials (P6-11), member audit events (§11.1), group keys, wraps and re-wraps, settings (P6-14), each member's first fetch of each version (`fetch`, amended by Task 8: for every item and every member alike, never again for the same member and version), alerts (P6-8: in alert batches, or a record of their own), rotation flags and bad-wrap reports. Large objects are recorded by their SHA-256 digest (an alert batch by its commitment root, P6-8 as amended by Task 11 fix round 1). The record is written before the response; if it cannot be written, the action is refused (fail closed). Chain kinds 16 (`alert-batch`) and 17 (`fetch`) are added in place with no migration (P2-1). |
| P6-5 | **Chain storage:** one atomic file per record, as the log's entries; leaf hashes in memory; kept for good. Cost: disk grows with use (plan 7). |
| P6-6 | **Receipts: detection, not gating (N12).** `PostAudit` and `GetVersion` return the record's chain index (for `GetVersion`, the version's own record, which the member may read once its fetch is recorded, P6-7). The client keeps up to 4096 pending receipts in its persisted team state and, at sync, checks each one whose index the published head covers: the record must be its own event (or the version it fetched) and must be included. One not covered 15 minutes after it was made, or not matching, is a "missing record": audited locally and shown by `team status`. Uses are not blocked. No receipt names an alert batch, so the alert batch interval (P6-8) does not bear on the 15 minutes; it is shorter all the same. |
| P6-7 | **Who reads chain records** (amended by Task 8): a member, the records it acted in or that were about it, and the version records of its scopes' items that it wrote, fetched or requested (its own `fetch` or request record proves it, from the whole chain written), except that alert, setting and flag records, and another member's bad-wrap report, are read only by admins of their scope (team admins for team-wide ones) even when they name the member; a record the caller may not read, or that does not exist, is left out of the answer, never a request error; a scope admin, every record of its scopes; a team admin, every record; no one, an alert batch (its alerts reach the admins by mail); a witness, none (sizes, roots and proofs only). The rule is the same for every item, so what a member reads tells a decoy from no other item; it replaces Task 8's first rule (a decoy's version record readable only once a decoy alert named the member), whose readability flipped at the alert. |
| P6-8 | **Alerts.** Signed by the server's node key (domain `team/alert`), sent as `MailAlert` (8) to every admin of the scope (team admins included), or to the team admins when the rule has no scope. Critical mail, but at most 256 waiting per admin: at the cap the oldest waiting alert is evicted (never a request, an approval or the new alert); at a full mailbox an alert evicts only the oldest alert from the server, and if the admin holds none it is not delivered and is counted as dropped. Each alert is signed per admin and carries the number of alerts dropped for that admin since the server started (counted when it is sent), so an insider cannot fill the quota and then act unseen; every alert stays in the chain. The rate rules (1 to 5) send one alert per (rule, scope, subject, item, source) per hour, the next one counting the suppressed ones; the hour is kept in memory and applied when the alert is raised. Events (a stuck tier, a decoy, a bad wrap, a setting change) are each raised every time. **Alert batches (amended by Task 8).** An alert about a member (one with a subject: rules 1 to 4, a decoy, a bad wrap, a refused setting) is queued with the time of the action and sent with the next batch: once per batch interval (the head interval, 4 minutes, by the clock alone) the server writes exactly one `alert-batch` record, even when it holds none, then mails the alerts it holds (amended by Task 8 fix round 2): the batch itself (up to 8 alerts other than decoy alerts, up to 4096 decoy alerts, the high-water index, the carried count, and each rule's count not yet named in an alert) goes to a server-only file, written and synced first, and the chain record holds only a fixed-size body, high-water index ‖ the batch's commitment root (40 bytes; 224 bytes with the header; amended by Task 11 fix round 1: the root replaces the SHA-256 of the batch, and the carried count moves into the batch). The commitment is a Merkle tree (RFC 9162 hashing) of 8192 leaves: one per alert, one for the overflow counts and one for the rest of the batch (high-water index, carried count, log size, exclusions), each the hash of a label, a per-leaf salt and its content, at slots drawn from a random 32-byte seed the batch file keeps; every other subtree's root is a keyed hash of the seed. So the server can prove one alert, or the counts, to a report's maker (its leaf's salt and path) and reveal nothing else of the batch: not the other alerts, how many there are or where. No one reads a batch through the chain proofs (`ChainProofs`), so nothing a member or witness checks is lost, and the leaf still commits to the batch; a server whose latest batch file was lost or no longer matches its record still starts, judging re-derived uses' admin roles at load, and sends the team admins an `alert-batch-lost` alert (rule 12, no subject); a retention prune must never remove the latest batch file (amended by fix round 3). Under the server lock the batch instant writes only the file and the record; the alerts are signed and mailed after the lock is released, and each mail file is written and synced outside the store's lock (its place reserved, then marked written, so the mailbox caps stay exact), so no request waits on them. After its mail the batch is marked delivered; at load a latest batch with no mark is mailed again (its alerts may arrive twice, never not at all). Each alert's chain index names that batch record (the order is queue, batch record, delivery; a batch whose record fails is still delivered, naming no record). Decoy alerts go first in every batch and are never dropped: they are coalesced per (member, decoy) (keeping the first use's time, the last use's named in the note), so at most members × decoys wait, and every waiting one goes in the next batch (at most 4096 per batch; the rest wait, still first). Other alerts past their 8 slots wait for the next batch (counted in it); past 32 waiting, such an alert is counted in its rule's overflow, recorded in every batch until the rule's next alert names it, and a repeat of a waiting alert is counted in it. A batch carries a high-water chain index, never past the record of a decoy alert not yet sent: at load the server re-derives the decoy alerts of the fetch, request, approval, release, version and bad re-wrap report records past the last batch's, so a crash before the batch loses no decoy alert of a use that wrote a record (it may send one twice); one of a use that wrote none (a refused probe, a repeat fetch, a report only counted) is lost, as the other queued alerts are. So the chain's growth and the server's work at a member's action are the same whether or not it raised an alert: a member cannot learn that an alert names it, or that an item is a decoy, from its responses, their timing or the co-signed chain size. Cost: alerts about members arrive up to one interval later; one record per interval (360 a day: about 81 KB a day and 29 MB a year of chain records, 4.2 MB a year of leaves in memory, plus one server-only batch file per interval, which a retention period may prune apart from the chain); no extra head (chain growth alone makes none, P6-3) and no extra witness work (one consistency proof per head, as before). Alerts with no subject (a stuck tier, refused connections, a setting change) are recorded in a record of their own and sent at once. Every alert is recorded in the chain. A witness alarm keeps its own `MailAlarm` path, which already reaches every team admin (rule 8). Alerts are server-enforced only: a dishonest server can withhold them. |
| P6-9 | **Alert thresholds** are a setting signed by 2 team admins and held by the server, not a log entry, so members and witness operators do not learn them. Each threshold has bounds, and no rule can be turned off. **Only tightening is possible until plan 4**, as P2-4 does for policies: a threshold watches the admins too (§13, "`k` admins collude"), so two of them must not be able to loosen what watches them without security keys. Every change alerts all team admins. Cost: a too-tight value stays until plan 4; the cooldown and the cap bound the noise. Defaults and bounds are in the plan (Task 6). |
| P6-10 | **Usual hours** are UTC hour buckets of the server's own release times for that member over 30 days, never a time a client claims. |
| P6-11 | **Denials reach the server.** `team deny` sends a deny signed by the admin (domain `item/deny`), recorded in the chain and counted for the "requested after denials" rule, once per (request, admin). The requester is still not told. If the server cannot be reached, the denial is local only and says so. |
| P6-12 | **Refused connections** are counted by a transport callback that runs after the connection is closed and sends nothing, in a table of at most 4096 sources; alerts go to the team admins. |
| P6-13 | **Decoys** are a setting signed by 2 admins of the item's scope and held by the server, not a log entry (every member replays the log and witnesses read it, §43): the §9.1 rule is checked by the server and by each admin's client when it reads the setting back. A decoy is never sent to anyone but its scope's admins: the server leaves it out of the item list for everyone else, and marks it for the scope's admins, whose `team list` leaves it out too (`team decoys` lists them, and edits by name still work). Any request for it, approval, use (`W_v` release) or version fetch by anyone not its scope's admin raises an alert, sent with the next alert batch (P6-8 as amended, not at once). An approval of a group grant of a decoy is refused, with the error of any approval that makes no valid grant (final review M4): the group's key jobs would fetch it and raise false alerts, and its grant list would show it. Responses, their timing and the chain records the use writes are those of a normal item (P6-7, P6-8 as amended), so the requester is not tipped off. The server host can tell decoys (it holds the storage key). |
| P6-14 | **Settings** (decoy marks, alert thresholds) carry a sequence number one above the current one; each admin signs the same body (domain `team/setting`); the server applies it when the rule's signers are complete, keeps the signatures, and drops an incomplete one after `PendingLife`. |
| P6-15 | **Bad wraps and re-wraps (T7-3, T8-3a).** The server cannot open a wrap or re-wrap, so detection at upload is impossible. Instead: the signed version carries a commitment to `a_v` (SHA-256 with a label, the team, item and version; changed in place); a use checks it before fetching `W_v`; a key job checks the combined re-wrapped shares against it before re-wrapping onward and refuses garbage. A recipient whose wrap does not open, or a key job that finds garbage, sends a signed report; the server alerts the scope's admins naming the reporter and the signers, blaming none (P2-17), and does not abandon the attempt on a report. The key job's check holds `a_v` only inside `items`, wiped at once: the exposure T8-3a's open check already has (§17's rule is about re-share jobs). With every hop checked, "provenance beyond one hop" and "an audit record of unchecked onward re-wraps" are moot. |
| P6-16 | **Rotation lists (§9.4, P3-16).** At a removal the server flags: for a member removed from the team, every version they obtained `W_v` for in the last 90 days; for an admin, the same, plus each current version of their scopes that had a `K` = 1 epoch (§19); for a member removed from a group or from a scope, every version with a complete grant to the group whose window overlapped the last 90 days, whether or not they fetched it (over-flagging is safe). A flag is resolved when a newer version is written. `team rotate-list --released` lists every version released in the last 90 days (§11.3's list). Complete grants and their release records are never deleted. The server cannot re-version items (it has no plaintext): rotation stays `coffer team edit`. |
| P6-17 | **The `top` alert** (rule 6) is reserved and never raised until plan 4 builds `top`. |
| P6-18 | **Audit reports** hold the chain records the exporting admin may read, each with its inclusion proof, under a published co-signed head, signed by the admin (domain `team/report`). `coffer team report verify` checks them. A report proves the records were in the server's co-signed chain, not that the chain holds every action: a server can leave out an action no member receipted. **Amended by Task 11 fix round 1.** The alerts about members a report holds, and a team admin's overflow counts, are each proven in their batch's chain record (P6-8 as amended: the record and its inclusion proof, and the alert's salt and path to the record's root); a batch whose file was lost or changed is the server's word, and only team admins are told of one. Every page of the server's answer is signed by its log node (domain `team/report-page`) over the team, the requester, the filter, the head, the page's request and cursor, and the hash of its entries; the report keeps the pages and their signatures, and `verify` checks that they chain from the first request to the head's chain size, each signed by a log node of the head's size. So a record left out of a report is the server's doing or its maker's, and which can be told; completeness is still not proven (the server chooses what it serves), and `verify` says so. The cursor inside a batch is an opaque token, keyed by the server and bound to the caller, the filter and the batch. A report's head is judged with the log nodes, witnesses and quorum of its own size, and a report made before its head is refused. |
| P6-19 | **Local audit.** A sync that applies a log entry changing this member's scopes, groups or admin roles is audited. The share, accept, opt-in and admin-open events of §11.1 come with plan 5. |
| P6-20 | **TPM sealing of the server's keys** (deferred "to plan 6" by plan 1's old numbering) is not detection and needs a TPM the tests may not use; it moves to plan 7 (known limitations §42). |
| P6-21 | **Numbers:** log kinds 16 and 17 (P6-1); request types 38 to 44; mail kind 8; no new error code; domains `team/alert`, `team/setting`, `team/bad-report`, `team/report`, `team/report-page` (Task 11 fix round 1), `item/deny`; audit kind `team-alert`. |
| P6-22 | **Pending settings** (a setting that waits for its second signature) are kept in the server's memory only. A restart drops them, and the admins sign again: a setting changes nothing until it is complete. |
| P6-23 | **History at load.** The server rebuilds its per-member release history (P6-10), its chain indexes and its decoy and threshold settings from the store at load. Alert cooldowns and refusal counts are not persisted (P6-8, P6-12): a restart can repeat one alert per key. |
