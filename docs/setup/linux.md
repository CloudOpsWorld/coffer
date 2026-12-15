# coffer on Linux: setup

coffer runs unprivileged. On Linux it uses, when they are available:

- the **TPM 2.0** (`/dev/tpmrm0`): it seals the vault's device secret and
  holds your rollback counter (one NV counter index per user). At each
  unlock the TPM releases (unseals) the secret into the agent's memory if
  the passphrase-derived authorization is right; it protects the secret at
  rest, it does not keep it inside the chip
  ([known limitations §6](../security/known-limitations.md#6-limits-of-memory-wiping-in-go));
- **fprintd**: a fingerprint confirms each use or change of a secret;
- a **presence PIN**, checked by the TPM and asked through **pinentry**,
  when there is no fingerprint reader;
- **systemd-logind**: the vault locks when the screen locks or the machine
  sleeps.

Without them coffer still works, passphrase-only; confirmations then ask
for the vault passphrase in the terminal of `coffer agent`. `coffer status` shows what is in use (`device:`,
`presence:`, `counter:`) and one `fallback:` line per missing piece. The
components and their failure modes are listed in
[runtime OS components](../security/runtime-os-components.md); the limits
in [known limitations](../security/known-limitations.md). **Not everything
here has been run yet**: the TPM paths have been tested only against fakes
and (partly) a Windows PC's TPM, the swtpm tests are pending, and
fingerprint, pinentry and screen-lock have not run on a real Linux desktop
([verification status](../security/verification-status.md)).

All the steps below that need `sudo` are one-time machine setup. Nothing
in coffer itself runs as root.

## 0. Install

Download `coffer_<version>_linux_amd64.tar.gz` (or `linux_arm64`) and
`SHA256SUMS`, check the archive
([checking a download](verifying-a-release.md)), then:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf coffer_<version>_linux_amd64.tar.gz
./coffer_<version>_linux_amd64/install.sh     # into ~/.local/bin; --prefix DIR for another
```

There is no Linux desktop app yet. The team server is a separate archive,
`coffer-server_<version>_linux_<arch>.tar.gz`.

## 1. TPM access: group `tss` or a udev rule

`/dev/tpmrm0` normally belongs to group `tss` with mode 0660. If you cannot
open it, `coffer status` shows

```
hint:   the TPM (/dev/tpmrm0) is not accessible to you: add yourself to group tss ...
```

Check:

```sh
ls -l /dev/tpmrm0          # crw-rw---- 1 tss tss ... /dev/tpmrm0
id -nG | tr ' ' '\n' | grep -x tss
```

**Option A: group `tss`** (most distributions ship the rule that gives the
device to `tss`, in the `tpm2-tools` / `tpm-udev` packages):

```sh
sudo usermod -aG tss "$USER"
# log out and back in (or reboot) for the new group to apply
```

**Option B: a udev rule** that gives the device to whoever is logged in at
the machine's seat (systemd `uaccess`), without a group:

```sh
echo 'KERNEL=="tpmrm[0-9]*", SUBSYSTEM=="tpmrm", TAG+="uaccess"' |
  sudo tee /etc/udev/rules.d/70-coffer-tpm.rules
sudo udevadm control --reload
sudo udevadm trigger --action=add --subsystem-match=tpmrm
```

Use `/dev/tpmrm0` (the kernel resource manager), never `/dev/tpm0`.

**What this access allows.** Anyone with TPM access can use the TPM's
owner hierarchy, which on most machines has no password. That includes
deleting NV indices, including your coffer counter index; coffer then
refuses the vault and asks for a restore with the recovery key (see
[known limitations §4](../security/known-limitations.md#4-rollback-counter-is-a-plain-file)).
Give TPM access only to people who log in to the machine.

Wrong passphrases count toward the TPM's dictionary-attack lockout, which
is shared by everything on the machine that uses the TPM. After too many,
coffer says how long to wait. This limit is only as good as the TPM's
lockout authorization: if it is empty (common on Linux, for example after
a TPM clear), anyone with TPM access can reset the lockout counter. Setting
one (`tpm2_changeauth -c lockout`, and keeping it safe) makes the limit
hold. The sealed secret is not bound to PCRs, so another OS booted on the
same machine can unseal it given the passphrase.

`coffer status` says `hardware` for any TPM that answers, including a
virtual machine's TPM, whose state (and rollback counter) can be rolled
back with VM snapshots
([known limitations §23](../security/known-limitations.md#23-linux-hardware-means-any-tpm-including-a-virtual-one)).

## 2. pinentry

coffer asks for the presence PIN with pinentry. It only runs
`/usr/bin/pinentry`, `/usr/local/bin/pinentry` or (NixOS)
`/run/current-system/sw/bin/pinentry`; it never searches `$PATH`.

```sh
# Debian / Ubuntu: pick the flavour that matches your desktop
sudo apt-get install -y pinentry-gnome3     # or pinentry-qt, pinentry-gtk2, pinentry-curses
sudo update-alternatives --config pinentry  # choose which one /usr/bin/pinentry runs

# Fedora
sudo dnf install -y pinentry-gnome3

# Arch
sudo pacman -S pinentry
```

`pinentry-curses` works only when the agent has a terminal; a desktop
flavour is needed for an agent that runs in the background.

## 3. Fingerprint (fprintd)

```sh
sudo apt-get install -y fprintd     # Fedora: dnf install fprintd; Arch: pacman -S fprintd
fprintd-enroll                      # enrolls your right index finger; -f <finger> for another
fprintd-list "$USER"                # shows the enrolled fingers
fprintd-verify                      # optional: try a match
```

coffer asks fprintd only while your login session is active and local
(x11, wayland or tty, not over SSH). A prompt left unanswered for 60
seconds counts as **denied**; run the command again. A failed match is a
denial too. If fprintd is missing, the reader is busy or no finger is
enrolled, coffer goes on to the PIN.

A fingerprint is a presence check only: it does not unlock the vault by
itself, which still needs your passphrase.

## 4. The presence PIN: `coffer device pin`

Without a fingerprint, set a presence PIN (6 to 64 characters). The TPM
checks it and limits guessing. It needs the TPM (step 1) and pinentry
(step 2), and an unlocked vault.

Setting the first PIN needs a confirmation, and with no fingerprint and no
PIN yet the only way to confirm is the passphrase prompt on the agent's
terminal.
So run the agent in a terminal for this once:

```sh
# terminal 1
coffer agent

# terminal 2
coffer unlock
coffer device pin
#   Current vault passphrase:            (your vault passphrase)
#   pinentry: New coffer presence PIN    (twice)
#   terminal 1 shows: coffer: device pin ... for ...
#     Type the vault passphrase to approve:   (your vault passphrase)
#   -> presence PIN set: a detached agent can now confirm with it
```

Then stop that agent (Ctrl-C). From now on coffer starts a background
agent by itself, and confirmations come as a pinentry dialog
("coffer: <reason> <item> for <program>").

Run `coffer device pin` again to change the PIN; it then confirms with the
current PIN or a fingerprint. The change is recorded in the audit log
(`device-pin`).

## 5. Existing vaults: `coffer device upgrade`

A vault created before the TPM was usable (before Plan 2, or before you
joined `tss`) stays passphrase-only and on the soft rollback counter until
you move it. `coffer status` then says:

```
suggestion: this machine has a hardware device key (tpm2-linux, hardware) ...: run `coffer device upgrade` to protect the vault with it
```

```sh
coffer unlock
coffer device upgrade
#   Current vault passphrase:   (checked against the current device slot)
#   presence confirmation
#   -> device key upgraded: the vault is now protected by tpm2-linux backend, hardware; ...
```

It re-seals the device key in the TPM, moves the vault onto your TPM
counter, deletes the old device key and records a `device-upgrade` audit
entry. Make a fresh backup afterwards (`coffer backup --out FILE`).

The move is never automatic. After it, older copies of the vault file are
refused as rollbacks. If you keep more than one vault (several
`COFFER_HOME` directories), all share your one TPM counter: upgrading one
makes the others, still on the soft counter, unopenable until restored
([§21](../security/known-limitations.md#21-linux-nv-counter-operational-effects)).

## 6. Check

```sh
coffer status
#   device: tpm2-linux, hardware
#   presence: fingerprint (fprintd), else the TPM-checked PIN (pinentry), else the terminal prompt ...
#   counter: tpm-nv (hardware)
#   (no fallback: lines)
```

Lock the screen while the vault is unlocked; `coffer status` should then
say `state:  locked`, and `coffer audit show --last 1` shows a `lock`
entry with `method="screen-lock"`.

## For developers: tests on a software TPM

The TPM tests are written to run against swtpm, never against your real
TPM. As of this release they have not yet been run on swtpm
([verification status](../security/verification-status.md)):

```sh
sudo apt-get install -y swtpm swtpm-tools tpm2-tools
make swtpm-test          # Linux with Go installed
.\make.ps1 swtpm-test    # Windows: cross-compiles and runs the tests in WSL (no Go needed there)
```

The dictionary-attack and lockout tests run only on swtpm: never test wrong
PINs or passphrases on a real TPM, whose lockout would also lock other
users of the chip.

The only Linux real-hardware test asks for a PIN through your real
pinentry (type `1234` when asked), in a desktop session:

```sh
COFFER_REAL_HW=1 go test -tags realhw -count=1 -v -run TestRealPinentry ./internal/hw/linuxhw/
```
