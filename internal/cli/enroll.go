package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/transfer"
	"coffer/internal/vault"
)

// Device-to-device enrollment (spec §5): enroll-request and enroll-complete
// run in-process on the new machine (R8; it has no vault yet), enroll-approve
// goes through the old machine's agent (presence confirmation, audit).

func cmdEnrollRequest(e *Env, args []string) error {
	if err := noArgs(e, "enroll-request", args); err != nil {
		return err
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	req, err := transfer.NewRequest()
	if errors.Is(err, transfer.ErrVaultExists) {
		return fmt.Errorf("a vault already exists at %s; enroll-request sets up a machine that has none", vp)
	}
	if err != nil {
		return err
	}
	defer req.Wipe()
	w := e.Stdout
	fmt.Fprintf(w, "Enrollment request created; valid until %s (%d minutes).\n\n", req.Expires().Local().Format("15:04:05"),
		int(transfer.Lifetime/time.Minute))
	fmt.Fprintf(w, "Fingerprint: %s\n\n", req.Fingerprint())
	fmt.Fprintln(w, "On the OLD machine (vault unlocked), run:")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "    coffer enroll-approve %s --out FILE\n\n", req.Encode())
	fmt.Fprintln(w, "check that it shows the same fingerprint, note the VAULT fingerprint it prints, copy FILE here, then run:")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "    coffer enroll-complete FILE")
	return nil
}

func cmdEnrollApprove(e *Env, args []string) error {
	fs := flags(e, "enroll-approve")
	out := fs.String("out", "", "also copy the vault file (with the transfer slot) to this `file`")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer enroll-approve <code> [--out FILE]")
	}
	// Check the code before connecting or prompting.
	if _, _, err := transfer.DecodeCode(pos[0]); err != nil {
		return errors.New("not a valid enrollment code (copy the whole code `coffer enroll-request` printed on the new machine)")
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	info, err := c.EnrollApprove(pos[0], *out)
	if err != nil {
		return err
	}
	file := info.Vault
	if info.Out != "" {
		file = info.Out
	}
	w := e.Stdout
	fmt.Fprintf(w, "Approved new device with fingerprint %s.\n", clean(info.Fingerprint))
	fmt.Fprintln(w, "Check that it matches the fingerprint shown on the new machine. If it does NOT, do not copy")
	fmt.Fprintln(w, "the file: someone else's request was approved; its transfer slot expires unused.")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Vault fingerprint: %s\n", clean(info.VaultFP))
	fmt.Fprintln(w, "(enroll-complete on the new machine asks you to type it: this proves the file it gets is this vault.)")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Copy this file to the new machine before %s:\n\n    %s\n\n", info.Expires.Local().Format("15:04:05"), clean(file))
	fmt.Fprintln(w, "then run there: coffer enroll-complete <copied file>")
	fmt.Fprintln(w, "(Copy the vault file, not a backup: backups do not carry the transfer slot.)")
	return nil
}

// cmdEnrollComplete adopts the copied vault on the new machine, in-process
// (vault.SaveNew holds store.Lock on the vault path), after stopping any
// running agent (its audit log handle would block the log being rebased).
func cmdEnrollComplete(e *Env, args []string) error {
	pos, err := parse(flags(e, "enroll-complete"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer enroll-complete <vault-file>")
	}
	src := pos[0]
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	lp, err := store.LogPath()
	if err != nil {
		return err
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	// Cheap checks before stopping the agent or asking for secrets.
	if _, err := os.Lstat(vp); err == nil {
		return fmt.Errorf("a vault already exists at %s; enroll-complete sets up a machine that has none", vp)
	}
	req, err := transfer.LoadRequest()
	if err != nil {
		return err
	}
	defer req.Wipe()
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(b, []byte(vault.BackupMagic)) {
		return fmt.Errorf("%s is a backup, which carries no transfer slot: copy the vault file "+
			"`coffer enroll-approve` named instead", src)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		return fmt.Errorf("%s is not a coffer vault file: %w", src, err)
	}
	if !slices.Contains(fi.SlotTypes, "transfer") {
		return fmt.Errorf("%s has no transfer slot: run `coffer enroll-approve` on the old machine and copy the "+
			"vault file it names (not a backup)", src)
	}
	// The request code is public, so anyone could hand over a vault of their
	// own wrapped to it: the user must type the vault fingerprint the old
	// machine showed. Checked here against the (not yet authenticated)
	// header, and again by transfer.Complete once the vault is open.
	fileFP := transfer.VaultFingerprint(fi.BackupSignPub)
	typed, err := e.ReadLine("Vault fingerprint shown by `coffer enroll-approve` on the old machine: ")
	if err != nil {
		return err
	}
	if !transfer.SameFingerprint(typed, fileFP) {
		return fmt.Errorf("vault fingerprint mismatch: %s is NOT the vault approved on your old machine (or the "+
			"fingerprint was mistyped). Do not use this file; copy the file enroll-approve named. Nothing was written", src)
	}
	if _, err := stopAgent(e); err != nil {
		return err
	}
	pass, err := readNewPassphrase(e, "vault passphrase for this machine")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	be, _, ctr := e.Backends(dir)
	v, err := transfer.Complete(src, req, fileFP, pass, be, ctr)
	if errors.Is(err, transfer.ErrExpired) {
		transfer.ClearPending()
	}
	if err != nil {
		return err
	}
	defer v.Close()
	cerr := transfer.ClearPending()
	q, aerr := auditEnrollComplete(v, lp, req.Fingerprint(), fi.Generation)

	w := e.Stdout
	fmt.Fprintf(w, "This machine now has its own vault at %s (enrollment %s, items: %d).\n", vp, req.Fingerprint(), len(v.Items()))
	fmt.Fprintf(w, "  copied from generation %d of the old machine's vault (vault fingerprint %s, confirmed)\n", fi.Generation, fileFP)
	if aerr == nil && q != "" {
		fmt.Fprintln(w, "  audit log: started anew on this machine (the old machine keeps its own history)")
	}
	if v.Weak() {
		fmt.Fprintln(e.Stderr, "WARNING: no hardware key protects this vault: it is protected by the passphrase alone.")
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "From now on the two vaults drift apart: changes on one machine do not reach the other (there")
	fmt.Fprintln(w, "is no sync). The recovery key is shared: one key opens both vaults and their backups.")
	fmt.Fprintf(w, "You may delete %s. Run `coffer unlock` to start using the vault.\n", src)
	if cerr != nil {
		fmt.Fprintf(e.Stderr, "WARNING: could not remove the pending request files: %v\n", cerr)
	}
	if aerr != nil {
		return fmt.Errorf("enrollment completed but was NOT recorded in the audit log: %w", aerr)
	}
	return nil
}

// auditEnrollComplete opens the audit log for the adopted vault (its header
// anchor points at the old machine's log, so a fresh log is quarantined and
// rebased on it, as after a restore) and records a keyed enroll-complete
// event anchored in the vault.
func auditEnrollComplete(v *vault.Vault, logPath, fingerprint string, srcGen uint64) (quarantined string, err error) {
	l, quarantined, err := agent.OpenLog(v, logPath)
	if err != nil {
		return "", err
	}
	defer l.Close()
	key := v.LogKey()
	defer secmem.Wipe(key)
	ev := audit.Event{Kind: audit.KindEnrollComplete, Item: "device " + fingerprint,
		Method: "transfer from generation " + strconv.FormatUint(srcGen, 10)}
	seq, mac, err := l.Append(key, ev)
	if err == nil {
		err = v.SetLogHead(seq, mac)
	}
	if err == nil {
		err = v.Save()
	}
	return quarantined, err
}
