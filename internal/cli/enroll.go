package cli

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/transfer"
	"coffer/internal/vault"
)

// Device-to-device enrollment (spec §5): enroll-request and enroll-complete
// run in-process on the new machine (R8; it has no vault yet), enroll-approve
// goes through the old machine's agent (presence confirmation, audit).

// maxCodeFile bounds a --code-file read (a code is about 1950 characters).
const maxCodeFile = 16 << 10

func cmdEnrollRequest(e *Env, args []string) error {
	fs := flags(e, "enroll-request")
	allowWeak := fs.Bool("allow-weak", false, allowWeakHelp)
	codeFile := fs.String("code-file", "", "also write the enrollment code (public) to this `file`, to carry it to the old machine")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: coffer enroll-request [--code-file FILE] [--allow-weak]")
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	if *codeFile != "" {
		// Checked before the request exists (audit C-13): outside the
		// data directory, and a new file (written O_EXCL below).
		abs, err := filepath.Abs(*codeFile)
		if err != nil {
			return err
		}
		if err := outsideDataDir(abs, "the code file"); err != nil {
			return err
		}
		if _, err := os.Lstat(abs); err == nil {
			return fmt.Errorf("%s already exists: --code-file wants a new file", *codeFile)
		}
	}
	warnExpiredPending(e)
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	// With a hardware backend the request's seed is sealed under a
	// temporary device key (its prompt may show now and at enroll-complete).
	sel := e.Backends(dir)
	var req *transfer.Request
	err = enrollWith(e, &sel, *allowWeak, func(be hw.Backend) error {
		var err error
		req, err = transfer.NewRequestWith(be)
		return err
	})
	if errors.Is(err, transfer.ErrVaultExists) {
		return fmt.Errorf("a vault already exists at %s; enroll-request sets up a machine that has none", vp)
	}
	if err != nil {
		return err
	}
	defer req.Wipe()
	if *codeFile != "" {
		// The code is the public key: not secret, so world-readable is fine.
		if err := writeNewFile(*codeFile, []byte(req.Encode()+"\n"), 0o644); err != nil {
			return fmt.Errorf("the request was created but writing the code file failed: %w", err)
		}
	}
	w := e.Stdout
	fmt.Fprintf(w, "Enrollment request created; valid until %s (%d minutes).\n\n", req.Expires().Local().Format("15:04:05"),
		int(transfer.Lifetime/time.Minute))
	fmt.Fprintf(w, "Fingerprint: %s\n\n", req.Fingerprint())
	fmt.Fprintln(w, "On the OLD machine (vault unlocked), run:")
	fmt.Fprintln(w)
	if *codeFile != "" {
		fmt.Fprintf(w, "    coffer enroll-approve --code-file %s --out FILE\n\n", filepath.Base(*codeFile))
		fmt.Fprintf(w, "(after copying %s there), or paste the code:\n\n", *codeFile)
	}
	fmt.Fprintf(w, "    coffer enroll-approve %s --out FILE\n\n", req.Encode())
	fmt.Fprintln(w, "check that it shows the same fingerprint, note the VAULT fingerprint it prints, copy FILE here, then run:")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "    coffer enroll-complete FILE")
	return nil
}

// writeNewFile creates path (never an existing file or a planted link:
// O_EXCL) with perm and writes b.
func writeNewFile(path string, b []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// warnExpiredPending removes an expired pending request (best effort) and
// says so; problems are warnings only.
func warnExpiredPending(e *Env) {
	if _, _, err := transfer.PendingStatus(); err != nil && !errors.Is(err, transfer.ErrNoRequest) {
		fmt.Fprintln(e.Stderr, pendingProblem(err))
	}
}

// pendingProblem describes a PendingStatus error for the user.
func pendingProblem(err error) string {
	switch {
	case err == transfer.ErrExpired: // removed cleanly
		return "note: removed an expired enrollment request"
	case errors.Is(err, transfer.ErrExpired):
		return fmt.Sprintf("WARNING: an expired enrollment request could not be fully removed: %v", err)
	}
	return fmt.Sprintf("WARNING: pending enrollment request: %v", err)
}

// statusPending is `coffer status`'s line about a pending enrollment
// request (expired ones are removed); "" if there is none.
func statusPending() string {
	fp, exp, err := transfer.PendingStatus()
	switch {
	case err == nil:
		return fmt.Sprintf("enroll: pending request %s, valid until %s", fp, exp.Local().Format("15:04:05"))
	case errors.Is(err, transfer.ErrNoRequest):
		return ""
	}
	return pendingProblem(err)
}

func cmdEnrollApprove(e *Env, args []string) error {
	fs := flags(e, "enroll-approve")
	out := fs.String("out", "", "write the transfer file (the vault with the new transfer slot, without this machine's device slot) to this `file` (required)")
	codeFile := fs.String("code-file", "", "read the enrollment code from this `file` (- for stdin) instead of the command line")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	const usage = "usage: coffer enroll-approve <code> | --code-file FILE|- --out FILE"
	var code string
	switch {
	case len(pos) == 1 && *codeFile == "":
		code = pos[0]
	case len(pos) == 0 && *codeFile != "":
		if code, err = readCodeFile(e, *codeFile); err != nil {
			return err
		}
	default:
		return usagef("%s (give the code exactly once)", usage)
	}
	// Check everything we can before connecting or prompting.
	if _, _, err := transfer.DecodeCode(code); err != nil {
		return errors.New("not a valid enrollment code (copy the whole code `coffer enroll-request` printed on the new machine)")
	}
	if *out == "" {
		return usagef("%s (--out is required: the transfer file to carry to the new machine)", usage)
	}
	if err := outsideDataDir(*out, "the transfer file"); err != nil {
		return err
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	info, err := c.EnrollApprove(code, *out)
	if err != nil {
		return err
	}
	file := info.Out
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
	fmt.Fprintln(w, "(It holds the recovery and transfer slots only. Do not copy the vault file itself: it also")
	fmt.Fprintln(w, "holds this machine's device slot. A backup does not work either: it has no transfer slot.)")
	return nil
}

// outsideDataDir refuses an output path inside coffer's data directory,
// where it could overwrite the vault, the audit log, the rollback counter
// or pending-enrollment files.
func outsideDataDir(out, what string) error {
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	if agent.InsideDir(out, dir) {
		return fmt.Errorf("%s %s is inside coffer's data directory %s; write it somewhere else", what, out, dir)
	}
	return nil
}

// readCodeFile reads an enrollment code from path, or from stdin for "-".
func readCodeFile(e *Env, path string) (string, error) {
	var r io.Reader = e.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxCodeFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxCodeFile {
		return "", fmt.Errorf("%s is too large to be an enrollment code", path)
	}
	return string(b), nil
}

// cmdEnrollComplete adopts the copied vault on the new machine, in-process
// (vault.SaveNew holds store.Lock on the vault path), after stopping any
// running agent (it may hold the audit log open).
func cmdEnrollComplete(e *Env, args []string) error {
	fs := flags(e, "enroll-complete")
	allowWeak := fs.Bool("allow-weak", false, allowWeakHelp)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer enroll-complete <vault-file> [--allow-weak]")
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
	// The selection's backend opens a hardware-sealed request (and the
	// new vault's device slot is enrolled with it).
	sel := e.Backends(dir)
	req, err := transfer.LoadRequestWith(sel.Backend)
	if err != nil {
		return err
	}
	defer req.Wipe()
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(b, []byte(vault.BackupMagic)) {
		return fmt.Errorf("%s is a backup, which carries no transfer slot: copy the transfer file "+
			"`coffer enroll-approve --out` wrote instead", src)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		return fmt.Errorf("%s is not a coffer vault file: %w", src, err)
	}
	if !slices.Contains(fi.SlotTypes, "transfer") {
		return fmt.Errorf("%s has no transfer slot: run `coffer enroll-approve --out FILE` on the old machine and copy "+
			"FILE (not a backup)", src)
	}
	// The request code is public, so anyone could hand over a vault of their
	// own wrapped to it: the user must type the vault fingerprint the old
	// machine showed. transfer.Complete checks it against the header before
	// opening and again once the open has authenticated the header.
	typed, err := e.ReadLine("Vault fingerprint shown by `coffer enroll-approve` on the old machine: ")
	if err != nil {
		return err
	}
	if !transfer.SameFingerprint(typed, transfer.VaultFingerprint(fi.BackupSignPub)) {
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
	reqBackend := sel.Backend // enrollWith may fall back
	nl := &newLog{path: lp}
	var v *vault.Vault
	var source transfer.Source
	err = enrollWith(e, &sel, *allowWeak, func(be hw.Backend) error {
		var err error
		v, source, err = transfer.Complete(src, req, typed, pass, be, sel.Counter, func(v *vault.Vault, s transfer.Source) error {
			return nl.start(v, req.Fingerprint(), s)
		})
		if err != nil {
			if uerr := nl.undo(); uerr != nil {
				fmt.Fprintf(e.Stderr, "WARNING: undoing the new audit log failed: %v\n", uerr)
			}
		}
		return err
	})
	if err != nil {
		if errors.Is(err, transfer.ErrExpired) {
			if cerr := transfer.ClearPendingWith(reqBackend); cerr != nil {
				fmt.Fprintf(e.Stderr, "WARNING: could not remove the expired request: %v\n", cerr)
			}
		}
		return err
	}
	defer v.Close()
	cerr := transfer.ClearPendingWith(reqBackend)

	w := e.Stdout
	fmt.Fprintf(w, "This machine now has its own vault at %s (enrollment %s, items: %d).\n", vp, req.Fingerprint(), len(v.Items()))
	fmt.Fprintf(w, "  copied from generation %d of the old machine's vault (vault fingerprint %s, confirmed)\n",
		source.Gen, source.VaultFP)
	fmt.Fprintln(w, "  audit log: a new log starts here; its first entry records the old machine's log head,")
	fmt.Fprintln(w, "  whose history stays in the old machine's log")
	if nl.quarantined != "" {
		fmt.Fprintf(w, "  an audit.log left over from an earlier vault on this machine was moved aside to %s\n",
			filepath.Base(nl.quarantined))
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
	return nil
}

// newLog starts the adopted vault's audit log (clean genesis) before the
// vault is written, so the vault is written once with the log head in it.
type newLog struct {
	path        string
	quarantined string // a leftover log moved aside
	created     bool
}

// start moves a leftover audit.log aside (audit.Quarantine), creates the new
// log for v's (authenticated) vault id, writes the keyed enroll-complete
// entry referencing the source vault and its log head, and anchors it in v.
func (n *newLog) start(v *vault.Vault, requestFP string, s transfer.Source) error {
	if _, err := os.Lstat(n.path); err == nil {
		q, err := audit.Quarantine(n.path)
		if err != nil {
			return fmt.Errorf("move aside the existing audit log: %w", err)
		}
		n.quarantined = q
	} else if !os.IsNotExist(err) {
		return err
	}
	l, err := audit.Open(n.path, v.ID())
	if err != nil {
		return err
	}
	n.created = true
	defer l.Close()
	key := v.LogKey()
	defer secmem.Wipe(key)
	head := "source log head: none"
	if s.LogSeq != 0 {
		head = "source log head seq=" + strconv.FormatUint(s.LogSeq, 10) + " mac=" + hex.EncodeToString(s.LogMAC)
	}
	seq, mac, err := l.Append(key, audit.Event{
		Kind:     audit.KindEnrollComplete,
		Item:     "device " + requestFP,
		Key:      "vault " + s.VaultFP,
		Decision: "source generation " + strconv.FormatUint(s.Gen, 10) + "; " + v.Protection(),
		Method:   head,
	})
	if err != nil {
		return err
	}
	return v.SetLogHead(seq, mac)
}

// undo removes a log start created for a vault that was then not written,
// and puts a moved-aside leftover log back.
func (n *newLog) undo() error {
	var errs []error
	if n.created {
		if err := os.Remove(n.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
		n.created = false
	}
	if n.quarantined != "" {
		if err := os.Rename(n.quarantined, n.path); err != nil {
			errs = append(errs, err)
		}
		n.quarantined = ""
	}
	return errors.Join(errs...)
}
