package agent

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"

	"coffer/internal/audit"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Opens of the log that read it whole, and the quarantine move (variables
// so tests can observe and slow them).
var (
	openFullLog       = audit.OpenStop
	openFreshLog      = audit.OpenFresh
	quarantineLogFile = audit.QuarantineStopSum
	// requarantineLogFile moves aside a fresh log that was never anchored
	// (a variable for tests).
	requarantineLogFile = audit.RequarantineStop
)

// OpenLog opens the audit log at path for the unlocked vault v: it
// quarantines and rebases the log if it fails verification, seals
// locked-time events, and anchors (SetLogHead + Save) the resulting head in
// v. It returns the open log and the quarantined file's path, if any. Used by
// the agent on unlock and by the CLI after an in-process restore.
func OpenLog(v *vault.Vault, path string) (l *audit.Log, quarantined string, err error) {
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	l, quarantined, _, err = openLog(v, path, nil, audit.KeyList(keys), nil)
	return l, quarantined, err
}

// moveRecord is the agent's own record of a quarantine move whose fresh
// log was not anchored (the unlock failed after the move, e.g. a lock
// wiped the keys first): the side file's name and SHA-256 and the vault
// head the rebase was to record. Kept in memory only (Server.pendingMove),
// so a planted log can never supply it.
type moveRecord struct {
	name, sha string
	hs        uint64
	hm        []byte
}

// openLog is OpenLog with stop (optional) checked before every read of the
// log (audit.OpenStop): its error ends the open, which then changes
// nothing (no quarantine, no new head). The log keys are used only through
// keys (the agent's keyRing, which a lock wipes: the open then fails).
//
// pending (optional) is the record of an earlier move whose fresh log was
// never anchored; moved is the record to keep if this open moved a log but
// fails afterwards (nil otherwise).
func openLog(v *vault.Vault, path string, stop func() error, keys audit.Keys,
	pending *moveRecord) (l *audit.Log, quarantined string, moved *moveRecord, err error) {
	vaultID := v.ID() // authenticated by the open
	hs, hm := v.LogHead()
	l, err = openFullLog(path, vaultID, stop)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, moved, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop, nil)
	}
	if err != nil {
		return nil, quarantined, moved, err
	}
	seq, mac, err := l.SealWith(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		// But a log an earlier quarantine started and that was never
		// anchored (that unlock was locked after the move: the lock wiped
		// the keys before the rebase or its Save) is moved aside with the
		// new log naming the EARLIER side file, so the rebase anchors that
		// one and its history stays verified (residual r4d).
		earlier, ferr := freshEarlier(l, path, keys, hs, hm, pending, stop)
		l.Close()
		if ferr != nil {
			return nil, "", nil, ferr
		}
		l, quarantined, moved, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop, earlier)
		if err == nil {
			seq, mac, err = l.SealWith(keys, hs, hm)
		}
	}
	if err != nil {
		if l != nil {
			l.Close()
		}
		return nil, quarantined, moved, err
	}
	if seq != hs || !bytes.Equal(mac, hm) {
		if err := v.SetLogHead(seq, mac); err != nil {
			l.Close()
			return nil, quarantined, moved, err
		}
		if err := saveVault(v); err != nil {
			l.Close()
			return nil, quarantined, moved, err
		}
	}
	return l, quarantined, nil, nil
}

// quarantineLog moves the failing log aside, starts a fresh one and rebases
// it on the vault's head (the log-quarantined / log-rebased entries record
// what happened), and saves the new head.
// freshEarlier returns pending if l is the never-anchored fresh log of
// that earlier move: l has that shape (audit.Log.UnanchoredFresh) and
// names exactly pending's side file, the vault head is still the one
// pending recorded, and the side file is in the log's directory with
// pending's SHA-256. The identity comes only from pending (the agent's
// own record), never from l's unkeyed first entry. Anything else: nil,
// and the log is quarantined as usual (recording the file really moved).
func freshEarlier(l *audit.Log, path string, keys audit.Keys, hs uint64, hm []byte, pending *moveRecord,
	stop func() error) (*moveRecord, error) {
	if pending == nil || pending.hs != hs || !bytes.Equal(pending.hm, hm) ||
		filepath.Base(pending.name) != pending.name {
		return nil, nil
	}
	name, sha, ok, err := l.UnanchoredFresh(keys, hs, hm)
	if err != nil || !ok || name != pending.name || sha != pending.sha {
		return nil, err
	}
	got, err := audit.SideSHA256(filepath.Join(filepath.Dir(path), pending.name), stop)
	if err != nil || got != pending.sha {
		if errors.Is(err, ErrLocked) {
			return nil, err
		}
		return nil, nil
	}
	return pending, nil
}

// quarantineLog moves the log aside and rebases a fresh one on the vault
// head; earlier (optional): the fresh log names that earlier side file
// instead of the moved one (freshEarlier).
func quarantineLog(path string, v *vault.Vault, keys audit.Keys, hs uint64, hm []byte, vaultID []byte,
	stop func() error, earlier *moveRecord) (*audit.Log, string, *moveRecord, uint64, []byte, error) {
	var np, sha string
	var err error
	var rec *moveRecord // what the fresh log names, kept if it is not anchored
	if earlier != nil {
		np, err = requarantineLogFile(path, stop, earlier.name, earlier.sha)
		rec = earlier
	} else {
		np, sha, err = quarantineLogFile(path, stop)
		if np != "" && sha != "" {
			rec = &moveRecord{name: filepath.Base(np), sha: sha, hs: hs, hm: bytes.Clone(hm)}
		}
	}
	// Once the log is moved (np set, even with an error: audit.QuarantineStop
	// returns it for every failure after its rename), every failure names
	// the side file and returns its path, so the notice is not lost (logged
	// and carried to the next unlock by opUnlock).
	moved := func(err error) error { return fmt.Errorf("agent: the audit log was moved aside to %s: %w", np, err) }
	if err != nil {
		if np != "" {
			return nil, np, rec, 0, nil, moved(fmt.Errorf("quarantine audit log: %w", err))
		}
		return nil, "", nil, 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
	}
	// The log has been moved: finish without the stop, so a lock REQUEST
	// alone does not leave it un-rebased with no saved head (the next
	// unlock would quarantine the fresh log again). A lock still wipes the
	// keys and the vault at once (wipe.go): then the rebase or its Save
	// fails, the unlock is refused, and the next unlock moves the fresh log
	// aside too; both side files are reported (secrets first).
	// The fresh log holds a few entries: every read of it is capped
	// (audit.OpenFresh), so a large file another process puts at the path
	// meanwhile fails the unlock instead of being read with no stop.
	l, err := openFreshLog(path, vaultID)
	if err != nil {
		return nil, np, rec, 0, nil, moved(err)
	}
	seq, mac, err := l.RebaseWith(keys, hs, hm)
	if err == nil {
		err = v.SetLogHead(seq, mac)
	}
	if err == nil {
		err = saveVault(v)
	}
	if err != nil {
		l.Close()
		return nil, np, rec, 0, nil, moved(err)
	}
	return l, np, nil, seq, mac, nil
}
