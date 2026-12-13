package agent

import (
	"bytes"
	"errors"
	"fmt"

	"coffer/internal/audit"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Opens of the log that read it whole, and the quarantine move (variables
// so tests can observe and slow them).
var (
	openFullLog       = audit.OpenStop
	openFreshLog      = audit.OpenFresh
	quarantineLogFile = audit.QuarantineStop
)

// OpenLog opens the audit log at path for the unlocked vault v: it
// quarantines and rebases the log if it fails verification, seals
// locked-time events, and anchors (SetLogHead + Save) the resulting head in
// v. It returns the open log and the quarantined file's path, if any. Used by
// the agent on unlock and by the CLI after an in-process restore.
func OpenLog(v *vault.Vault, path string) (l *audit.Log, quarantined string, err error) {
	return openLog(v, path, nil)
}

// openLog is OpenLog with stop (optional) checked before every read of the
// log (audit.OpenStop): its error ends the open, which then changes
// nothing (no quarantine, no new head).
func openLog(v *vault.Vault, path string, stop func() error) (l *audit.Log, quarantined string, err error) {
	vaultID := v.ID() // authenticated by the open
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	l, err = openFullLog(path, vaultID, stop)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop)
	}
	if err != nil {
		return nil, quarantined, err
	}
	seq, mac, err := l.Seal(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		l.Close()
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop)
		if err == nil {
			seq, mac, err = l.Seal(keys, hs, hm)
		}
	}
	if err != nil {
		if l != nil {
			l.Close()
		}
		return nil, quarantined, err
	}
	if seq != hs || !bytes.Equal(mac, hm) {
		if err := v.SetLogHead(seq, mac); err != nil {
			l.Close()
			return nil, quarantined, err
		}
		if err := v.Save(); err != nil {
			l.Close()
			return nil, quarantined, err
		}
	}
	return l, quarantined, nil
}

// quarantineLog moves the failing log aside, starts a fresh one and rebases
// it on the vault's head (the log-quarantined / log-rebased entries record
// what happened), and saves the new head.
func quarantineLog(path string, v *vault.Vault, keys [][]byte, hs uint64, hm []byte, vaultID []byte,
	stop func() error) (*audit.Log, string, uint64, []byte, error) {
	np, err := quarantineLogFile(path, stop)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
	}
	// From here on the log is moved: every failure names the side file and
	// returns its path, so the notice is not lost (logged and carried to
	// the next unlock by opUnlock).
	moved := func(err error) error { return fmt.Errorf("agent: the audit log was moved aside to %s: %w", np, err) }
	// The log has been moved: finish without the stop, so a lock now cannot
	// leave it un-rebased with no saved head, which the next unlock would
	// quarantine again, losing the anchor of the first quarantined file.
	// The fresh log holds a few entries: every read of it is capped
	// (audit.OpenFresh), so a large file another process puts at the path
	// meanwhile fails the unlock instead of being read with no stop.
	l, err := openFreshLog(path, vaultID)
	if err != nil {
		return nil, np, 0, nil, moved(err)
	}
	seq, mac, err := l.Rebase(keys, hs, hm)
	if err == nil {
		err = v.SetLogHead(seq, mac)
	}
	if err == nil {
		err = v.Save()
	}
	if err != nil {
		l.Close()
		return nil, np, 0, nil, moved(err)
	}
	return l, np, seq, mac, nil
}
