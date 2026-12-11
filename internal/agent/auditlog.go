package agent

import (
	"bytes"
	"errors"
	"fmt"

	"coffer/internal/audit"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// OpenLog opens the audit log at path for the unlocked vault v: it
// quarantines and rebases the log if it fails verification, seals
// locked-time events, and anchors (SetLogHead + Save) the resulting head in
// v. It returns the open log and the quarantined file's path, if any. Used by
// the agent on unlock and by the CLI after an in-process restore.
func OpenLog(v *vault.Vault, path string) (l *audit.Log, quarantined string, err error) {
	snap, err := v.Snapshot() // authenticated vault id
	if err != nil {
		return nil, "", err
	}
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	l, err = audit.Open(path, snap.VaultID)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, snap.VaultID)
	}
	if err != nil {
		return nil, "", err
	}
	seq, mac, err := l.Seal(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		l.Close()
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, snap.VaultID)
		if err == nil {
			seq, mac, err = l.Seal(keys, hs, hm)
		}
	}
	if err != nil {
		if l != nil {
			l.Close()
		}
		return nil, "", err
	}
	if seq != hs || !bytes.Equal(mac, hm) {
		if err := v.SetLogHead(seq, mac); err != nil {
			l.Close()
			return nil, "", err
		}
		if err := v.Save(); err != nil {
			l.Close()
			return nil, "", err
		}
	}
	return l, quarantined, nil
}

// quarantineLog moves the failing log aside, starts a fresh one and rebases
// it on the vault's head (the log-quarantined / log-rebased entries record
// what happened), and saves the new head.
func quarantineLog(path string, v *vault.Vault, keys [][]byte, hs uint64, hm []byte, vaultID []byte) (*audit.Log, string, uint64, []byte, error) {
	np, err := audit.Quarantine(path)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
	}
	l, err := audit.Open(path, vaultID)
	if err != nil {
		return nil, "", 0, nil, err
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
		return nil, "", 0, nil, err
	}
	return l, np, seq, mac, nil
}
