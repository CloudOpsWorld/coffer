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
	return openLog(v, path, nil, audit.KeyList(keys))
}

// openLog is OpenLog with stop (optional) checked before every read of the
// log (audit.OpenStop): its error ends the open, which then changes
// nothing (no quarantine, no new head). The log keys are used only through
// keys (the agent's keyRing, which a lock wipes: the open then fails).
func openLog(v *vault.Vault, path string, stop func() error, keys audit.Keys) (l *audit.Log, quarantined string, err error) {
	vaultID := v.ID() // authenticated by the open
	hs, hm := v.LogHead()
	l, err = openFullLog(path, vaultID, stop)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop, nil)
	}
	if err != nil {
		return nil, quarantined, err
	}
	seq, mac, err := l.SealWith(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		// But a log an earlier quarantine started and that was never
		// anchored (that unlock was locked after the move: the lock wiped
		// the keys before the rebase or its Save) is moved aside with the
		// new log naming the EARLIER side file, so the rebase anchors that
		// one and its history stays verified (residual r4d).
		earlier, ferr := freshEarlier(l, keys, hs, hm)
		l.Close()
		if ferr != nil {
			return nil, "", ferr
		}
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, vaultID, stop, earlier)
		if err == nil {
			seq, mac, err = l.SealWith(keys, hs, hm)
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
		if err := saveVault(v); err != nil {
			l.Close()
			return nil, quarantined, err
		}
	}
	return l, quarantined, nil
}

// quarantineLog moves the failing log aside, starts a fresh one and rebases
// it on the vault's head (the log-quarantined / log-rebased entries record
// what happened), and saves the new head.
// freshEarlier returns the earlier side file (name, SHA-256) l names if l
// is a never-anchored fresh log (audit.Log.UnanchoredFresh), else nil.
func freshEarlier(l *audit.Log, keys audit.Keys, hs uint64, hm []byte) (*[2]string, error) {
	name, sha, ok, err := l.UnanchoredFresh(keys, hs, hm)
	if err != nil || !ok {
		return nil, err
	}
	return &[2]string{name, sha}, nil
}

// quarantineLog moves the log aside and rebases a fresh one on the vault
// head; earlier (optional): the fresh log names that earlier side file
// instead of the moved one (freshEarlier).
func quarantineLog(path string, v *vault.Vault, keys audit.Keys, hs uint64, hm []byte, vaultID []byte,
	stop func() error, earlier *[2]string) (*audit.Log, string, uint64, []byte, error) {
	var np string
	var err error
	if earlier != nil {
		np, err = requarantineLogFile(path, stop, earlier[0], earlier[1])
	} else {
		np, err = quarantineLogFile(path, stop)
	}
	// Once the log is moved (np set, even with an error: audit.QuarantineStop
	// returns it for every failure after its rename), every failure names
	// the side file and returns its path, so the notice is not lost (logged
	// and carried to the next unlock by opUnlock).
	moved := func(err error) error { return fmt.Errorf("agent: the audit log was moved aside to %s: %w", np, err) }
	if err != nil {
		if np != "" {
			return nil, np, 0, nil, moved(fmt.Errorf("quarantine audit log: %w", err))
		}
		return nil, "", 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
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
		return nil, np, 0, nil, moved(err)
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
		return nil, np, 0, nil, moved(err)
	}
	return l, np, seq, mac, nil
}
