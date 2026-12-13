package vault

import "coffer/internal/secmem"

// PassSource hands a passphrase to use for one step, as a private copy
// that the source zeroes when use returns; use must not keep it. If the
// source cannot (a lock wiped the secret), it returns its error and use
// does not run.
type PassSource func(use func(pass []byte) error) error

// PlainPass is a PassSource for a passphrase the caller holds.
func PlainPass(pass []byte) PassSource {
	return func(use func([]byte) error) error { return use(pass) }
}

// LockSource is a PassSource for an item change: its values and its lock
// passwords (current, new; nil if not given).
//
// Unlike a PassSource, a LockSource may be called with v.mu and v.sec
// held (the plan of PreparePutFrom, PrepareLockSetFrom and
// PrepareLockRemoveFrom reads the values and checks the passwords there):
// it must do no I/O, must not block, and may take only a leaf lock held
// for the copy (the agent's secretBox), never one that can wait for v.sec.
type LockSource func(use func(values map[string][]byte, lockPass, newLockPass []byte) error) error

// PlainLock is a LockSource for values and passwords the caller holds.
func PlainLock(values map[string][]byte, lockPass, newLockPass []byte) LockSource {
	return func(use func(map[string][]byte, []byte, []byte) error) error {
		return use(values, lockPass, newLockPass)
	}
}

// WipeChange zeroes the secrets c holds (its values, and its record's
// plain values, sealed fields and lock blob), CPU only and under v.sec
// alone: for a lock, which must not wait for v.mu (held across a Save's
// I/O). ApplyChange, which reads c under v.sec, then refuses it
// (ErrClosed). c must be a change prepared on v; its owner must not
// Discard it while a lock can still call WipeChange (unregister first).
//
// Call it only once v itself was wiped (a lock wipes the vaults first;
// the agent's own call is guarded by v.Wiped()): once applied, c shares
// memory with the live item (its *lockJSON and field buffers), which
// WipeChange would otherwise zero in a vault still in use.
func (v *Vault) WipeChange(c *Change) {
	if c == nil {
		return
	}
	v.sec.Lock()
	defer v.sec.Unlock()
	for i := range c.pending {
		secmem.Wipe(c.pending[i].val)
	}
	for i := range c.rec.Fields {
		secmem.Wipe(c.rec.Fields[i].Value)
		secmem.Wipe(c.rec.Fields[i].Sealed)
	}
	if c.rec.Lock != nil {
		secmem.Wipe(c.rec.Lock.Blob)
	}
	c.wiped = true
}

// ChangeWiped reports whether WipeChange ran on c (prepared on v).
func (v *Vault) ChangeWiped(c *Change) bool {
	v.sec.Lock()
	defer v.sec.Unlock()
	return c != nil && c.wiped
}
