package tpm2

import (
	"errors"
	"fmt"
	"time"
)

// GetRandom returns n random bytes from the TPM (1 <= n <= 1024). The TPM
// returns at most one digest's worth per call, so it loops.
func (t *TPM) GetRandom(n int) ([]byte, error) {
	if n < 1 || n > maxRandom {
		return nil, fmt.Errorf("tpm2: GetRandom(%d): want 1..%d bytes", n, maxRandom)
	}
	out := make([]byte, 0, n)
	for calls := 0; len(out) < n; calls++ {
		if calls >= n { // each successful call yields at least one byte
			return nil, errors.New("tpm2: GetRandom made no progress")
		}
		want := n - len(out)
		if want > maxDigest {
			want = maxDigest
		}
		var p buf
		p.u16(uint16(want))
		_, rp, err := t.run(cmdSpec{cc: ccGetRandom, params: p})
		if err != nil {
			return nil, err
		}
		r := reader{p: rp}
		b := r.tpm2b(want)
		if err := r.end(); err != nil {
			return nil, fmt.Errorf("tpm2: GetRandom response: %w", err)
		}
		if len(b) == 0 {
			return nil, errors.New("tpm2: GetRandom returned no bytes")
		}
		out = append(out, b...)
	}
	return out, nil
}

// getCapability sends TPM2_GetCapability and returns the raw response
// parameters (moreData, TPMS_CAPABILITY_DATA).
func (t *TPM) getCapability(capability, property, count uint32) ([]byte, error) {
	var p buf
	p.u32(capability)
	p.u32(property)
	p.u32(count)
	_, rp, err := t.run(cmdSpec{cc: ccGetCapability, params: p})
	return rp, err
}

// GetCapabilityProperties returns every TPM_PT_* property in the PT_FIXED
// (0x100..0x1FF) and PT_VAR (0x200..0x2FF) groups. Read-only.
func (t *TPM) GetCapabilityProperties() (map[uint32]uint32, error) {
	const perCall = 64
	m := map[uint32]uint32{}
	for _, group := range []uint32{ptFixed, ptVar} {
		prop := group
		for calls := 0; ; calls++ {
			if calls > 0x100/perCall+4 {
				return nil, errors.New("tpm2: GetCapability did not terminate")
			}
			rp, err := t.getCapability(capTPMProperties, prop, perCall)
			if err != nil {
				return nil, err
			}
			r := reader{p: rp}
			more := r.u8()
			if c := r.u32(); r.err == nil && c != capTPMProperties {
				return nil, fmt.Errorf("tpm2: GetCapability returned capability 0x%X", c)
			}
			count := r.u32()
			if r.err != nil || count > perCall {
				return nil, errors.New("tpm2: malformed GetCapability response")
			}
			done := more == 0 || count == 0
			last := prop
			for i := uint32(0); i < count; i++ {
				k, v := r.u32(), r.u32()
				if r.err != nil {
					return nil, fmt.Errorf("tpm2: GetCapability response: %w", r.err)
				}
				if k < last || k < group {
					return nil, errors.New("tpm2: GetCapability properties out of order")
				}
				if k >= group+0x100 {
					done = true
					break
				}
				m[k] = v
				last = k
			}
			if done {
				break
			}
			prop = last + 1
		}
	}
	return m, nil
}

// CreatePrimaryECC creates coffer's primary storage key (ECC P-256,
// AES-128-CFB, restricted decrypt, noDA) in hierarchy, authorized by the
// hierarchy's auth value. The key's own auth is empty. The same template
// gives the same key on every call while the hierarchy seed is unchanged.
func (t *TPM) CreatePrimaryECC(hierarchy Handle, auth []byte) (Handle, Public, error) {
	params := createParams(nil, nil, srkTemplate())
	hs, rp, err := t.run(cmdSpec{
		cc: ccCreatePrimary, handles: []Handle{hierarchy},
		sessions: []Session{PasswordSession(auth)}, params: params, nOutH: 1,
	})
	if err != nil {
		return 0, Public{}, err
	}
	// outPublic, creationData, creationHash, creationTicket, name.
	r := reader{p: rp}
	pubBytes := r.tpm2b(maxPublic)
	_ = r.tpm2b(maxBuffer) // TPM2B_CREATION_DATA
	_ = r.tpm2b(maxDigest) // creationHash
	_ = r.u16()            // TPMT_TK_CREATION.tag
	_ = r.u32()            // .hierarchy
	_ = r.tpm2b(maxDigest) // .digest
	name := r.tpm2b(maxName)
	if err := r.end(); err != nil {
		t.flushQuiet(hs[0])
		return 0, Public{}, fmt.Errorf("tpm2: CreatePrimary response: %w", err)
	}
	pub, err := ParsePublic(pubBytes)
	if err != nil {
		t.flushQuiet(hs[0])
		return 0, Public{}, err
	}
	if string(pub.Name()) != string(name) {
		t.flushQuiet(hs[0])
		return 0, Public{}, errors.New("tpm2: CreatePrimary name does not match its public area")
	}
	t.setName(hs[0], pub.Name())
	return hs[0], pub, nil
}

// Create makes a sealed data object under parent holding sealed (at most
// 128 bytes), with authValue objAuth. The object is dictionary-attack
// protected (wrong objAuth counts toward lockout) when objAuth is non-empty
// and noDA when it is empty (there is nothing to guess). Use CreateSealed
// to choose explicitly. s authorizes parent.
func (t *TPM) Create(parent Handle, sealed []byte, objAuth []byte, s Session) (Private, Public, error) {
	return t.CreateSealed(parent, sealed, objAuth, len(objAuth) == 0, s)
}

// CreateSealed is Create with an explicit noDA choice. With a salted
// session (HMACSession.WithAuth) the sensitive area (objAuth and sealed)
// and the returned private blob cross the bus encrypted.
func (t *TPM) CreateSealed(parent Handle, sealed, objAuth []byte, noDA bool, s Session) (Private, Public, error) {
	return t.createSealed(parent, sealed, objAuth, noDA, nil, s)
}

// createSealed is CreateSealed with an authPolicy (nil for none).
func (t *TPM) createSealed(parent Handle, sealed, objAuth []byte, noDA bool, policy []byte, s Session) (Private, Public, error) {
	if len(sealed) == 0 || len(sealed) > 128 {
		return nil, Public{}, fmt.Errorf("tpm2: sealed data of %d bytes: want 1..128", len(sealed))
	}
	if len(objAuth) > 32 {
		return nil, Public{}, fmt.Errorf("tpm2: object auth of %d bytes: want at most 32 (SHA-256 digest size)", len(objAuth))
	}
	if len(policy) != 0 && len(policy) != 32 {
		return nil, Public{}, fmt.Errorf("tpm2: auth policy of %d bytes: want a SHA-256 digest", len(policy))
	}
	params := createParams(objAuth, sealed, sealedPolicyTemplate(noDA, policy))
	defer clear(params)
	_, rp, err := t.run(cmdSpec{
		cc: ccCreate, handles: []Handle{parent}, sessions: []Session{s}, params: params,
	})
	if err != nil {
		return nil, Public{}, err
	}
	// outPrivate, outPublic, creationData, creationHash, creationTicket.
	r := reader{p: rp}
	priv := r.tpm2b(maxPrivate)
	pubBytes := r.tpm2b(maxPublic)
	_ = r.tpm2b(maxBuffer)
	_ = r.tpm2b(maxDigest)
	_ = r.u16()
	_ = r.u32()
	_ = r.tpm2b(maxDigest)
	if err := r.end(); err != nil {
		return nil, Public{}, fmt.Errorf("tpm2: Create response: %w", err)
	}
	pub, err := ParsePublic(pubBytes)
	if err != nil {
		return nil, Public{}, err
	}
	return Private(append([]byte(nil), priv...)), pub, nil
}

// Load loads an object created under parent and returns its transient
// handle. s authorizes parent. A TPM whose storage seed changed (cleared)
// rejects the blob, typically with TPM_RC_INTEGRITY or TPM_RC_HANDLE.
func (t *TPM) Load(parent Handle, priv Private, pub Public, s Session) (Handle, error) {
	if len(priv) == 0 || len(priv) > maxPrivate || len(pub.raw) == 0 || len(pub.raw) > maxPublic {
		return 0, errors.New("tpm2: Load: bad blob sizes")
	}
	var p buf
	p.tpm2b(priv)
	p.tpm2b(pub.raw)
	hs, rp, err := t.run(cmdSpec{
		cc: ccLoad, handles: []Handle{parent}, sessions: []Session{s}, params: p, nOutH: 1,
	})
	if err != nil {
		return 0, err
	}
	r := reader{p: rp}
	name := r.tpm2b(maxName)
	if err := r.end(); err != nil {
		t.flushQuiet(hs[0])
		return 0, fmt.Errorf("tpm2: Load response: %w", err)
	}
	if string(name) != string(pub.Name()) {
		t.flushQuiet(hs[0])
		return 0, errors.New("tpm2: Load name does not match the public area")
	}
	t.setName(hs[0], pub.Name())
	return hs[0], nil
}

// Unseal returns the data of a loaded sealed object; s authorizes it. With
// a salted session (HMACSession.WithAuth) the data crosses the bus
// encrypted. The response buffer is cleared after the data is copied out.
func (t *TPM) Unseal(obj Handle, s Session) ([]byte, error) {
	_, rp, err := t.run(cmdSpec{cc: ccUnseal, handles: []Handle{obj}, sessions: []Session{s}})
	if err != nil {
		return nil, err
	}
	defer clear(rp)
	r := reader{p: rp}
	d := r.tpm2b(maxBuffer)
	if err := r.end(); err != nil {
		return nil, fmt.Errorf("tpm2: Unseal response: %w", err)
	}
	return append([]byte(nil), d...), nil
}

// FlushContext removes a transient object or session from the TPM.
func (t *TPM) FlushContext(h Handle) error {
	var p buf
	p.u32(uint32(h))
	_, _, err := t.run(cmdSpec{cc: ccFlushContext, params: p})
	t.mu.Lock()
	delete(t.names, h)
	t.mu.Unlock()
	return err
}

func (t *TPM) flushQuiet(h Handle) { _ = t.FlushContext(h) }

func (t *TPM) setName(h Handle, name []byte) {
	t.mu.Lock()
	t.names[h] = name
	t.mu.Unlock()
}

// LockoutStatus is the TPM's dictionary-attack state (TPM_PT_LOCKOUT_*).
type LockoutStatus struct {
	Counter  uint32        // TPM_PT_LOCKOUT_COUNTER: failures counted now
	MaxTries uint32        // TPM_PT_MAX_AUTH_FAIL: failures that lock it out
	Interval time.Duration // TPM_PT_LOCKOUT_INTERVAL: one failure forgotten per interval
	Recovery time.Duration // TPM_PT_LOCKOUT_RECOVERY: lockoutAuth retry delay
}

// LockedOut: DA-protected objects refuse authorization (TPM_RC_LOCKOUT),
// by the TPM's own rules (TCG reference CheckLockedOut, IncrementLockout,
// DASelfHeal; audit D-08): failedTries >= maxTries locks out. A
// LOCKOUT_INTERVAL of 0 disables dictionary-attack protection (failures
// are not counted and the counter is cleared), so a leftover counter is
// no lockout then; but MAX_AUTH_FAIL 0 locks out whatever the interval
// (0 >= 0), see Permanent.
func (l LockoutStatus) LockedOut() bool {
	switch {
	case l.MaxTries == 0:
		return true
	case l.Interval == 0:
		return false
	}
	return l.Counter >= l.MaxTries
}

// Permanent: locked out with MAX_AUTH_FAIL 0. No wait ends it; only a
// change of the dictionary-attack parameters (TPM2_DictionaryAttackParameters,
// lockout authorization) does.
func (l LockoutStatus) Permanent() bool { return l.MaxTries == 0 }

// RetryAfter is how long until one more attempt is allowed when locked
// out: at most one LOCKOUT_INTERVAL, after which the counter drops by one.
// It is 0 when not locked out, and when the lockout is Permanent.
func (l LockoutStatus) RetryAfter() time.Duration {
	if !l.LockedOut() || l.Permanent() {
		return 0
	}
	return l.Interval
}

// LockoutStatus reads the dictionary-attack properties. Read-only, needs
// no authorization, and works while the TPM is locked out.
func (t *TPM) LockoutStatus() (LockoutStatus, error) {
	m, err := t.GetCapabilityProperties()
	if err != nil {
		return LockoutStatus{}, err
	}
	for _, p := range []uint32{ptLockoutCounter, ptMaxAuthFail, ptLockoutInterval, ptLockoutRecovery} {
		if _, ok := m[p]; !ok {
			return LockoutStatus{}, fmt.Errorf("tpm2: TPM did not report property 0x%X", p)
		}
	}
	return LockoutStatus{
		Counter:  m[ptLockoutCounter],
		MaxTries: m[ptMaxAuthFail],
		Interval: time.Duration(m[ptLockoutInterval]) * time.Second,
		Recovery: time.Duration(m[ptLockoutRecovery]) * time.Second,
	}, nil
}
