package tpm2

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// NVDefineCounter defines coffer's counter template (CounterPublic) at idx,
// authorized by the owner hierarchy's auth value. The index's own authValue
// is empty.
//
// A fresh counter is not readable: TPMA_NV_WRITTEN stays clear and
// NV_Read fails with TPM_RC_NV_UNINITIALIZED until the first NVIncrement,
// which sets it to the highest value any counter on this TPM has had
// (TCG Part 1, NV counters). Callers that need a readable counter do the
// define and one NVIncrement at setup; NVPublic.Written tells, after a
// crash in between, whether that increment still has to happen.
func (t *TPM) NVDefineCounter(idx Handle, ownerAuth []byte) error {
	return t.nvDefineSpace(CounterPublic(idx), ownerAuth)
}

// NVDefine defines pub (coffer's counter template, possibly with an owner
// tag in AuthPolicy) with an empty index authValue, authorized by the
// owner hierarchy's auth value.
func (t *TPM) NVDefine(pub NVPublic, ownerAuth []byte) error { return t.nvDefineSpace(pub, ownerAuth) }

// nvDefineSpace defines an arbitrary NV public area with an empty index
// authValue (tests use it to plant foreign indices).
func (t *TPM) nvDefineSpace(pub NVPublic, ownerAuth []byte) error {
	if pub.Index>>24 != 0x01 {
		return fmt.Errorf("tpm2: 0x%08X is not an NV index handle", uint32(pub.Index))
	}
	var p buf
	p.u16(0) // auth: empty authValue for the index
	p.tpm2b(pub.marshal())
	_, _, err := t.run(cmdSpec{
		cc: ccNVDefineSpace, handles: []Handle{RHOwner},
		sessions: []Session{PasswordSession(ownerAuth)}, params: p,
	})
	return err
}

// NVIncrement increments the counter at idx, authorized by the index's
// (empty) authValue.
func (t *TPM) NVIncrement(idx Handle) error {
	_, _, err := t.run(cmdSpec{
		cc: ccNVIncrement, handles: []Handle{idx, idx},
		sessions: []Session{PasswordSession(nil)},
	})
	return err
}

// NVReadCounter reads the 8-byte counter at idx. A never-incremented
// counter returns an *RCError with IsNVUninitialized.
func (t *TPM) NVReadCounter(idx Handle) (uint64, error) {
	var p buf
	p.u16(8) // size
	p.u16(0) // offset
	_, rp, err := t.run(cmdSpec{
		cc: ccNVRead, handles: []Handle{idx, idx},
		sessions: []Session{PasswordSession(nil)}, params: p,
	})
	if err != nil {
		return 0, err
	}
	r := reader{p: rp}
	d := r.tpm2b(maxBuffer)
	if err := r.end(); err != nil {
		return 0, fmt.Errorf("tpm2: NV_Read response: %w", err)
	}
	if len(d) != 8 {
		return 0, fmt.Errorf("tpm2: NV_Read returned %d bytes, want 8", len(d))
	}
	return binary.BigEndian.Uint64(d), nil
}

// NVReadPublic returns the public area of idx. An undefined index returns
// an *RCError with IsHandle. The returned name is checked against the
// public area, and the area against idx.
func (t *TPM) NVReadPublic(idx Handle) (NVPublic, error) {
	_, rp, err := t.run(cmdSpec{cc: ccNVReadPublic, handles: []Handle{idx}})
	if err != nil {
		return NVPublic{}, err
	}
	r := reader{p: rp}
	pubBytes := r.tpm2b(maxBuffer)
	name := r.tpm2b(maxName)
	if err := r.end(); err != nil {
		return NVPublic{}, fmt.Errorf("tpm2: NV_ReadPublic response: %w", err)
	}
	pub, err := parseNVPublic(pubBytes)
	if err != nil {
		return NVPublic{}, err
	}
	if pub.Index != idx {
		return NVPublic{}, fmt.Errorf("tpm2: NV_ReadPublic(0x%08X) returned index 0x%08X", uint32(idx), uint32(pub.Index))
	}
	if n := pub.Name(); n != nil && string(n) != string(name) {
		return NVPublic{}, errors.New("tpm2: NV_ReadPublic name does not match the public area")
	}
	return pub, nil
}

// NVUndefine removes idx, authorized for the owner hierarchy by s, but
// only if its current public area matches expect (ignoring
// TPMA_NV_WRITTEN); any other index is left alone and ErrForeignIndex
// returned. Nothing but NV_ReadPublic is sent unless the check passes.
//
// The check and the undefine are two commands. With a password session
// (PasswordSession(ownerAuth)) another process could swap the index in
// between. With a salted HMAC session (hmacSession.WithAuth(ownerAuth))
// the authorization HMAC covers the name of the public area that passed
// the check (it is not read again), so the TPM refuses the undefine if the
// index it holds is any other. Use the HMAC session on real hardware.
func (t *TPM) NVUndefine(idx Handle, s Session, expect NVPublic) error {
	if expect.Index != idx {
		return fmt.Errorf("%w (expected public area names 0x%08X, not 0x%08X)", ErrForeignIndex, uint32(expect.Index), uint32(idx))
	}
	cur, err := t.NVReadPublic(idx)
	if err != nil {
		return err
	}
	if !cur.MatchesTemplate(expect) {
		return fmt.Errorf("%w (index 0x%08X: attributes 0x%08X, %d-byte policy, size %d)",
			ErrForeignIndex, uint32(idx), cur.Attributes, len(cur.AuthPolicy), cur.DataSize)
	}
	_, _, err = t.run(cmdSpec{
		cc: ccNVUndefineSpace, handles: []Handle{RHOwner, idx},
		sessions: []Session{s},
		names:    [][]byte{binary.BigEndian.AppendUint32(nil, uint32(RHOwner)), cur.Name()},
	})
	return err
}

// nvBound runs an NV command on pub.Index authorized (authHandle and
// nvIndex both being the index, i.e. AUTHREAD/AUTHWRITE) by s over the
// name of pub, the public area the caller verified, instead of a name
// read again from the TPM. With a salted HMAC session
// (HMACSession.WithAuth(indexAuth)) the TPM then refuses the command
// (TPM_RC_BAD_AUTH / AUTH_FAIL) if the index it holds at that handle is not
// exactly pub: an index swapped in after the check has another name. The
// refusal is judged against the swapped-in index: if that one lacks
// TPMA_NV_NO_DA, the failure counts toward the chip-wide dictionary-attack
// lockout even though pub is NO_DA (audit D-04).
func (t *TPM) nvBound(cc uint32, pub NVPublic, s Session, params []byte) ([]byte, error) {
	if pub.Index>>24 != 0x01 {
		return nil, fmt.Errorf("tpm2: 0x%08X is not an NV index handle", uint32(pub.Index))
	}
	name := pub.Name()
	if name == nil {
		return nil, errors.New("tpm2: NV public area has no SHA-256 name to bind the authorization to")
	}
	_, rp, err := t.run(cmdSpec{
		cc: cc, handles: []Handle{pub.Index, pub.Index},
		sessions: []Session{s}, params: params,
		names: [][]byte{name, name},
	})
	return rp, err
}

// NVIncrementAuth is NVIncrement authorized by s over the name of pub (the
// verified public area; see nvBound). Incrementing a never-written counter
// sets TPMA_NV_WRITTEN and so changes its name: re-read the public area
// before the next bound command.
func (t *TPM) NVIncrementAuth(pub NVPublic, s Session) error {
	_, err := t.nvBound(ccNVIncrement, pub, s, nil)
	return err
}

// NVReadCounterAuth is NVReadCounter authorized by s over the name of pub
// (the verified public area; see nvBound). With a salted session the value
// crosses the bus encrypted.
func (t *TPM) NVReadCounterAuth(pub NVPublic, s Session) (uint64, error) {
	var p buf
	p.u16(8) // size
	p.u16(0) // offset
	rp, err := t.nvBound(ccNVRead, pub, s, p)
	if err != nil {
		return 0, err
	}
	r := reader{p: rp}
	d := r.tpm2b(maxBuffer)
	if err := r.end(); err != nil {
		return 0, fmt.Errorf("tpm2: NV_Read response: %w", err)
	}
	if len(d) != 8 {
		return 0, fmt.Errorf("tpm2: NV_Read returned %d bytes, want 8", len(d))
	}
	return binary.BigEndian.Uint64(d), nil
}
