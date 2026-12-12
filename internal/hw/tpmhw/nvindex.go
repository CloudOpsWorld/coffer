package tpmhw

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// coffer's NV counter indices (controller rulings, superseding R19's single
// index 0x01AC0FFE): each user owns exactly one counter index in the block
// 0x01AC0000-0x01AC0FFF. An index is the user's when its public area is
// coffer's counter template with AuthPolicy = OwnerTag(uid). The policy is
// only an owner tag: the index has no POLICYREAD/POLICYWRITE, so reads and
// increments stay AUTHREAD/AUTHWRITE with the empty authValue, bound to the
// checked name (which covers the tag). A user's search starts at
// NVIndexStart(uid) and goes upward, wrapping within the block, until it
// meets the user's index (found) or a free slot (where it may be
// provisioned); every other index is skipped and never touched.
const (
	NVIndexFirst tpm2.Handle = 0x01AC0000
	NVIndexCount             = 0x1000
)

// InNVRange reports whether idx is in coffer's NV index block.
func InNVRange(idx tpm2.Handle) bool { return idx >= NVIndexFirst && idx < NVIndexFirst+NVIndexCount }

// NVIndexStart is where uid's search starts: 0x01AC0000 + (SHA-256(uid)
// mod 0x1000).
func NVIndexStart(uid string) tpm2.Handle {
	sum := sha256.Sum256([]byte(uid))
	return NVIndexFirst + tpm2.Handle(binary.BigEndian.Uint64(sum[24:])%NVIndexCount)
}

// OwnerTag is uid's owner tag, the AuthPolicy of uid's counter index:
// SHA-256("coffer nv owner v1" || uid).
func OwnerTag(uid string) []byte {
	sum := sha256.Sum256([]byte("coffer nv owner v1" + uid))
	return sum[:]
}

// FindNVCounter returns uid's counter index (mine true), or the free slot
// where it would be provisioned (mine false). Nothing is defined. The
// caller owns tp.
func FindNVCounter(tp *tpm2.TPM, uid string) (idx tpm2.Handle, mine bool, err error) {
	return findNV(realNV{TPM: tp, open: Fixed(tp)}, uid)
}

func findNV(tp nvTPM, uid string) (tpm2.Handle, bool, error) {
	owner := OwnerTag(uid)
	off := uint32(NVIndexStart(uid) - NVIndexFirst)
	for i := uint32(0); i < NVIndexCount; i++ {
		idx := NVIndexFirst + tpm2.Handle((off+i)%NVIndexCount)
		pub, err := tp.NVReadPublic(idx)
		switch {
		case isHandle(err):
			return idx, false, nil
		case err != nil:
			return 0, false, fmt.Errorf("tpmhw: read NV index 0x%08X: %w", uint32(idx), err)
		case pub.MatchesTemplate(ownedTemplate(idx, owner)):
			return idx, true, nil
		}
		// occupied by someone else: skipped, never touched
	}
	return 0, false, errors.New("tpmhw: no free NV index left in coffer's block 0x01AC0000-0x01AC0FFF")
}

// UserNVCounter returns uid's counter (bound to the index FindNVCounter
// finds), or an error matching hw.ErrHardwareGone if uid has none on this
// TPM. Nothing is defined. The caller owns tp.
func UserNVCounter(tp *tpm2.TPM, uid string) (*NVCounter, error) {
	return userNV(realNV{TPM: tp, open: Fixed(tp)}, uid)
}

func userNV(tp nvTPM, uid string) (*NVCounter, error) {
	idx, mine, err := findNV(tp, uid)
	if err != nil {
		return nil, err
	}
	if !mine {
		return nil, fmt.Errorf("%w: no TPM NV counter is set up for this user yet", hw.ErrHardwareGone)
	}
	return &NVCounter{tp: tp, idx: idx, owner: OwnerTag(uid)}, nil
}

// ProvisionNVCounter returns uid's counter index, defining it at the first
// free slot (and giving it its first increment) only if uid has none yet.
// The caller owns tp. Use it only where creating the counter is legitimate
// (a new vault, a restore, an adopted transfer, an explicit rebase).
func ProvisionNVCounter(tp *tpm2.TPM, uid string) (tpm2.Handle, error) {
	return provisionNV(realNV{TPM: tp, open: Fixed(tp)}, uid)
}

func provisionNV(tp nvTPM, uid string) (tpm2.Handle, error) {
	for attempt := 0; attempt < 3; attempt++ {
		idx, mine, err := findNV(tp, uid)
		if err != nil {
			return 0, err
		}
		c := &NVCounter{tp: tp, idx: idx, owner: OwnerTag(uid)}
		if !mine {
			if err := tp.NVDefine(c.template(), nil); err != nil {
				if _, rerr := tp.NVReadPublic(idx); rerr == nil {
					continue // defined meanwhile by someone else: search again
				}
				return 0, fmt.Errorf("tpmhw: define NV counter 0x%08X: %w", uint32(idx), err)
			}
		}
		// Written (first increment) through the checked path.
		if _, err := c.Read(); err != nil {
			return 0, err
		}
		return idx, nil
	}
	return 0, errors.New("tpmhw: could not define an NV counter index (slots taken concurrently)")
}
