package tpmhw

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"coffer/internal/tpm2"
)

// coffer's NV counter indices (controller ruling, superseding R19's single
// index 0x01AC0FFE): one counter per user, in the owner-range block
// 0x01AC0000-0x01AC0FFF. A user's search starts at NVIndexStart(uid) and
// takes the first free index upward, wrapping within the block; an index
// that is already defined (another user's, or anyone else's) is skipped and
// never touched. The chosen index is recorded in the vault header's counter
// kind, and only that index is used afterwards.
const (
	NVIndexFirst tpm2.Handle = 0x01AC0000
	NVIndexCount             = 0x1000
)

// InNVRange reports whether idx is in coffer's NV index block.
func InNVRange(idx tpm2.Handle) bool { return idx >= NVIndexFirst && idx < NVIndexFirst+NVIndexCount }

// NVIndexStart is where uid's search for a free index starts:
// 0x01AC0000 + (SHA-256(uid) mod 0x1000).
func NVIndexStart(uid string) tpm2.Handle {
	sum := sha256.Sum256([]byte(uid))
	return NVIndexFirst + tpm2.Handle(binary.BigEndian.Uint64(sum[24:])%NVIndexCount)
}

// ProvisionNVCounter defines coffer's counter template at the first free
// index from NVIndexStart(uid) upward (see NVIndexFirst), gives it its
// first increment (so it is written) and returns it. The caller owns tp.
// Use it only where creating a counter is legitimate (a new vault, a
// restore, an explicit rebase).
func ProvisionNVCounter(tp *tpm2.TPM, uid string) (tpm2.Handle, error) {
	return provisionNV(realNV{TPM: tp, open: Fixed(tp)}, uid)
}

func provisionNV(tp nvTPM, uid string) (tpm2.Handle, error) {
	off := uint32(NVIndexStart(uid) - NVIndexFirst)
	for i := uint32(0); i < NVIndexCount; i++ {
		idx := NVIndexFirst + tpm2.Handle((off+i)%NVIndexCount)
		_, err := tp.NVReadPublic(idx)
		if err == nil {
			continue // occupied: never touched
		}
		if !isHandle(err) {
			return 0, fmt.Errorf("tpmhw: read NV index 0x%08X: %w", uint32(idx), err)
		}
		if err := tp.NVDefineCounter(idx, nil); err != nil {
			if _, rerr := tp.NVReadPublic(idx); rerr == nil {
				continue // defined meanwhile by someone else
			}
			return 0, fmt.Errorf("tpmhw: define NV counter 0x%08X: %w", uint32(idx), err)
		}
		// First increment through the checked path (template verified).
		if _, err := newNVCounter(tp, idx, false).Read(); err != nil {
			return 0, err
		}
		return idx, nil
	}
	return 0, errors.New("tpmhw: no free NV index left in coffer's block 0x01AC0000-0x01AC0FFF")
}
