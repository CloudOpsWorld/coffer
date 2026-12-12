package tpmhw

import (
	"errors"
	"fmt"
	"sync"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// ErrCounterGone: coffer's NV counter index is not defined although it must
// be (it was seen before, or the caller opened the counter without
// provisioning). The TPM was cleared, or someone with owner authorization
// removed the index, which is how a rollback would be hidden. Errors
// carrying it also match hw.ErrHardwareGone.
var ErrCounterGone = errors.New("tpmhw: coffer's TPM NV counter is missing (the TPM was cleared or the index was removed)")

// nvTPM is the part of *tpm2.TPM the counter uses.
type nvTPM interface {
	NVReadPublic(idx tpm2.Handle) (tpm2.NVPublic, error)
	NVDefineCounter(idx tpm2.Handle, ownerAuth []byte) error
	NVIncrement(idx tpm2.Handle) error
	NVReadCounter(idx tpm2.Handle) (uint64, error)
}

// NVCounter is the machine rollback counter (hw.Counter) on a TPM NV
// counter index (TPM_NT_COUNTER, 8 bytes, AUTHREAD|AUTHWRITE with an empty
// index authValue, NO_DA, no policy: tpm2.CounterPublic).
//
// Values are the TPM's own: a TPM counter starts, on its first increment,
// at the highest value any counter on the chip has had, so the first value
// is not 1. Setup therefore defines the index and increments it once, and
// from then on Increment returns exactly the previous Read()+1 (the only
// property the vault relies on).
//
// Provisioning (defining a missing index) is the caller's decision, made
// when the counter is constructed, because the counter cannot see the
// vault header: provision=true is for setup (no vault on this machine yet,
// or a rebase from another counter after an authenticated open); otherwise
// a missing index is ErrCounterGone. Even a provisioning counter never
// redefines an index this NVCounter value has already seen; a newly
// constructed provisioning counter does define a vanished index again, so
// callers must not provision outside setup.
//
// Every Read and Increment first checks the index's public area against
// coffer's template (anything else is tpm2.ErrForeignIndex and nothing
// more is sent to it). Residual risk: the check and the NV_Read /
// NV_Increment are separate commands, and NV_Read uses a password session
// that is not bound to the checked name. With the usual empty owner auth,
// a local process that can open the TPM could, in that gap, undefine the
// index, define an ordinary index at the same handle and write a lower
// value, and Read would return it (the vault's exact-landing check on the
// next Increment then fails, but one rolled-back open would pass). The fix
// is to authorize NV_Read / NV_Increment with an HMAC session over the
// checked name (as tpm2.NVUndefine does), which needs new tpm2 entry
// points; not done here.
type NVCounter struct {
	mu        sync.Mutex
	tp        nvTPM
	idx       tpm2.Handle
	provision bool
	seen      bool
}

// NewNVCounter returns the counter at idx (coffer uses
// tpm2.CofferNVIndex). With provision it defines the index on first use if
// it is absent; see NVCounter. Owner authorization is the empty value.
func NewNVCounter(tp *tpm2.TPM, idx tpm2.Handle, provision bool) *NVCounter {
	return newNVCounter(tp, idx, provision)
}

func newNVCounter(tp nvTPM, idx tpm2.Handle, provision bool) *NVCounter {
	return &NVCounter{tp: tp, idx: idx, provision: provision}
}

func (c *NVCounter) Strength() hw.Strength { return hw.StrengthHardware }

func gone(idx tpm2.Handle, err error) error {
	return fmt.Errorf("%w (%w) [index 0x%08X: %v]", ErrCounterGone, hw.ErrHardwareGone, uint32(idx), err)
}

func isHandle(err error) bool {
	var rc *tpm2.RCError
	return errors.As(err, &rc) && rc.IsHandle()
}

// ready makes sure the index is coffer's and readable: checks the public
// area, provisions a missing index if allowed, and finishes the initial
// increment of a defined-but-never-written one (a crash during setup).
func (c *NVCounter) ready() error {
	tmpl := tpm2.CounterPublic(c.idx)
	pub, err := c.tp.NVReadPublic(c.idx)
	if isHandle(err) {
		if !c.provision || c.seen {
			return gone(c.idx, err)
		}
		if err := c.tp.NVDefineCounter(c.idx, nil); err != nil {
			return fmt.Errorf("tpmhw: define NV counter 0x%08X: %w", uint32(c.idx), err)
		}
		pub, err = c.tp.NVReadPublic(c.idx)
	}
	if err != nil {
		if isHandle(err) {
			return gone(c.idx, err)
		}
		return fmt.Errorf("tpmhw: read NV counter public area: %w", err)
	}
	if !pub.MatchesTemplate(tmpl) {
		return fmt.Errorf("%w (index 0x%08X: nameAlg 0x%04X, attributes 0x%08X, %d-byte policy, size %d)",
			tpm2.ErrForeignIndex, uint32(c.idx), pub.NameAlg, pub.Attributes, len(pub.AuthPolicy), pub.DataSize)
	}
	c.seen = true
	if !pub.Written() {
		if err := c.tp.NVIncrement(c.idx); err != nil {
			return fmt.Errorf("tpmhw: initial NV counter increment: %w", err)
		}
	}
	return nil
}

func (c *NVCounter) Read() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ready(); err != nil {
		return 0, err
	}
	return c.read()
}

func (c *NVCounter) read() (uint64, error) {
	v, err := c.tp.NVReadCounter(c.idx)
	if isHandle(err) {
		return 0, gone(c.idx, err)
	}
	if err != nil {
		return 0, fmt.Errorf("tpmhw: read NV counter: %w", err)
	}
	return v, nil
}

// Increment steps the counter by one and returns the new value. The vault
// checks that it is the value it wrote into the header (Read()+1).
func (c *NVCounter) Increment() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ready(); err != nil {
		return 0, err
	}
	if err := c.tp.NVIncrement(c.idx); err != nil {
		if isHandle(err) {
			return 0, gone(c.idx, err)
		}
		return 0, fmt.Errorf("tpmhw: increment NV counter: %w", err)
	}
	return c.read()
}
