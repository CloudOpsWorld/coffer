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

// nvTPM is what the counter needs from the TPM: unauthenticated
// NV_ReadPublic and owner-authorized NV_DefineSpace, plus a session for
// commands bound to a verified public area.
type nvTPM interface {
	NVReadPublic(idx tpm2.Handle) (tpm2.NVPublic, error)
	NVDefine(pub tpm2.NVPublic, ownerAuth []byte) error
	boundNV() (nvBound, func(), error)
}

// nvBound runs NV_Increment / NV_Read authorized over the name of pub
// (tpm2.NVIncrementAuth / NVReadCounterAuth): the TPM refuses them if the
// index it holds is not exactly pub.
type nvBound interface {
	Increment(pub tpm2.NVPublic) error
	Read(pub tpm2.NVPublic) (uint64, error)
}

// realNV is nvTPM on a *tpm2.TPM. Each bound use creates coffer's primary
// and one salted HMAC session (the index authValue is empty, so the
// session's HMAC key is the session key alone), under the Fixed lock.
type realNV struct {
	*tpm2.TPM
	open Opener
}

type sessionNV struct {
	tp *tpm2.TPM
	s  *tpm2.HMACSession
}

func (r realNV) boundNV() (nvBound, func(), error) {
	tp, release, err := r.open()
	if err != nil {
		return nil, nil, err
	}
	_, _, s, done, err := primary(tp)
	if err != nil {
		release()
		return nil, nil, err
	}
	return sessionNV{tp, s}, func() { done(); release() }, nil
}

func (b sessionNV) Increment(pub tpm2.NVPublic) error {
	return b.tp.NVIncrementAuth(pub, b.s.WithAuth(nil))
}

func (b sessionNV) Read(pub tpm2.NVPublic) (uint64, error) {
	return b.tp.NVReadCounterAuth(pub, b.s.WithAuth(nil))
}

// NVCounter is the machine rollback counter (hw.Counter) on a TPM NV
// counter index (TPM_NT_COUNTER, 8 bytes, AUTHREAD|AUTHWRITE with an empty
// index authValue, NO_DA: tpm2.CounterPublic; coffer's per-user indices
// carry the user's OwnerTag in AuthPolicy, as an owner tag only, never
// used for authorization: see nvindex.go). Linux only in
// practice: Windows TBS blocks NV_DefineSpace for standard users (ruling
// R18), and no real-hardware test exercises it.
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
// more is sent to it), then runs NV_Increment / NV_Read in a salted HMAC
// session whose authorization covers the name of that checked public area
// (controller ruling on the Task 6 TOCTOU). An index swapped in between
// the check and the use (say an ordinary index holding a lower value) has
// another name, so the TPM refuses the command; that is reported as
// tpm2.ErrForeignIndex. coffer's index is NO_DA, but the TPM decides
// whether a failed authorization counts toward the dictionary-attack
// lockout from the index it holds when the command runs (reference
// IncrementLockout / IsDAExempted), not from the one coffer checked: a
// DA-protected index swapped in by someone who can undefine and define
// NV indices (empty owner auth) makes the refusal count one chip-wide DA
// failure (audit D-04). The error says so.
type NVCounter struct {
	mu        sync.Mutex
	tp        nvTPM
	idx       tpm2.Handle
	owner     []byte // the template's AuthPolicy: OwnerTag(uid), or nil
	provision bool
	seen      bool

	afterCheck func() // swtpm tests: runs between the check and the bound session
}

// NewNVCounter returns the counter at idx (coffer: the user's index in
// NVIndexFirst's block, chosen by ProvisionNVCounter). With provision it defines the index on first use if
// it is absent; see NVCounter. Owner authorization is the empty value.
// Bound commands take the Fixed(tp) lock.
func NewNVCounter(tp *tpm2.TPM, idx tpm2.Handle, provision bool) *NVCounter {
	return newNVCounter(realNV{TPM: tp, open: Fixed(tp)}, idx, provision)
}

func newNVCounter(tp nvTPM, idx tpm2.Handle, provision bool) *NVCounter {
	return &NVCounter{tp: tp, idx: idx, provision: provision}
}

// NewOwnedNVCounter returns uid's counter at idx (see OwnerTag): the
// index must match coffer's template with uid's owner tag (anything else
// is tpm2.ErrForeignIndex), and it is never defined here (a missing index
// is ErrCounterGone). Bound commands take the Fixed(tp) lock.
func NewOwnedNVCounter(tp *tpm2.TPM, idx tpm2.Handle, uid string) *NVCounter {
	return &NVCounter{tp: realNV{TPM: tp, open: Fixed(tp)}, idx: idx, owner: OwnerTag(uid)}
}

// template is coffer's counter template at c.idx with c's owner tag.
func (c *NVCounter) template() tpm2.NVPublic { return ownedTemplate(c.idx, c.owner) }

func ownedTemplate(idx tpm2.Handle, owner []byte) tpm2.NVPublic {
	p := tpm2.CounterPublic(idx)
	p.AuthPolicy = owner
	return p
}

func (c *NVCounter) Strength() hw.Strength { return hw.StrengthHardware }

func gone(idx tpm2.Handle, err error) error {
	return fmt.Errorf("%w (%w) [index 0x%08X: %v]", ErrCounterGone, hw.ErrHardwareGone, uint32(idx), err)
}

func isHandle(err error) bool {
	var rc *tpm2.RCError
	return errors.As(err, &rc) && rc.IsHandle()
}

// check reads and verifies the index's public area, provisioning a missing
// index if allowed.
func (c *NVCounter) check() (tpm2.NVPublic, error) {
	pub, err := c.tp.NVReadPublic(c.idx)
	if isHandle(err) {
		if !c.provision || c.seen {
			return pub, gone(c.idx, err)
		}
		if err := c.tp.NVDefine(c.template(), nil); err != nil {
			return pub, fmt.Errorf("tpmhw: define NV counter 0x%08X: %w", uint32(c.idx), err)
		}
		pub, err = c.tp.NVReadPublic(c.idx)
	}
	if err != nil {
		if isHandle(err) {
			return pub, gone(c.idx, err)
		}
		return pub, fmt.Errorf("tpmhw: read NV counter public area: %w", err)
	}
	if !pub.MatchesTemplate(c.template()) {
		return pub, fmt.Errorf("%w (index 0x%08X: nameAlg 0x%04X, attributes 0x%08X, %d-byte policy, size %d)",
			tpm2.ErrForeignIndex, uint32(c.idx), pub.NameAlg, pub.Attributes, len(pub.AuthPolicy), pub.DataSize)
	}
	c.seen = true
	return pub, nil
}

// boundErr maps a failed bound command: an authorization failure means
// the index is no longer the one checked.
func (c *NVCounter) boundErr(op string, err error) error {
	var rc *tpm2.RCError
	switch {
	case isHandle(err):
		return gone(c.idx, err)
	case errors.As(err, &rc) && rc.IsAuthFail():
		return fmt.Errorf("%w (index 0x%08X changed between the check and the %s: %v; if the index swapped in is "+
			"dictionary-attack protected, this refusal counted toward the TPM's dictionary-attack lockout)",
			tpm2.ErrForeignIndex, uint32(c.idx), op, err)
	}
	return fmt.Errorf("tpmhw: NV counter %s: %w", op, err)
}

// do checks the index, opens a bound session and runs fn with a verified,
// written public area: a defined-but-never-written index (a crash during
// setup) first gets its initial increment, after which its public area
// (now with TPMA_NV_WRITTEN, hence another name) is checked again.
func (c *NVCounter) do(fn func(b nvBound, pub tpm2.NVPublic) (uint64, error)) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pub, err := c.check()
	if err != nil {
		return 0, err
	}
	if c.afterCheck != nil {
		c.afterCheck()
	}
	b, done, err := c.tp.boundNV()
	if err != nil {
		return 0, fmt.Errorf("tpmhw: NV counter session: %w", err)
	}
	defer done()
	if !pub.Written() {
		if err := b.Increment(pub); err != nil {
			return 0, c.boundErr("initial increment", err)
		}
		if pub, err = c.check(); err != nil {
			return 0, err
		}
		if !pub.Written() {
			return 0, fmt.Errorf("tpmhw: NV counter 0x%08X still unwritten after its first increment", uint32(c.idx))
		}
	}
	return fn(b, pub)
}

func (c *NVCounter) read(b nvBound, pub tpm2.NVPublic) (uint64, error) {
	v, err := b.Read(pub)
	if err != nil {
		return 0, c.boundErr("read", err)
	}
	return v, nil
}

func (c *NVCounter) Read() (uint64, error) { return c.do(c.read) }

// Increment steps the counter by one and returns the new value. The vault
// checks that it is the value it wrote into the header (Read()+1).
func (c *NVCounter) Increment() (uint64, error) {
	return c.do(func(b nvBound, pub tpm2.NVPublic) (uint64, error) {
		if err := b.Increment(pub); err != nil {
			return 0, c.boundErr("increment", err)
		}
		return c.read(b, pub)
	})
}
