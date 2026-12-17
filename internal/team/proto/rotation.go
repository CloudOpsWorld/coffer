package proto

import (
	"errors"
	"fmt"

	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

// Rotation lists (P6-16). At a removal the server flags the item versions
// the removed key could open (chain.Flag); TypeRotateList lists them to
// the admins of their scopes, or with Released every version released to
// a member in the last 90 days (the emergency stop's list, §11.3). The
// server cannot re-version an item (it has no plaintext): an admin does,
// with `coffer team edit`, which resolves the item's flags.

// TypeRotateList lists rotation flags (RotateListReq; response:
// RotateList). Members only; a member who administers no scope gets an
// empty list.
const TypeRotateList uint16 = 44

// MaxRotateList caps the flags of one RotateList page.
const MaxRotateList = 1024

// errRotate is every rotation list decoding failure.
var errRotate = errors.New("proto: malformed rotation list")

// RotateListReq asks for the flags of Scope ("": every scope the caller
// administers): those not resolved, or with All every one, or with
// Released (not with All) every (item, version, member) released in the
// last 90 days. After, when set, is the key of the last flag the caller
// read (its scope, item, version, member and reason; its Time is not
// sent): the page starts strictly after it in chain.CompareFlags order.
// A key cursor, not a count: a flag resolved, pruned or added between two
// pages moves no other flag (review I1).
type RotateListReq struct {
	Scope    string
	Released bool
	All      bool
	After    *chain.Flag
}

// rotateListReqSize is the largest encoded RotateListReq.
const rotateListReqSize = 4 + chain.MaxScope + 1 + 1 + 1 + flagKeySize

// flagKeySize is the largest encoded flag key (a cursor).
const flagKeySize = 4 + chain.MaxScope + 16 + 8 + 1 + 32

// Marshal is Bytes(scope) ‖ U8 released ‖ U8 all ‖ U8 has-after, then
// with After its key: Bytes(scope) ‖ item[16] ‖ U64 v ‖ U8 reason ‖
// member[32].
func (r RotateListReq) Marshal() []byte {
	var e wire.Enc
	e.String(r.Scope)
	e.U8(boolByte(r.Released))
	e.U8(boolByte(r.All))
	e.U8(boolByte(r.After != nil))
	if a := r.After; a != nil {
		e.String(a.Scope)
		e.Fixed(a.Item[:])
		e.U64(a.V)
		e.U8(a.Reason)
		e.Fixed(a.Member[:])
	}
	return e.Out()
}

// UnmarshalRotateListReq strictly decodes a RotateListReq: a scope of at
// most chain.MaxScope bytes, flags 0 or 1, not both Released and All, and
// a cursor (when set) of a scope of at most chain.MaxScope bytes and a
// reason of 0 (a release) to chain.FlagGroupGrant.
func UnmarshalRotateListReq(b []byte) (RotateListReq, error) {
	d := wire.NewDec(b, rotateListReqSize)
	r := RotateListReq{Scope: d.String(chain.MaxScope)}
	r.Released = readBool(d, "rotation list released flag")
	r.All = readBool(d, "rotation list all flag")
	if readBool(d, "rotation list cursor flag") {
		a := &chain.Flag{Scope: d.String(chain.MaxScope)}
		copy(a.Item[:], d.Fixed(16))
		a.V = d.U64()
		a.Reason = d.U8()
		copy(a.Member[:], d.Fixed(32))
		if a.Reason > chain.FlagGroupGrant {
			d.Fail(fmt.Errorf("%w: cursor reason %d", errRotate, a.Reason))
		}
		r.After = a
	}
	if err := d.Done(); err != nil {
		return RotateListReq{}, err
	}
	if r.Released && r.All {
		return RotateListReq{}, fmt.Errorf("%w: released and all together", errRotate)
	}
	return r, nil
}

// FlagView is one listed flag and the item's current version: the flag is
// resolved when Current > V. A release listed with Released has Reason 0.
type FlagView struct {
	chain.Flag
	Current uint64
}

// Resolved reports whether a newer version of the item was written.
func (f FlagView) Resolved() bool { return f.Current > f.V }

// maxFlagView is the largest encoded FlagView.
const maxFlagView = chain.MaxFlag + 8

func (f FlagView) encode(e *wire.Enc) {
	e.Fixed(f.Item[:])
	e.U64(f.V)
	e.String(f.Scope)
	e.U8(f.Reason)
	e.Fixed(f.Member[:])
	e.U64(uint64(f.Time))
	e.U64(f.Current)
}

func decodeFlagView(d *wire.Dec) FlagView {
	var f FlagView
	copy(f.Item[:], d.Fixed(16))
	f.V = d.U64()
	f.Scope = d.String(chain.MaxScope)
	f.Reason = d.U8()
	copy(f.Member[:], d.Fixed(32))
	f.Time = int64(d.U64())
	f.Current = d.U64()
	if f.Reason > chain.FlagGroupGrant {
		d.Fail(fmt.Errorf("%w: reason %d", errRotate, f.Reason))
	}
	return f
}

// RotateList is one page of a rotation list, More set when flags follow.
type RotateList struct {
	Flags []FlagView
	More  bool
}

// Marshal is U16 n ‖ n × (item[16] ‖ U64 v ‖ Bytes(scope) ‖ U8 reason ‖
// member[32] ‖ U64 time ‖ U64 current) ‖ U8 more.
func (l RotateList) Marshal() []byte {
	var e wire.Enc
	e.U16(uint16(len(l.Flags)))
	for _, f := range l.Flags {
		f.encode(&e)
	}
	e.U8(boolByte(l.More))
	return e.Out()
}

// UnmarshalRotateList strictly decodes a RotateList of at most
// MaxRotateList flags, each of reason 0 (a release) to
// chain.FlagGroupGrant, and its More flag (0 or 1).
func UnmarshalRotateList(b []byte) (RotateList, error) {
	d := wire.NewDec(b, 2+MaxRotateList*maxFlagView+1)
	n := d.U16()
	if n > MaxRotateList {
		return RotateList{}, fmt.Errorf("%w: %d flags", errRotate, n)
	}
	var l RotateList
	for range n {
		f := decodeFlagView(d)
		if d.Err() != nil {
			break
		}
		l.Flags = append(l.Flags, f)
	}
	l.More = readBool(d, "rotation list more flag")
	if err := d.Done(); err != nil {
		return RotateList{}, err
	}
	return l, nil
}
