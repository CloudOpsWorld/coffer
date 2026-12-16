package proto

import (
	"bytes"
	"errors"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

// ---- groups (plan 3, P3-8, P3-13) ----

// Caps and sentinels of the group messages.
const (
	// MaxGroupGrants is the most grant ids one GroupGrantList carries.
	MaxGroupGrants = 4096
	// MaxWrapBatch is the most wraps one WrapList carries, and the most
	// members one wrap job lists as missing.
	MaxWrapBatch = 256
	// MaxGroupJobs is the most jobs one GroupJobList carries.
	MaxGroupJobs = 64

	// LatestRekey in a GroupKeyReq asks for the latest complete key.
	LatestRekey uint32 = 0xffffffff
	// NoRekey in a GroupJob's From says there is no earlier complete key.
	NoRekey uint32 = 0xffffffff

	// GroupJobKey and GroupJobWrap are the kinds of a GroupJob: generate
	// the group's key at a rekey, or wrap it to the members that lack a
	// wrap.
	GroupJobKey  uint8 = 1
	GroupJobWrap uint8 = 2

	groupGrantsReqSize = 16
	groupKeyReqSize    = 16 + 4
	maxGroupGrantList  = 4 + MaxGroupGrants*16 + 1
	maxGroupKeyView    = 4 + groupkey.MaxSignedKey + 1 + 4 + groupkey.MaxSignedWrap
	maxGroupJob        = 1 + 16 + 4 + 4 + 4 + MaxWrapBatch*32
	maxGroupJobList    = 4 + MaxGroupJobs*maxGroupJob
	maxWrapList        = 16 + 4 + 4 + MaxWrapBatch*(4+groupkey.MaxSignedWrap)
	maxRewrapList      = 16 + 4 + 4 + items.MaxShares*(4+items.MaxSignedRewrap)
)

var (
	errGroupIDsOrder = errors.New("proto: group grant ids not in strictly ascending order")
	errGroupJobKind  = errors.New("proto: unknown group job kind")
	errMissingOrder  = errors.New("proto: missing members not in strictly ascending order")
	errKeyJobMissing = errors.New("proto: a key job lists missing members")
)

// GroupGrantsReq (TypeGroupGrants) asks for the ids of the complete grants
// to the caller's groups above After, ascending; zero means from the start.
type GroupGrantsReq struct{ After [16]byte }

func (r GroupGrantsReq) Marshal() []byte { return bytes.Clone(r.After[:]) }

func UnmarshalGroupGrantsReq(b []byte) (GroupGrantsReq, error) {
	d := wire.NewDec(b, groupGrantsReqSize)
	var r GroupGrantsReq
	copy(r.After[:], d.Fixed(16))
	return r, d.Done()
}

// GroupGrantList is the GroupGrants response: at most MaxGroupGrants ids,
// strictly ascending; More means ids above the last remain.
type GroupGrantList struct {
	IDs  [][16]byte
	More bool
}

func (r GroupGrantList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.IDs)))
	for _, id := range r.IDs {
		e.Fixed(id[:])
	}
	putBool(&e, r.More)
	return e.Out()
}

// UnmarshalGroupGrantList strictly decodes a GroupGrantList: at most
// MaxGroupGrants ids in strictly ascending order, a 0/1 More.
func UnmarshalGroupGrantList(b []byte) (GroupGrantList, error) {
	d := wire.NewDec(b, maxGroupGrantList)
	n := d.U32()
	if n > MaxGroupGrants {
		return GroupGrantList{}, wire.ErrTooLong
	}
	var r GroupGrantList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var id [16]byte
		copy(id[:], d.Fixed(16))
		if d.Err() == nil && i > 0 && bytes.Compare(r.IDs[i-1][:], id[:]) >= 0 {
			return GroupGrantList{}, errGroupIDsOrder
		}
		r.IDs = append(r.IDs, id)
	}
	r.More = getBool(d)
	if err := d.Done(); err != nil {
		return GroupGrantList{}, err
	}
	return r, nil
}

// GroupKeyReq (TypeGetGroupKey) asks for the group's key at Rekey, or the
// latest complete one (LatestRekey).
type GroupKeyReq struct {
	Group [16]byte
	Rekey uint32
}

func (r GroupKeyReq) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Group[:])
	e.U32(r.Rekey)
	return e.Out()
}

func UnmarshalGroupKeyReq(b []byte) (GroupKeyReq, error) {
	d := wire.NewDec(b, groupKeyReqSize)
	var r GroupKeyReq
	copy(r.Group[:], d.Fixed(16))
	r.Rekey = d.U32()
	return r, d.Done()
}

// GroupKeyView is the GetGroupKey response: the signed groupkey.Key, whether
// its re-key is complete, and the caller's signed groupkey.Wrap of it (empty
// when the caller has none).
type GroupKeyView struct {
	Key      []byte
	Complete bool
	Wrap     []byte
}

func (r GroupKeyView) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Key)
	putBool(&e, r.Complete)
	e.Bytes(r.Wrap)
	return e.Out()
}

// UnmarshalGroupKeyView strictly decodes a GroupKeyView: a non-empty key
// within groupkey.MaxSignedKey, a 0/1 flag, a wrap within
// groupkey.MaxSignedWrap (possibly empty).
func UnmarshalGroupKeyView(b []byte) (GroupKeyView, error) {
	d := wire.NewDec(b, maxGroupKeyView)
	r := GroupKeyView{Key: d.Bytes(groupkey.MaxSignedKey)}
	r.Complete = getBool(d)
	r.Wrap = d.Bytes(groupkey.MaxSignedWrap)
	if err := d.Done(); err != nil {
		return GroupKeyView{}, err
	}
	if len(r.Key) == 0 {
		return GroupKeyView{}, wire.ErrTruncated
	}
	return r, nil
}

// GroupJob is one background job of a member (P3-4): Kind GroupJobKey
// asks it to generate the group's key at Rekey, GroupJobWrap to wrap that
// key to the members in Missing. From is the latest complete earlier
// rekey, or NoRekey.
type GroupJob struct {
	Kind    uint8
	Group   [16]byte
	Rekey   uint32
	From    uint32
	Missing [][32]byte
}

// GroupJobList is the GroupJobs response, at most MaxGroupJobs jobs.
type GroupJobList struct{ Jobs []GroupJob }

func (r GroupJobList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Jobs)))
	for _, j := range r.Jobs {
		e.U8(j.Kind)
		e.Fixed(j.Group[:])
		e.U32(j.Rekey)
		e.U32(j.From)
		e.U32(uint32(len(j.Missing)))
		for _, m := range j.Missing {
			e.Fixed(m[:])
		}
	}
	return e.Out()
}

// UnmarshalGroupJobList strictly decodes a GroupJobList: at most
// MaxGroupJobs jobs of kind 1 or 2, each with at most MaxWrapBatch missing
// members in strictly ascending order (none for a key job).
func UnmarshalGroupJobList(b []byte) (GroupJobList, error) {
	d := wire.NewDec(b, maxGroupJobList)
	n := d.U32()
	if n > MaxGroupJobs {
		return GroupJobList{}, wire.ErrTooLong
	}
	var r GroupJobList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		j := GroupJob{Kind: d.U8()}
		if d.Err() == nil && j.Kind != GroupJobKey && j.Kind != GroupJobWrap {
			return GroupJobList{}, errGroupJobKind
		}
		copy(j.Group[:], d.Fixed(16))
		j.Rekey = d.U32()
		j.From = d.U32()
		m := d.U32()
		if d.Err() == nil && m > MaxWrapBatch {
			return GroupJobList{}, wire.ErrTooLong
		}
		for k := uint32(0); k < m && d.Err() == nil; k++ {
			var id [32]byte
			copy(id[:], d.Fixed(32))
			if d.Err() == nil && k > 0 && bytes.Compare(j.Missing[k-1][:], id[:]) >= 0 {
				return GroupJobList{}, errMissingOrder
			}
			j.Missing = append(j.Missing, id)
		}
		if d.Err() == nil && j.Kind == GroupJobKey && len(j.Missing) != 0 {
			return GroupJobList{}, errKeyJobMissing
		}
		r.Jobs = append(r.Jobs, j)
	}
	if err := d.Done(); err != nil {
		return GroupJobList{}, err
	}
	return r, nil
}

// WrapList is the body of PutGroupWraps: signed groupkey.Wrap objects for
// the group's key at Rekey, at most MaxWrapBatch.
type WrapList struct {
	Group [16]byte
	Rekey uint32
	Wraps [][]byte
}

func (r WrapList) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Group[:])
	e.U32(r.Rekey)
	e.U32(uint32(len(r.Wraps)))
	for _, w := range r.Wraps {
		e.Bytes(w)
	}
	return e.Out()
}

// UnmarshalWrapList strictly decodes a WrapList: 1 to MaxWrapBatch
// non-empty wraps within groupkey.MaxSignedWrap.
func UnmarshalWrapList(b []byte) (WrapList, error) {
	d := wire.NewDec(b, maxWrapList)
	var r WrapList
	copy(r.Group[:], d.Fixed(16))
	r.Rekey = d.U32()
	n := d.U32()
	if d.Err() == nil && (n == 0 || n > MaxWrapBatch) {
		return WrapList{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		w := d.Bytes(groupkey.MaxSignedWrap)
		if d.Err() == nil && len(w) == 0 {
			d.Fail(wire.ErrTruncated)
		}
		r.Wraps = append(r.Wraps, w)
	}
	if err := d.Done(); err != nil {
		return WrapList{}, err
	}
	return r, nil
}

// RewrapList is the body of PutRewraps: one grant's signed items.Rewrap
// objects at the group key of Rekey, at most items.MaxShares.
type RewrapList struct {
	Grant   [16]byte
	Rekey   uint32
	Rewraps [][]byte
}

func (r RewrapList) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Grant[:])
	e.U32(r.Rekey)
	e.U32(uint32(len(r.Rewraps)))
	for _, w := range r.Rewraps {
		e.Bytes(w)
	}
	return e.Out()
}

// UnmarshalRewrapList strictly decodes a RewrapList: 1 to items.MaxShares
// non-empty re-wraps within items.MaxSignedRewrap.
func UnmarshalRewrapList(b []byte) (RewrapList, error) {
	d := wire.NewDec(b, maxRewrapList)
	var r RewrapList
	copy(r.Grant[:], d.Fixed(16))
	r.Rekey = d.U32()
	n := d.U32()
	if d.Err() == nil && (n == 0 || n > items.MaxShares) {
		return RewrapList{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		w := d.Bytes(items.MaxSignedRewrap)
		if d.Err() == nil && len(w) == 0 {
			d.Fail(wire.ErrTruncated)
		}
		r.Rewraps = append(r.Rewraps, w)
	}
	if err := d.Done(); err != nil {
		return RewrapList{}, err
	}
	return r, nil
}
