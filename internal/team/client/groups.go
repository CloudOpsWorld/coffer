package client

// Groups (plan 3, spec §6.2, §10.6): a grant to a group seals each
// approver's share once, to the group's key, and every member of the group
// opens it with its own wrap of that key.
//
// Trust: nothing about a group is the server's word. Membership, the
// group's scope and its re-key count come from the verified state. A group
// key is accepted only through groupkey.VerifyKey on it (its generator a
// current member), and only at the re-key count the caller needs: the
// group's current one for an approval (GroupKey), the grant's own or its
// re-wraps' for a use. Two valid keys can exist at one re-key count (two
// members' attempts): every use pins the key hash the grant names, or the
// one its re-wraps name, and a member's wrap is opened with
// groupkey.OpenWrap, which checks the seed against the key's public half.
// Wraps are made to the public keys of the verified state's members, never
// to keys the server names.
//
// Secrets: a group private key is never persisted (P3-12). It is opened
// inside Keys.With and wiped before With returns, on every path, through
// wipeSeed, as is every a_v this file rebuilds (PF3-8). No group seed
// lives across network I/O.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// newRewraps is items.NewRewraps (a var so tests can make a member send
// re-wraps of wrong shares).
var newRewraps = items.NewRewraps

// checkRewrapped checks, inside Keys.With, that t's shares re-wrapped to
// fp's key combine into a_v that opens t's version with this member's
// cached W (sealedW): items.OpenVersion, ErrSharesCorrupt if not (T8-3).
// Everything opened is wiped.
func checkRewrapped(t rewrapTodo, fp *groupkey.Private, sealedW []byte, id *identity.Identity) error {
	a, err := items.GroupGrantKey(t.ver, t.g, fp, t.rewraps)
	if err != nil {
		return err
	}
	defer wipeSeed(a)
	w, err := id.Open(proto.InfoW, sealedW)
	if err != nil {
		return err
	}
	defer secmem.Wipe(w)
	content, err := items.OpenVersion(t.ver, a, w)
	secmem.Wipe(content)
	return err
}

// wipeSeed zeroes a group seed or a share rebuilt from one. Every such
// wipe in this package goes through it, so tests can record them (PF3-8).
var wipeSeed = secmem.Wipe

// openWrap and newGroupKey are groupkey.OpenWrap and groupkey.New; vars so
// tests can count the seeds opened.
var (
	openWrap    = groupkey.OpenWrap
	newGroupKey = groupkey.New
)

// wrapBatch is the most wraps one PutGroupWraps frame carries
// (proto.MaxWrapBatch; a var so tests can split a job into batches).
var wrapBatch = proto.MaxWrapBatch

const (
	// maxGroupPages bounds the GroupGrants pages of one listing.
	maxGroupPages = 1 << 12
	// maxGroupJobRounds bounds the job listings of one GroupJobs, as
	// maxReshareRounds does for Reshare.
	maxGroupJobRounds = 16
	// maxRefused bounds the memory of refused group grants.
	maxRefused = proto.MaxGroupGrants
)

// errGroupSkip marks a group job left until the next sync: it does not
// match the verified state, or a step of it cannot be done.
var errGroupSkip = errors.New("team: group key job skipped")

// ---- keys ----

// servedKey is a group key record the server served, verified: the key
// (groupkey.VerifyKey on the verified state), whether its re-key is
// complete, and this member's wrap of it (groupkey.VerifyWrap; HasWrap
// false when the server holds none).
type servedKey struct {
	Key      groupkey.Key
	Complete bool
	Wrap     groupkey.Wrap
	HasWrap  bool
}

// groupKey fetches the key of group at rekey (proto.LatestRekey: the latest
// complete one) and this member's wrap of it, and verifies both on st. No
// key there is ErrGroupKeyPending; a key whose generator left the group
// (P3-18) or above the verified state's re-key count (the state lags) is
// ErrGroupKeyPending or ErrGroupChanged; any other failure is ErrRefused.
//
// pin (nil: none) names the key hashes that grants validated on st pin
// (their approvals, by admins outside the group, name them). A key below
// the group's current re-key count whose generator, or a wrap whose
// wrapper, left the group is accepted when pin accepts its hash (T8-1:
// groupkey.VerifyPinnedKey and VerifyPinnedWrap; OpenWrap still demands
// that the seed derive the key). The current key always passes VerifyKey.
func (s *session) groupKey(st *teamlog.State, group [16]byte, rekey uint32, pin func([32]byte) bool) (servedKey, error) {
	b, err := s.callIO(proto.TypeGetGroupKey, proto.GroupKeyReq{Group: group, Rekey: rekey}.Marshal())
	if errors.Is(err, ErrNotFound) {
		return servedKey{}, fmt.Errorf("%w: the server holds no key of group %x at that re-key count", ErrGroupKeyPending, group[:4])
	}
	if err != nil {
		return servedKey{}, err
	}
	v, err := proto.UnmarshalGroupKeyView(b)
	if err != nil {
		return servedKey{}, fmt.Errorf("%w: malformed group key: %v", ErrRefused, err)
	}
	sk, err := wire.UnmarshalSigned(v.Key)
	if err != nil {
		return servedKey{}, fmt.Errorf("%w: malformed group key: %v", ErrRefused, err)
	}
	k, err := groupkey.VerifyKey(st, sk)
	pinned := false
	if errors.Is(err, groupkey.ErrNotMember) && pin != nil {
		if uk, uerr := groupkey.UnmarshalKey(sk.Body); uerr == nil && pin(uk.Hash()) {
			if pk, perr := groupkey.VerifyPinnedKey(st, sk, uk.Hash()); perr == nil {
				k, err, pinned = pk, nil, true
			}
		}
	}
	switch {
	case errors.Is(err, groupkey.ErrStale):
		return servedKey{}, fmt.Errorf("%w: %v", ErrGroupChanged, err)
	case errors.Is(err, groupkey.ErrNotMember):
		return servedKey{}, fmt.Errorf("%w: the group's key was made by %s, who is no longer in the group; the group is being re-keyed (%v)",
			ErrGroupKeyPending, s.c.who(sk.Signer), err)
	case err != nil:
		return servedKey{}, fmt.Errorf("%w: the server's group key: %v", ErrRefused, err)
	}
	if k.GroupID != group || rekey != proto.LatestRekey && k.Rekey != rekey {
		return servedKey{}, fmt.Errorf("%w: the server returned another group key", ErrRefused)
	}
	out := servedKey{Key: k, Complete: v.Complete}
	if len(v.Wrap) > 0 {
		sw, err := wire.UnmarshalSigned(v.Wrap)
		if err != nil {
			return servedKey{}, fmt.Errorf("%w: malformed group key wrap: %v", ErrRefused, err)
		}
		w, err := groupkey.VerifyWrap(st, k, sw)
		if errors.Is(err, groupkey.ErrNotMember) && pin != nil && (pinned || pin(k.Hash())) {
			if g, ok := st.Group(group); ok && k.Rekey < g.Rekey {
				w, err = groupkey.VerifyPinnedWrap(st, k, sw, s.c.cfg.Keys.KeyID())
			}
		}
		if err != nil {
			return servedKey{}, fmt.Errorf("%w: your wrap of the group key at rekey %d (by %s): %v", ErrRefused, k.Rekey, s.c.who(sw.Signer), err)
		}
		if w.Member != s.c.cfg.Keys.KeyID() {
			return servedKey{}, fmt.Errorf("%w: the server returned another member's wrap", ErrRefused)
		}
		out.Wrap, out.HasWrap = w, true
	}
	return out, nil
}

// who names a member for an error: its directory name, quoted.
func (c *Client) who(id [32]byte) string { return fmt.Sprintf("%q", c.MemberName(id)) }

// currentGroupKey is the latest complete key of group, which must be at the
// group's current re-key count on st (else ErrGroupKeyPending).
func (s *session) currentGroupKey(st *teamlog.State, group [16]byte) (groupkey.Key, error) {
	g, ok := st.Group(group)
	if !ok {
		return groupkey.Key{}, fmt.Errorf("%w: no live group %x", ErrNotFound, group[:4])
	}
	sk, err := s.groupKey(st, group, proto.LatestRekey, nil)
	if err != nil {
		return groupkey.Key{}, err
	}
	if !sk.Complete || sk.Key.Rekey != g.Rekey {
		return groupkey.Key{}, fmt.Errorf("%w: group %q is at rekey %d, its latest complete key at rekey %d", ErrGroupKeyPending,
			g.Name, g.Rekey, sk.Key.Rekey)
	}
	return sk.Key, nil
}

// GroupKey returns the latest complete key of group, verified with
// groupkey.VerifyKey on the verified state; its Rekey must be the group's
// current one, else ErrGroupKeyPending.
func (c *Client) GroupKey(ctx context.Context, group [16]byte) (groupkey.Key, error) {
	st := c.State()
	if st == nil {
		return groupkey.Key{}, ErrNoHead
	}
	var k groupkey.Key
	err := c.do(ctx, func(s *session) error {
		var err error
		k, err = s.currentGroupKey(st, group)
		return err
	})
	return k, err
}

// groupGrantKey rebuilds a_v of the group grant g of ver (validated on st)
// with this member's wrap of the group key (P3-12): GetGrant for the
// re-wraps, the key at the shares' re-key count (the re-wraps' when there
// are any, else the grant's own, whose hash the approvals name), then,
// inside Keys.With, OpenWrap and items.GroupGrantKey, the group private
// key wiped before With returns. The caller wipes a with wipeSeed. It also
// returns who made the bytes (re-wrappers and the key's generator), for
// corrupt. A wrap or a share that does not open names who made it (T7-3).
//
// Re-wraps at a re-key count below the group's current one are accepted
// without their re-wrapper being a member (VerifyOldRewrap, T8-3), and the
// key they name is trusted on that name (the pin): the use itself checks
// them, since the combined shares must open the version (OpenVersion:
// ErrSharesCorrupt names the re-wrappers and the generator).
func (c *Client) groupGrantKey(ctx context.Context, st *teamlog.State, ver items.Version, g items.Grant) (a []byte, blame *groupBlame, err error) {
	var sk servedKey
	var rws []items.Rewrap
	err = c.do(ctx, func(s *session) error {
		view, err := s.getGrant(g.ID)
		if err != nil {
			return err
		}
		rekey := g.GroupRekey
		if len(view.Rewraps) > 0 {
			if view.RewrapRekey <= g.GroupRekey {
				return fmt.Errorf("%w: re-wraps at rekey %d for a grant approved at %d", ErrRefused, view.RewrapRekey, g.GroupRekey)
			}
			rekey = view.RewrapRekey
		}
		// The grant pins the key it was approved at (T8-1), or the one its
		// re-wraps name (T8-3, checked by the open).
		pin := func(h [32]byte) bool { return h == g.GroupKeyHash }
		if rekey != g.GroupRekey {
			named := rewrapKeyHashes(view.Rewraps)
			pin = func(h [32]byte) bool { return named[h] }
		}
		if sk, err = s.groupKey(st, g.Group, rekey, pin); err != nil {
			return err
		}
		if !sk.HasWrap {
			return fmt.Errorf("%w: the server holds no wrap of the group key at rekey %d for you yet", ErrGroupKeyPending, rekey)
		}
		if rekey == g.GroupRekey {
			if sk.Key.Hash() != g.GroupKeyHash {
				return fmt.Errorf("%w: the server's group key at rekey %d is not the one the grant names", ErrRefused, rekey)
			}
			return nil
		}
		for _, b := range view.Rewraps {
			sr, err := wire.UnmarshalSigned(b)
			if err != nil {
				return fmt.Errorf("%w: malformed re-wrap: %v", ErrRefused, err)
			}
			r, err := verifyRewrapAt(st, g, sk.Key, sr)
			if err != nil {
				return fmt.Errorf("%w: a re-wrap of the grant (by %s): %v", ErrRefused, c.who(sr.Signer), err)
			}
			rws = append(rws, r)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	var rewrappers [][32]byte
	for _, r := range rws {
		rewrappers = append(rewrappers, r.Rewrapper)
	}
	blame = &groupBlame{rekey: sk.Key.Rekey, rewrappers: rewrappers, generator: sk.Key.Generator}
	var openErr error
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		p, err := openWrap(sk.Key, sk.Wrap, id)
		if err != nil {
			openErr = err
			return err
		}
		defer p.WipeWith(wipeSeed)
		a, err = items.GroupGrantKey(ver, g, p, rws)
		return err
	})
	switch {
	case err == nil:
		return a, blame, nil
	case errors.Is(err, ErrLocked):
		return nil, nil, err
	case openErr != nil:
		return nil, nil, c.wrapErr(sk.Key, sk.Wrap, openErr)
	case errors.Is(err, items.ErrOpen) && len(rewrappers) > 0:
		return nil, nil, fmt.Errorf("%w: the grant's shares re-wrapped to the group key at rekey %d do not open; possible sources: "+
			"the re-wraps by %s (the signatures show who sent which bytes, not which were wrong); request access again",
			err, sk.Key.Rekey, c.namesText(rewrappers))
	case errors.Is(err, items.ErrOpen):
		return nil, nil, fmt.Errorf("%w: the grant's shares sealed to the group key at rekey %d do not open; possible sources: "+
			"the approvals by %s; request access again", err, sk.Key.Rekey, c.namesText(approversOf(g)))
	}
	return nil, nil, err
}

// verifyRewrapAt verifies a re-wrap of g to key: VerifyRewrap, or, at a
// re-key count below the group's current one, VerifyOldRewrap when its
// re-wrapper left the group (T8-3).
func verifyRewrapAt(st *teamlog.State, g items.Grant, key groupkey.Key, sr wire.Signed) (items.Rewrap, error) {
	r, err := items.VerifyRewrap(st, g, key, sr)
	if errors.Is(err, items.ErrNotInGroup) {
		if grp, ok := st.Group(g.Group); ok && key.Rekey < grp.Rekey {
			return items.VerifyOldRewrap(st, g, key, sr)
		}
	}
	return r, err
}

// rewrapKeyHashes is the set of key hashes the (undecoded, unverified)
// re-wraps name: the pin of an older key whose generator left, which only
// the open of the combined shares confirms (T8-3).
func rewrapKeyHashes(rws [][]byte) map[[32]byte]bool {
	out := map[[32]byte]bool{}
	for _, b := range rws {
		if sr, err := wire.UnmarshalSigned(b); err == nil {
			if r, err := items.UnmarshalRewrap(sr.Body); err == nil {
				out[r.KeyHash] = true
			}
		}
	}
	return out
}

// wrapErr is a wrap of k that does not open for this member (T7-3): it
// names the wrapper and the key's generator.
func (c *Client) wrapErr(k groupkey.Key, w groupkey.Wrap, err error) error {
	return fmt.Errorf("%w: your wrap of the group key at rekey %d does not open; it was made by %s, the key by %s "+
		"(remove the member who sent bad data from the group, then request access again)", err, k.Rekey, c.who(w.Wrapper), c.who(k.Generator))
}

func approversOf(g items.Grant) [][32]byte {
	out := make([][32]byte, len(g.Approvals))
	for i, a := range g.Approvals {
		out[i] = a.Approver
	}
	return out
}

// ---- approvals ----

// refuseInGroup refuses, without I/O, an approval by a member of group
// (P3-6): the zero group passes.
func (c *Client) refuseInGroup(group [16]byte) error {
	if group == ([16]byte{}) {
		return nil
	}
	st := c.State()
	if st == nil {
		return ErrNoHead
	}
	if st.InGroup(group, c.cfg.Keys.KeyID()) {
		return fmt.Errorf("%w: you are a member of the group this request is for; an admin outside it must approve", items.ErrApproverInGroup)
	}
	return nil
}

// prepareGroup is PrepareApprove's and PrepareJoin's group step, after
// prepareVersion: for a request for a group, on the verified state, this
// admin is not in it, the scope has enough admins outside it
// (items.CheckGroupApprovable with need = max(policy k, the served def's
// K), PF3-6), and the requester is in it (PF3-4); then pr.Group and
// pr.GroupKey (currentGroupKey). A personal request is left as it is.
func (s *session) prepareGroup(pr *PendingRequest) error {
	group := pr.Request.Group
	if group == ([16]byte{}) {
		return nil
	}
	st := s.c.State()
	if err := s.c.refuseInGroup(group); err != nil {
		return err
	}
	def, err := items.UnmarshalShareDef(pr.Share.Def)
	if err != nil {
		return err
	}
	need := max(int(st.Policy(pr.Version.Scope, uint8(pr.Version.Tier)).K), int(def.K))
	if err := items.CheckGroupApprovable(st, pr.Version.Scope, pr.Version.Tier, group, need); err != nil {
		return err
	}
	if !st.InGroup(group, pr.Request.Requester) {
		return fmt.Errorf("%w: the requester is not in the group", items.ErrNotInGroup)
	}
	g, _ := st.Group(group)
	k, err := s.currentGroupKey(st, group)
	if err != nil {
		return err
	}
	pr.Group, pr.GroupKey = &g, &k
	return nil
}

// checkGroupApproval is BuildApproval's group check on st now (CPU only):
// pr.GroupKey is set exactly for a request for a group, of that group; the
// group is live; this admin is not in it (ErrApproverInGroup); the key is
// at its current re-key count (ErrGroupChanged); enough admins outside it
// (CheckGroupApprovable, need = max(policy k, def's K)); the requester in
// it for a first approval (PF3-4); rights use only (P3-7); and a pending
// grant joined is of the group and at this key (ErrGroupChanged).
func (c *Client) checkGroupApproval(st *teamlog.State, pr PendingRequest, def items.ShareDef, rights uint8) error {
	group := pr.Request.Group
	if group == ([16]byte{}) {
		if pr.GroupKey != nil {
			return fmt.Errorf("%w: a group key for a personal request", ErrRefused)
		}
		return nil
	}
	k := pr.GroupKey
	if k == nil || k.GroupID != group {
		return fmt.Errorf("%w: the request is for a group: prepare it again", ErrRefused)
	}
	g, ok := st.Group(group)
	if !ok || g.Scope != pr.Version.Scope {
		return fmt.Errorf("%w: group %x is not a live group of scope %q", ErrNoGrant, group[:4], pr.Version.Scope)
	}
	if g.Members[c.cfg.Keys.KeyID()] {
		return items.ErrApproverInGroup
	}
	if k.Rekey != g.Rekey {
		return fmt.Errorf("%w: the group is at rekey %d, the prepared key at %d", ErrGroupChanged, g.Rekey, k.Rekey)
	}
	need := max(int(st.Policy(pr.Version.Scope, uint8(pr.Version.Tier)).K), int(def.K))
	if err := items.CheckGroupApprovable(st, pr.Version.Scope, pr.Version.Tier, group, need); err != nil {
		return err
	}
	if rights != items.RightsUse {
		return fmt.Errorf("%w: a group grant is use only", ErrNoGrant)
	}
	p := pr.Pending
	if p == nil {
		if !g.Members[pr.Request.Requester] {
			return fmt.Errorf("%w: the requester is not in the group", items.ErrNotInGroup)
		}
		return nil
	}
	if p.Group != group || p.GroupRekey != k.Rekey || p.GroupKeyHash != k.Hash() {
		return fmt.Errorf("%w: the pending grant is at rekey %d of the group, its key at %d", ErrGroupChanged, p.GroupRekey, k.Rekey)
	}
	return nil
}

// ---- the grants of this member's groups, at Sync (P3-8) ----

// groupPass is what Sync's group listing found: every id listed, whether
// the listing ran to its end (full), and the new ids whose views and
// versions it fetched.
type groupPass struct {
	ids     [][16]byte
	full    bool
	fetched [][16]byte
	err     error
}

// groupGrantIDs lists the ids of the grants of this member's groups
// (TypeGroupGrants), page by page with After, until More is false. full is
// true only then; ids holds what was listed before any failure.
func (s *session) groupGrantIDs() (ids [][16]byte, full bool, err error) {
	var after [16]byte
	for range maxGroupPages {
		if s.c.life.Err() != nil {
			return ids, false, ErrLocked
		}
		b, err := s.callIO(proto.TypeGroupGrants, proto.GroupGrantsReq{After: after}.Marshal())
		if err != nil {
			return ids, false, err
		}
		l, err := proto.UnmarshalGroupGrantList(b)
		if err != nil {
			return ids, false, fmt.Errorf("%w: malformed group grant list: %v", ErrRefused, err)
		}
		if len(l.IDs) > 0 && bytes.Compare(l.IDs[0][:], after[:]) <= 0 {
			return ids, false, fmt.Errorf("%w: the group grant list went back", ErrRefused)
		}
		ids = append(ids, l.IDs...)
		if !l.More {
			return ids, true, nil
		}
		if len(l.IDs) == 0 {
			return ids, false, fmt.Errorf("%w: an empty group grant page with more to come", ErrRefused)
		}
		after = l.IDs[len(l.IDs)-1]
	}
	return ids, false, fmt.Errorf("%w: the group grant list does not end", ErrRefused)
}

// groupPass lists this member's group grants and fetches, for at most
// proto.MaxMail ids not cached (nor fetched for mail, nor refused at the
// log size seq), the grant and the version it covers into views and
// versions (keys: the key history of the log being verified). Nothing is
// checked here: processGroupPass checks on the committed state. A failure
// is kept in err (ErrLocked ends Sync); a fetch failure leaves the listing
// full.
func (s *session) groupPass(seq uint64, keys map[[32]byte]identity.Public, views map[[16]byte]proto.GrantView, versions map[[24]byte][]byte) groupPass {
	c := s.c
	var gp groupPass
	gp.ids, gp.full, gp.err = s.groupGrantIDs()
	if fatalIO(gp.err) {
		return gp
	}
	n := 0
	for _, id := range gp.ids {
		if c.cfg.Cache.Has(id) || c.refusedAt(id, seq) {
			continue
		}
		if _, ok := views[id]; ok {
			continue
		}
		if n >= proto.MaxMail {
			break
		}
		n++
		view, err := s.getGrant(id)
		if fatalIO(err) {
			gp.err = err
			return gp
		}
		if err != nil || len(view.Approvals) == 0 {
			continue
		}
		app, _, err := decodeApproval(view.Approvals[0].Signed)
		if err != nil {
			continue
		}
		if _, ok := versions[verKey(app.ItemID, app.V)]; !ok {
			_, raw, err := s.getVersionWith(app.ItemID, app.V, keys, c)
			if fatalIO(err) {
				gp.err = err
				return gp
			}
			if err != nil {
				continue
			}
			versions[verKey(app.ItemID, app.V)] = raw
		}
		views[id] = view
		gp.fetched = append(gp.fetched, id)
	}
	return gp
}

// processGroupPass, on the committed state: every fetched group grant that
// passes grantValid (ValidGrant with the group rules, this member in the
// group) goes into the cache and Granted; one that fails is remembered
// (refusedAt). After a full listing, the cached group grants it did not
// list (revoked, expired, superseded) are removed (Removed); after a
// listing cut short, none is.
func (c *Client) processGroupPass(gp groupPass, versions map[[24]byte][]byte, views map[[16]byte]proto.GrantView, res *SyncResult, now time.Time) {
	st := c.State()
	me := c.cfg.Keys.KeyID()
	for _, id := range gp.fetched {
		if c.cfg.Cache.Has(id) {
			continue
		}
		g, ok := grantOfView(views[id], me, versions)
		if !ok || g.Group == ([16]byte{}) || c.grantValid(st, g, now) != nil {
			c.noteRefused(id, st.Seq)
			continue
		}
		c.cfg.Cache.Put(g)
		res.Granted = append(res.Granted, id)
	}
	if !gp.full || gp.err != nil {
		return
	}
	listed := make(map[[16]byte]bool, len(gp.ids))
	for _, id := range gp.ids {
		listed[id] = true
	}
	for _, g := range c.cfg.Cache.List() {
		if g.Group != ([16]byte{}) && !listed[g.GrantID] && c.cfg.Cache.Remove(g.GrantID) {
			res.Removed = append(res.Removed, g.GrantID)
		}
	}
}

// refusedAt reports whether the group grant id was refused at the log size
// seq.
func (c *Client) refusedAt(id [16]byte, seq uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.refused[id]
	return ok && s == seq
}

func (c *Client) noteRefused(id [16]byte, seq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused == nil || len(c.refused) >= maxRefused {
		c.refused = make(map[[16]byte]uint64)
	}
	c.refused[id] = seq
}

// ---- background jobs (P3-4, P3-9, P3-14) ----

// GroupJobDone is one group job this member did, for the audit: the
// group, the re-key count, and how many wraps and grants' re-wraps it
// made.
type GroupJobDone struct {
	Group              [16]byte
	Rekey              uint32
	Wrapped, Rewrapped int
}

// GroupJobResult is what one GroupJobs did: the keys it made (key jobs)
// and the keys it wrapped to newcomers (wrap jobs).
type GroupJobResult struct{ Keys, Wraps []GroupJobDone }

// GroupJobs runs this member's group key jobs (TypeGroupJobs), each
// checked against the verified state first: a group that is not live
// there, that does not hold this member, whose re-key count is not the
// job's, or a wrap job naming a member who is not in the group, is
// skipped until the next sync (audited). A key job fetches its From key
// and this member's wrap of it, lists the group's grants (GroupGrants and
// GetGrant) and keeps exactly those the server would still release
// (ValidGrant on the verified state, no approver in the group, openable
// at From); then, in one Keys.With, opens From, makes the new key
// (groupkey.New), wraps it to every member of the verified state, checks
// that its own wrap opens and re-wraps the kept grants (items.NewRewraps),
// wiping both seeds; then it uploads the key, every wrap batch but the
// last, the re-wraps, and the last batch. A wrap job opens this member's
// wrap and wraps the key to the missing members. A replayed wrap or
// re-wrap upload (CodeConflict) counts as stored. c.life is checked
// between uploads: a lock ends it with ErrLocked. Only a connection
// failure or a lock ends it with an error; what it did before is returned
// either way.
func (c *Client) GroupJobs(ctx context.Context) (GroupJobResult, error) {
	var res GroupJobResult
	st := c.State()
	if st == nil {
		return res, ErrNoHead
	}
	err := c.do(ctx, func(s *session) error {
		for range maxGroupJobRounds {
			b, err := s.callIO(proto.TypeGroupJobs, nil)
			if err != nil {
				return err
			}
			l, err := proto.UnmarshalGroupJobList(b)
			if err != nil {
				return fmt.Errorf("%w: malformed group job list: %v", ErrRefused, err)
			}
			did := false
			for _, j := range l.Jobs {
				if c.life.Err() != nil {
					return ErrLocked
				}
				done, err := s.runGroupJob(st, j)
				switch {
				case fatalIO(err):
					return err
				case err != nil:
					c.audit(Event{Kind: "team-group-key", Decision: "refused", Detail: err.Error()})
				case j.Kind == proto.GroupJobKey:
					res.Keys, did = append(res.Keys, done), true
				default:
					res.Wraps, did = append(res.Wraps, done), true
				}
			}
			if !did {
				return nil
			}
		}
		return nil
	})
	if c.life.Err() != nil {
		return res, ErrLocked
	}
	return res, err
}

// runGroupJob checks j against st and does it.
func (s *session) runGroupJob(st *teamlog.State, j proto.GroupJob) (GroupJobDone, error) {
	me := s.c.cfg.Keys.KeyID()
	done := GroupJobDone{Group: j.Group, Rekey: j.Rekey}
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, j.Group[:4], j.Rekey, fmt.Sprintf(format, a...))
	}
	g, ok := st.Group(j.Group)
	switch {
	case !ok:
		return done, skip("not a live group in the verified state")
	case !g.Members[me]:
		return done, skip("this member is not in the group")
	case j.Rekey != g.Rekey:
		return done, skip("the verified state's re-key count is %d", g.Rekey)
	}
	if j.Kind == proto.GroupJobWrap {
		if len(j.Missing) == 0 {
			return done, skip("a wrap job with nobody to wrap to")
		}
		for _, m := range j.Missing {
			if _, ok := st.Members[m]; !ok || !g.Members[m] {
				return done, skip("the job names %x, who is not in the group", m[:8])
			}
		}
		n, err := s.wrapJob(st, g, j.Missing)
		done.Wrapped = n
		return done, err
	}
	if j.From != proto.NoRekey && j.From >= j.Rekey {
		return done, skip("from rekey %d", j.From)
	}
	return s.keyJob(st, g, j, done)
}

// putWraps uploads wraps in batches of wrapBatch, the lock checked
// between them; a batch the server holds already (CodeConflict) counts as
// stored.
func (s *session) putWraps(group [16]byte, rekey uint32, wraps [][]byte) error {
	for len(wraps) > 0 {
		if s.c.life.Err() != nil {
			return ErrLocked
		}
		n := min(len(wraps), max(wrapBatch, 1), proto.MaxWrapBatch)
		_, err := s.callIO(proto.TypePutGroupWraps, proto.WrapList{Group: group, Rekey: rekey, Wraps: wraps[:n]}.Marshal())
		if err != nil && !isCode(err, proto.CodeConflict) {
			return err
		}
		wraps = wraps[n:]
	}
	return nil
}

// wrapJob wraps the group's key at its current re-key count to missing
// (members of the verified state): the key and this member's wrap of it,
// verified, opened inside Keys.With, the seed wiped before it returns.
func (s *session) wrapJob(st *teamlog.State, g teamlog.Group, missing [][32]byte) (int, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	sk, err := s.groupKey(st, g.ID, g.Rekey, nil)
	if err != nil {
		return 0, err
	}
	if !sk.Complete && sk.Key.Generator != me {
		return 0, fmt.Errorf("%w: group %x rekey %d: the key is another member's attempt", errGroupSkip, g.ID[:4], g.Rekey)
	}
	if !sk.HasWrap {
		return 0, fmt.Errorf("%w: group %x rekey %d: no wrap of the key for this member", errGroupSkip, g.ID[:4], g.Rekey)
	}
	var wraps [][]byte
	var openErr error
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		p, err := openWrap(sk.Key, sk.Wrap, id)
		if err != nil {
			openErr = err
			return err
		}
		defer p.WipeWith(wipeSeed)
		for _, m := range missing {
			w, err := groupkey.NewWrap(p, id, st.Members[m].Public)
			if err != nil {
				return err
			}
			wraps = append(wraps, w.Marshal())
		}
		return nil
	})
	switch {
	case errors.Is(err, ErrLocked):
		return 0, err
	case openErr != nil:
		return 0, fmt.Errorf("%w: %w", errGroupSkip, c.wrapErr(sk.Key, sk.Wrap, openErr))
	case err != nil:
		return 0, fmt.Errorf("%w: wraps: %v", errGroupSkip, err)
	}
	if err := s.putWraps(g.ID, g.Rekey, wraps); err != nil {
		return 0, err
	}
	return len(wraps), nil
}

// rewrapTodo is one grant a key job re-wraps: the version and the grant
// validated on the verified state, and its verified re-wraps at From (nil
// when it was approved at From).
type rewrapTodo struct {
	ver     items.Version
	g       items.Grant
	rewraps []items.Rewrap
	view    proto.GrantView
	// grace: valid only within rewrapGrace of the client's clock (T8-2);
	// the server may hold it expired already, so its refusal is no error.
	grace bool
}

// rewrapGrace is how long past its expiry by this computer's clock a key
// job still re-wraps a grant (T8-2): the server, whose clock may be
// behind, may still wait for its re-wraps before the key completes.
const rewrapGrace = 10 * time.Minute

// keyJob makes the group's key at its current re-key count (see
// GroupJobs).
func (s *session) keyJob(st *teamlog.State, g teamlog.Group, j proto.GroupJob, done GroupJobDone) (GroupJobDone, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	var from servedKey
	var todo []rewrapTodo
	if j.From != proto.NoRekey {
		cands, err := s.rewrapCandidates(st, g, j.From)
		if err != nil {
			return done, err
		}
		// The From key is needed only to move grants openable at it; the
		// grants approved at it pin its hash (T8-1), and so do the grants
		// re-wrapped to it (T8-3: checked by the open where W is cached,
		// else at the next use).
		pins := map[[32]byte]bool{}
		for _, t := range cands {
			if t.g.GroupRekey == j.From {
				pins[t.g.GroupKeyHash] = true
				continue
			}
			for h := range rewrapKeyHashes(t.view.Rewraps) {
				pins[h] = true
			}
		}
		if len(cands) > 0 {
			if from, err = s.groupKey(st, g.ID, j.From, func(h [32]byte) bool { return pins[h] }); err != nil {
				return done, err
			}
			if !from.Complete || !from.HasWrap {
				return done, skip("no complete key with a wrap for this member at rekey %d", j.From)
			}
			if todo, err = s.classifyRewraps(st, g, j.From, from.Key, cands); err != nil {
				return done, err
			}
		}
	}
	members := st.GroupMembers(g.ID)
	var key wire.Signed
	var wraps [][]byte
	rewraps := make([][][]byte, len(todo))
	var openErr, rewrapErr, corruptErr error
	var failed rewrapTodo
	// The cached W of the re-wrapped grants this member holds (T8-3):
	// their re-wrapped shares are checked against the version before
	// they are moved on (no server call, no use counted).
	sealedW := make([][]byte, len(todo))
	for i, t := range todo {
		if len(t.rewraps) > 0 {
			var a []byte
			a, sealedW[i] = c.cfg.Cache.Parts(t.g.ID)
			secmem.Wipe(a)
		}
	}
	defer func() {
		for _, w := range sealedW {
			secmem.Wipe(w)
		}
	}()
	err := c.cfg.Keys.With(func(id *identity.Identity) error {
		var fp *groupkey.Private
		if len(todo) > 0 {
			var err error
			if fp, err = openWrap(from.Key, from.Wrap, id); err != nil {
				openErr = err
				return err
			}
			defer fp.WipeWith(wipeSeed)
		}
		sk, np, err := newGroupKey(st, g.ID, id, rand.Reader)
		if err != nil {
			return err
		}
		defer np.WipeWith(wipeSeed)
		k := np.Key()
		var mine wire.Signed
		for _, m := range members {
			w, err := groupkey.NewWrap(np, id, st.Members[m].Public)
			if err != nil {
				return err
			}
			if m == me {
				mine = w
			}
			wraps = append(wraps, w.Marshal())
		}
		// The generator's own wrap must open to the key it made.
		mw, err := groupkey.UnmarshalWrap(mine.Body)
		if err != nil {
			return err
		}
		check, err := openWrap(k, mw, id)
		if err != nil {
			return fmt.Errorf("its own wrap does not open: %w", err)
		}
		check.WipeWith(wipeSeed)
		for i, t := range todo {
			if sealedW[i] != nil {
				if err := checkRewrapped(t, fp, sealedW[i], id); err != nil {
					if errors.Is(err, items.ErrSharesCorrupt) {
						corruptErr = err
					} else {
						rewrapErr = err
					}
					failed = t
					return err
				}
			}
			rs, err := newRewraps(t.ver, t.g, fp, t.rewraps, k, id)
			if err != nil {
				rewrapErr, failed = err, t
				return err
			}
			for _, r := range rs {
				rewraps[i] = append(rewraps[i], r.Marshal())
			}
		}
		key = sk
		return nil
	})
	switch {
	case errors.Is(err, ErrLocked):
		return done, err
	case openErr != nil:
		return done, fmt.Errorf("%w: %w", errGroupSkip, c.wrapErr(from.Key, from.Wrap, openErr))
	case corruptErr != nil:
		var by [][32]byte
		for _, r := range failed.rewraps {
			by = append(by, r.Rewrapper)
		}
		return done, fmt.Errorf("%w: group %x rekey %d: %w: the shares of grant %x re-wrapped to the group key at rekey %d "+
			"by %s (the key made by %s) do not open the version; nothing is re-wrapped onward (remove the member who sent "+
			"bad data from the group, then request access again)", errGroupSkip, g.ID[:4], g.Rekey, corruptErr,
			failed.g.ID[:8], j.From, c.namesText(by), c.namesText([][32]byte{from.Key.Generator}))
	case rewrapErr != nil:
		src := "the approvals by " + c.namesText(approversOf(failed.g))
		if len(failed.rewraps) > 0 {
			var by [][32]byte
			for _, r := range failed.rewraps {
				by = append(by, r.Rewrapper)
			}
			src = "the re-wraps by " + c.namesText(by)
		}
		return done, skip("the shares of grant %x do not open with the key at rekey %d (%v); possible sources: %s",
			failed.g.ID[:8], j.From, rewrapErr, src)
	case err != nil:
		return done, skip("%v", err)
	}
	// The uploads: no secret is held from here on.
	if _, err := s.callIO(proto.TypePutGroupKey, proto.Blob{Data: key.Marshal()}.Marshal()); err != nil {
		if isCode(err, proto.CodeConflict) {
			return done, skip("another member's key is frozen at this re-key count")
		}
		return done, err
	}
	moved := 0
	n := len(wraps) - min(len(wraps), max(wrapBatch, 1), proto.MaxWrapBatch)
	if err := s.putWraps(g.ID, g.Rekey, wraps[:n]); err != nil {
		return done, err
	}
	// The re-wraps go before the final wrap batch, so the key's
	// completion (every member wrapped, every grant moved) can come with
	// that batch.
	for i, t := range todo {
		if c.life.Err() != nil {
			return done, ErrLocked
		}
		_, err := s.callIO(proto.TypePutRewraps, proto.RewrapList{Grant: t.g.ID, Rekey: g.Rekey, Rewraps: rewraps[i]}.Marshal())
		switch {
		case err == nil || isCode(err, proto.CodeConflict):
			moved++
		case t.grace && !fatalIO(err):
			// Expired on the server too: it waits for no re-wrap of it.
		default:
			return done, err
		}
	}
	if err := s.putWraps(g.ID, g.Rekey, wraps[n:]); err != nil {
		return done, err
	}
	done.Wrapped, done.Rewrapped = len(wraps), moved
	return done, nil
}

// rewrapCandidates lists the grants of group g that a key job at g's
// re-key count may have to re-wrap, as the server decides it (T7-1):
// listed live (GroupGrants), valid on the verified state (ValidGrant: no
// approver in the group, this member in it) at this computer's clock or
// up to rewrapGrace before it (T8-2), approved below the new re-key
// count, and approved at from or re-wrapped at from (openable there,
// checked by classifyRewraps). A listing cut short, or a grant of the
// group that cannot be fetched, skips the job: a key that leaves a grant
// behind would never complete.
func (s *session) rewrapCandidates(st *teamlog.State, g teamlog.Group, from uint32) ([]rewrapTodo, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	ids, full, err := s.groupGrantIDs()
	if fatalIO(err) {
		return nil, err
	}
	if err != nil || !full {
		return nil, skip("the group's grants could not be listed: %v", err)
	}
	now := c.Now()
	versions := map[[24]byte][]byte{}
	var out []rewrapTodo
	for _, id := range ids {
		if c.life.Err() != nil {
			return nil, ErrLocked
		}
		view, err := s.getGrant(id)
		if fatalIO(err) {
			return nil, err
		}
		if errors.Is(err, ErrNotFound) {
			continue // revoked or ended meanwhile
		}
		if err != nil {
			return nil, skip("grant %x: %v", id[:8], err)
		}
		cg, ok := grantOfView(view, me, versions)
		if !ok || cg.Group != g.ID {
			continue // another group's, or a personal grant
		}
		vk := verKey(cg.ItemID, cg.V)
		if _, ok := versions[vk]; !ok {
			_, raw, err := s.getVersion(cg.ItemID, cg.V)
			if fatalIO(err) {
				return nil, err
			}
			if err != nil {
				return nil, skip("grant %x: its version: %v", id[:8], err)
			}
			versions[vk] = raw
			if cg, ok = grantOfView(view, me, versions); !ok {
				continue
			}
		}
		grace := false
		ver, ig, err := c.validGrant(st, cg, now)
		if err != nil {
			if ver, ig, err = c.validGrant(st, cg, now.Add(-rewrapGrace)); err != nil {
				continue // the server releases nothing for it: no re-wrap needed
			}
			grace = true
		}
		if ig.GroupRekey >= g.Rekey {
			continue
		}
		if ig.GroupRekey != from && (len(view.Rewraps) == 0 || view.RewrapRekey != from) {
			continue // not openable at from: revoked when the key completes (T7-1)
		}
		out = append(out, rewrapTodo{ver: ver, g: ig, view: view, grace: grace})
	}
	return out, nil
}

// classifyRewraps checks the candidates against fromKey, the key at from:
// one approved at from must name it; one re-wrapped at from carries
// re-wraps verified to it (items.VerifyRewrap). A mismatch skips the job.
func (s *session) classifyRewraps(st *teamlog.State, g teamlog.Group, from uint32, fromKey groupkey.Key, cands []rewrapTodo) ([]rewrapTodo, error) {
	c := s.c
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	out := make([]rewrapTodo, 0, len(cands))
	for _, t := range cands {
		id, ig := t.g.ID, t.g
		if ig.GroupRekey == from {
			if ig.GroupKeyHash != fromKey.Hash() {
				return nil, skip("grant %x names another key at rekey %d", id[:8], from)
			}
		} else {
			for _, b := range t.view.Rewraps {
				sr, err := wire.UnmarshalSigned(b)
				if err != nil {
					return nil, skip("grant %x: malformed re-wrap: %v", id[:8], err)
				}
				r, err := verifyRewrapAt(st, ig, fromKey, sr)
				if err != nil {
					return nil, skip("grant %x: a re-wrap (by %s): %v", id[:8], c.who(sr.Signer), err)
				}
				t.rewraps = append(t.rewraps, r)
			}
		}
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b rewrapTodo) int { return bytes.Compare(a.g.ID[:], b.g.ID[:]) })
	return out, nil
}
