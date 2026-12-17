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
// to keys the server names. An older key whose generator (or a wrap whose
// wrapper, or a re-wrap whose re-wrapper) left the group stands only on a
// pin: the hash the grant's approvals or re-wraps name (T8-1, T8-3), and
// for re-wraps the open of the version. The signature of one who left the
// team is checked against the key history (removed members included), and
// a signer never in the team is refused (I-2); a name whose signature
// failed or was not checked is marked unverified in errors.
//
// Secrets: a group private key is never persisted (P3-12). It is opened
// inside Keys.With and wiped before With returns, on every path, through
// wipeSeed, as is every a_v this file rebuilds (PF3-8). No group seed
// lives across network I/O.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// wipeSeed zeroes a group seed, a share rebuilt from one, or an a_v a
// use rebuilt (personal or group). Every such wipe in this package goes
// through it, so tests can record them (PF3-8, F17).
var wipeSeed = secmem.Wipe

// openWrap, newGroupKey, groupGrantKeyOf and newWrap are
// groupkey.OpenWrap, groupkey.New, items.GroupGrantKey and
// groupkey.NewWrap; vars so tests can count the seeds opened, see each
// a_v rebuilt, and play a member that wraps a wrong seed.
var (
	openWrap        = groupkey.OpenWrap
	newGroupKey     = groupkey.New
	groupGrantKeyOf = items.GroupGrantKey
	newWrap         = groupkey.NewWrap
)

// groupPassMax is the most new group grants one Sync fetches
// (proto.MaxMail; a var so tests can lower it).
var groupPassMax = proto.MaxMail

const (
	// maxGroupPages bounds the GroupGrants pages of one listing (as
	// maxHandoverPages and ListItems bound theirs).
	maxGroupPages = 1 << 10
	// maxRefused bounds the memory of refused group grants.
	maxRefused = proto.MaxGroupGrants
)

// maxGroupGrantIDs bounds the group grant ids one listing holds (16 pages
// of proto.MaxGroupGrants; 1 MiB of ids): a server listing more is
// refused, and the listing counts as cut short (final review I-4). A var
// so tests can lower it.
var maxGroupGrantIDs = 1 << 16

// maxRewrapFetch bounds the grants one key job fetches (GetGrant, and the
// version of each of its group's): a listing longer than that skips the
// job, refused (I-4). A var so tests can lower it.
var maxRewrapFetch = 1 << 14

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
// key there is ErrGroupKeyPending; a key below the group's current re-key
// count whose generator left the group (P3-18) or above the verified
// state's re-key count (the state lags) is ErrGroupKeyPending or
// ErrGroupChanged; any other failure is ErrRefused, including a key at
// the current count by someone not in the group, and a key of any count
// at or below the state's signed by someone never in the team.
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
		// An older key whose generator left: it stands only on the pin.
		// One the pin does not name, or that fails its checks, is the
		// server's tampering, not a re-key in progress.
		if uk, uerr := groupkey.UnmarshalKey(sk.Body); uerr == nil {
			if g, ok := st.Group(group); ok && uk.GroupID == group && uk.Rekey < g.Rekey {
				if !pin(uk.Hash()) {
					return servedKey{}, fmt.Errorf("%w: the server's group key at rekey %d (made by %s, who left the group) is not "+
						"the one the grant names", ErrRefused, uk.Rekey, s.c.unverified(sk.Signer))
				}
				pk, perr := groupkey.VerifyPinnedKey(st, sk, uk.Hash())
				if perr != nil {
					return servedKey{}, fmt.Errorf("%w: the server's group key at rekey %d: %v", ErrRefused, uk.Rekey, perr)
				}
				// A generator who left the team: its signature checked
				// against the key history (I-2).
				if herr := s.c.checkHistSig(st, sk, fmt.Sprintf("the server's group key at rekey %d", uk.Rekey)); herr != nil {
					return servedKey{}, herr
				}
				k, err, pinned = pk, nil, true
			}
		}
	}
	maker := s.c.unverified(sk.Signer) // until checkNonMemberKey verified the signature
	if errors.Is(err, groupkey.ErrNotMember) {
		if uk, uerr := groupkey.UnmarshalKey(sk.Body); uerr == nil {
			if g, ok := st.Group(group); ok && uk.GroupID == group {
				if err := s.c.checkNonMemberKey(st, g, uk, sk); err != nil {
					return servedKey{}, err
				}
				maker = s.c.who(sk.Signer) // nil: a known signer whose signature verified
			}
		}
	}
	switch {
	case errors.Is(err, groupkey.ErrStale):
		// A key above the state's re-key count: the state may lag (a
		// removal re-keyed the group since); one that persists after a
		// refresh is the server's doing (follow-up D2).
		return servedKey{}, &lagErr{
			err: fmt.Errorf("%w: %v", ErrGroupChanged, err),
			after: fmt.Errorf("%w: the server's group key is above the group's re-key count in the team state just synced: %v",
				ErrRefused, err),
		}
	case errors.Is(err, groupkey.ErrNotMember):
		return servedKey{}, fmt.Errorf("%w: the group's key was made by %s, who is no longer in the group; the group is being re-keyed (%v)",
			ErrGroupKeyPending, maker, err)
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
				if w, err = groupkey.VerifyPinnedWrap(st, k, sw, s.c.cfg.Keys.KeyID()); err == nil {
					// A wrapper who left the team: checked against the
					// key history (I-2).
					if herr := s.c.checkHistSig(st, sw, fmt.Sprintf("your wrap of the group key at rekey %d", k.Rekey)); herr != nil {
						return servedKey{}, herr
					}
				}
			}
		}
		if err != nil {
			return servedKey{}, fmt.Errorf("%w: your wrap of the group key at rekey %d (by %s): %v", ErrRefused, k.Rekey, s.c.unverified(sw.Signer), err)
		}
		if w.Member != s.c.cfg.Keys.KeyID() {
			return servedKey{}, fmt.Errorf("%w: the server returned another member's wrap", ErrRefused)
		}
		out.Wrap, out.HasWrap = w, true
	}
	return out, nil
}

// lagErr is a refusal that a verified state older than the server's could
// explain: err is what it means on this state, after what it means if it
// persists once the state is brought up to date. GroupKey, PrepareApprove,
// Use and GroupJobs refresh the state and try once more (stateLag,
// lagOnce; follow-up D2).
type lagErr struct{ err, after error }

func (e *lagErr) Error() string { return e.err.Error() }
func (e *lagErr) Unwrap() error { return e.err }

// stateLag reports whether err is a lagErr, and the error it stands for
// once the state is current.
func stateLag(err error) (error, bool) {
	var le *lagErr
	if errors.As(err, &le) {
		return le.after, true
	}
	return nil, false
}

// refreshForLag brings the verified state up to date after lagged, a
// refusal a lagging state could explain (stateLag). A refresh that fails
// keeps lagged, with the refresh's error noted; both stay matchable with
// errors.Is (follow-up D1).
func (c *Client) refreshForLag(ctx context.Context, lagged error) error {
	if rerr := c.refresh(ctx); rerr != nil {
		return lagNote(lagged, rerr)
	}
	return nil
}

// lagNote is lagged with the failure of the refresh that was to check it
// again (rerr) noted; both match with errors.Is.
func lagNote(lagged, rerr error) error {
	return fmt.Errorf("%w (bringing the team state up to date to check again failed: %w)", lagged, rerr)
}

// lagOnce runs try on the verified state. When it fails with a refusal a
// lagging state could explain (stateLag), the state is refreshed and try
// runs once more on the new one, where a lag that persists is its after
// error (refused).
func (c *Client) lagOnce(ctx context.Context, try func(st *teamlog.State) error) error {
	st := c.State()
	if st == nil {
		return ErrNoHead
	}
	err := try(st)
	if _, lag := stateLag(err); !lag {
		return err
	}
	if rerr := c.refreshForLag(ctx, err); rerr != nil {
		return rerr
	}
	err = try(c.State())
	if after, lag := stateLag(err); lag {
		return after
	}
	return err
}

// checkNonMemberKey classifies a key record of group g (uk, signed as sk)
// whose generator is not in g on st (VerifyKey's ErrNotMember), before the
// P3-18 reading ("the generator left; the group is being re-keyed"):
//   - a signer known to the team now or in the key history whose signature
//     does not verify: ErrRefused (a forgery wearing a member's id);
//   - a key above g's re-key count: the state may lag (VerifyKey checks the
//     generator before the count), ErrGroupChanged, and ErrRefused if it
//     persists after a refresh;
//   - a key at g's count: never a re-key in progress (a generator leaving
//     raises the count), unless the generator joined after this state
//     (a first key, or a takeover, by a newcomer): ErrRefused, after a
//     refresh where the caller can;
//   - an older key by someone never in the team: ErrRefused.
//
// nil leaves the P3-18 reading.
func (c *Client) checkNonMemberKey(st *teamlog.State, g teamlog.Group, uk groupkey.Key, sk wire.Signed) error {
	m, known := st.Members[sk.Signer]
	pub := m.Public
	if !known {
		pub, _, known = c.Member(sk.Signer) // the key history: removed members too
	}
	if known {
		if err := sk.Verify(pub.Sign); err != nil {
			return fmt.Errorf("%w: the server's group key at rekey %d does not verify as signed by %s: %v", ErrRefused, uk.Rekey,
				c.unverified(sk.Signer), err)
		}
	}
	who := c.namesIn(st, [][32]byte{sk.Signer})
	if !known {
		who = fmt.Sprintf("%x (not a member of the team)", sk.Signer[:6])
	}
	switch {
	case uk.Rekey > g.Rekey:
		return &lagErr{
			err: fmt.Errorf("%w: the server's group key is at rekey %d, your team state at %d: sync and try again",
				ErrGroupChanged, uk.Rekey, g.Rekey),
			after: fmt.Errorf("%w: the server's group key is at rekey %d, above the group's %d in the team state just synced, and signed by %s, "+
				"who is not in the group", ErrRefused, uk.Rekey, g.Rekey, who),
		}
	case uk.Rekey == g.Rekey:
		e := fmt.Errorf("%w: the server's group key at rekey %d, the group's current one, is signed by %s, who is not in the group",
			ErrRefused, uk.Rekey, who)
		return &lagErr{err: e, after: e}
	case !known:
		return fmt.Errorf("%w: the server's group key at rekey %d is signed by %s", ErrRefused, uk.Rekey, who)
	}
	return nil
}

// who names a member for an error: its directory name, quoted. Use it
// only for an id whose signature was checked (or that signed nothing).
func (c *Client) who(id [32]byte) string { return fmt.Sprintf("%q", c.MemberName(id)) }

// unverified names the signer of bytes whose signature failed or was not
// checked: the name is the bytes' claim, so it is marked (I-2).
func (c *Client) unverified(id [32]byte) string { return c.who(id) + " (unverified)" }

// checkHistSig checks the signature of s, a pinned key or wrap or an
// older re-wrap that a groupkey or items check accepted (T8-1, T8-3),
// when its signer is not in st (those checks verified a signer in st):
// against the signer's key in the key history (c.Member, built only from
// the verified log, removed members included). A signer never in the
// team, or a signature that does not verify, is ErrRefused (I-2).
func (c *Client) checkHistSig(st *teamlog.State, s wire.Signed, what string) error {
	if _, ok := st.Members[s.Signer]; ok {
		return nil
	}
	pub, _, known := c.Member(s.Signer)
	if !known {
		return fmt.Errorf("%w: %s is signed by %x, who was never a member of the team", ErrRefused, what, s.Signer[:6])
	}
	if err := s.Verify(pub.Sign); err != nil {
		return fmt.Errorf("%w: %s does not verify as signed by %s: %v", ErrRefused, what, c.unverified(s.Signer), err)
	}
	return nil
}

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
// current one, else ErrGroupKeyPending. A key whose generator is not in
// the group, at or above its re-key count, may be by a member this state
// does not have yet: the state is refreshed and the key checked once more,
// and refused (ErrRefused) if that persists.
func (c *Client) GroupKey(ctx context.Context, group [16]byte) (groupkey.Key, error) {
	var k groupkey.Key
	// The key may be by a member this state does not have yet: bring the
	// state up to date and look again; what persists is refused.
	err := c.lagOnce(ctx, func(st *teamlog.State) error {
		return c.do(ctx, func(s *session) error {
			var err error
			k, err = s.currentGroupKey(st, group)
			return err
		})
	})
	if err != nil {
		return groupkey.Key{}, err
	}
	return k, nil
}

// groupOpen is what a group grant's a_v is rebuilt from: the verified key
// at the shares' re-key count with this member's wrap, and the verified
// re-wraps (none at the grant's own count). It holds no secret.
type groupOpen struct {
	ver  items.Version
	g    items.Grant
	sk   servedKey
	rws  []items.Rewrap
	open func(*identity.Identity) ([]byte, error) // set by groupGrantKey
}

// groupGrantKey prepares a_v of the group grant g of ver (validated on
// st) with this member's wrap of the group key (P3-12): GetGrant for the
// re-wraps, the key at the shares' re-key count (the re-wraps' when there
// are any, else the grant's own, whose hash the approvals name), then,
// inside Keys.With, a check that OpenWrap and items.GroupGrantKey succeed,
// a_v and the group private key wiped before With returns, so no secret
// is held across the W fetch that follows (final review M-1). The
// caller rebuilds a_v with op.open inside its own Keys.With, after the
// fetch, and wipes it with wipeSeed. It also returns who made the bytes
// (re-wrappers and the key's generator), for corrupt. A wrap or a share
// that does not open names who made it (T7-3).
//
// Re-wraps at a re-key count below the group's current one are accepted
// without their re-wrapper being a member (VerifyOldRewrap, T8-3), and the
// key they name is trusted on that name (the pin): the use itself checks
// them, since the combined shares must open the version (OpenVersion:
// ErrSharesCorrupt names the re-wrappers and the generator).
func (c *Client) groupGrantKey(ctx context.Context, st *teamlog.State, ver items.Version, g items.Grant) (op *groupOpen, blame *groupBlame, err error) {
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
			r, err := c.verifyRewrapAt(st, g, sk.Key, sr)
			if errors.Is(err, ErrRefused) {
				return err
			}
			if err != nil {
				return fmt.Errorf("%w: a re-wrap of the grant (by %s): %v", ErrRefused, c.unverified(sr.Signer), err)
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
	blame = &groupBlame{st: st, rekey: sk.Key.Rekey, rewrappers: rewrappers, generator: sk.Key.Generator}
	var openErr error
	op = &groupOpen{ver: ver, g: g, sk: sk, rws: rws}
	op.open = func(id *identity.Identity) ([]byte, error) {
		p, err := openWrap(op.sk.Key, op.sk.Wrap, id)
		if err != nil {
			openErr = err
			return nil, err
		}
		defer p.WipeWith(wipeSeed)
		return groupGrantKeyOf(op.ver, op.g, p, op.rws)
	}
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		a, err := op.open(id)
		wipeSeed(a) // only a check: nothing is held across the W fetch
		return err
	})
	switch {
	case err == nil:
		return op, blame, nil
	case errors.Is(err, ErrLocked):
		return nil, nil, err
	case openErr != nil:
		return nil, nil, c.wrapErr(st, sk.Key, sk.Wrap, openErr)
	case errors.Is(err, items.ErrSharesCorrupt):
		// The shares do not match the version's commitment (P6-15):
		// refused before W is fetched, naming the approvers, the
		// re-wrappers and the key's generator.
		return nil, nil, c.corrupt(ctx, ver, g, err, blame)
	case errors.Is(err, items.ErrOpen) && len(rewrappers) > 0:
		return nil, nil, fmt.Errorf("%w: the grant's shares re-wrapped to the group key at rekey %d do not open; possible sources: "+
			"the re-wraps by %s (the signatures show who sent which bytes, not which were wrong); request access again",
			err, sk.Key.Rekey, c.namesIn(st, rewrappers))
	case errors.Is(err, items.ErrOpen):
		return nil, nil, fmt.Errorf("%w: the grant's shares sealed to the group key at rekey %d do not open; possible sources: "+
			"the approvals by %s; request access again", err, sk.Key.Rekey, c.namesText(approversOf(g)))
	}
	return nil, nil, err
}

// verifyRewrapAt verifies a re-wrap of g to key: VerifyRewrap, or, at a
// re-key count below the group's current one, VerifyOldRewrap when its
// re-wrapper left the group (T8-3), with the signature of one who left
// the team checked against the key history (checkHistSig: ErrRefused).
func (c *Client) verifyRewrapAt(st *teamlog.State, g items.Grant, key groupkey.Key, sr wire.Signed) (items.Rewrap, error) {
	r, err := items.VerifyRewrap(st, g, key, sr)
	if errors.Is(err, items.ErrNotInGroup) {
		if grp, ok := st.Group(g.Group); ok && key.Rekey < grp.Rekey {
			if r, err = items.VerifyOldRewrap(st, g, key, sr); err != nil {
				return r, err
			}
			return r, c.checkHistSig(st, sr, fmt.Sprintf("a re-wrap of grant %x at rekey %d", g.ID[:8], key.Rekey))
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
// names the wrapper and the key's generator. A wrap of this member's own
// that opens to a seed whose public key is not the key's
// (groupkey.ErrKeyMismatch) is queued as a BadWrap report naming the
// wrapper and the generator (P6-15), sent once per (group, re-key count).
func (c *Client) wrapErr(st *teamlog.State, k groupkey.Key, w groupkey.Wrap, err error) error {
	if errors.Is(err, groupkey.ErrKeyMismatch) && w.Member == c.cfg.Keys.KeyID() {
		c.queueReport(proto.BadReport{What: proto.BadWrap, Group: k.GroupID, Rekey: k.Rekey, Signers: [][32]byte{w.Wrapper, k.Generator}})
	}
	return fmt.Errorf("%w: your wrap of the group key at rekey %d does not open; it was made by %s, the key by %s "+
		"(remove the member who sent bad data from the group, then request access again)", err, k.Rekey,
		c.namesIn(st, [][32]byte{w.Wrapper}), c.namesIn(st, [][32]byte{k.Generator}))
}

// namesIn is namesText for the signers of bytes that were checked: those
// in st by the groupkey and items checks, those who left the team against
// the key history (checkHistSig, I-2). An id in neither is marked
// "(unverified)": its name is the bytes' claim, not proven.
func (c *Client) namesIn(st *teamlog.State, ids [][32]byte) string {
	seen := make(map[[32]byte]bool, len(ids))
	var q []string
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		n := fmt.Sprintf("%q", c.MemberName(id))
		if st != nil {
			if _, ok := st.Members[id]; !ok {
				if _, _, known := c.Member(id); !known {
					n += " (unverified)"
				}
			}
		}
		q = append(q, n)
	}
	slices.Sort(q)
	if len(q) < 2 {
		return strings.Join(q, "")
	}
	return strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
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
// true only then; ids holds what was listed before any failure. More than
// maxGroupGrantIDs ids, or maxGroupPages pages, is refused (I-4).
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
		if len(l.IDs) > maxGroupGrantIDs-len(ids) {
			return ids, false, fmt.Errorf("%w: the server lists more than %d group grants; the listing is cut short "+
				"(no group grant is dropped from this device for it)", ErrRefused, maxGroupGrantIDs)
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
		if n >= groupPassMax {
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
