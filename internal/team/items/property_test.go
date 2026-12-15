package items

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// The §14 access-rule property test (P2-8). Every case is a random team
// and item; the rule under test is spec §6.3: D_v opens exactly when the
// opener holds at least k shares of one epoch, from distinct holders, and
// W_v. Each case's shape (team, tier, k, who approves, what W the opener
// holds, the re-share) comes from its seed; the keys and the polynomials
// come from crypto/rand, so a failing seed reproduces the case, not its
// bytes.
//
// COFFER_PROP_SEED fixes the first case's seed (case i uses seed + i) and
// COFFER_PROP_CASES the number of cases (default 200), e.g. for a long run
// or to replay one failing case: COFFER_PROP_SEED=<seed> COFFER_PROP_CASES=1.

// propEnv is the base seed and the case count, from the environment or
// (seed) at random.
func propEnv(t testing.TB, cases int) (uint64, int) {
	t.Helper()
	seed := mrand.Uint64()
	if s := os.Getenv("COFFER_PROP_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("COFFER_PROP_SEED: %v", err)
		}
		seed = n
	}
	if s := os.Getenv("COFFER_PROP_CASES"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("COFFER_PROP_CASES: %q", s)
		}
		cases = n
	}
	return seed, cases
}

// propPoolSize identities make every team of a case: up to 4 team admins,
// 3 scope admins and 4 members, and 3 spares who may become admins in the
// re-share.
const propPoolSize = 14

var (
	propOnce sync.Once
	propPool []*identity.Identity
	propErr  error
)

// propIDs is the identity pool, made once (X-Wing key generation is the
// cost of a case) and never wiped.
func propIDs(t testing.TB) []*identity.Identity {
	t.Helper()
	propOnce.Do(func() {
		for range propPoolSize {
			id, err := identity.New(testTeam)
			if err != nil {
				propErr = err
				return
			}
			propPool = append(propPool, id)
		}
	})
	if propErr != nil {
		t.Fatal(propErr)
	}
	return propPool
}

// propCase is one case: its seed, its random source and its team.
type propCase struct {
	t       *testing.T
	seed    uint64
	rng     *mrand.Rand
	st      *teamlog.State
	tier    Tier
	byKey   map[[32]byte]*identity.Identity
	members []*identity.Identity // members of the scope who are not admins
	spares  []*identity.Identity // members of the scope who may become admins
	content []byte
}

func (c *propCase) fatalf(format string, a ...any) {
	c.t.Helper()
	c.t.Fatalf("seed %d (replay: COFFER_PROP_SEED=%d COFFER_PROP_CASES=1): %s", c.seed, c.seed, fmt.Sprintf(format, a...))
}

// subset is a random subset of ids: its size uniform in 0..len(ids), then
// the members at random.
func (c *propCase) subset(ids []*identity.Identity) []*identity.Identity {
	out := slices.Clone(ids)
	c.rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out[:c.rng.IntN(len(out)+1)]
}

// pick is n of ids at random.
func (c *propCase) pick(ids []*identity.Identity, n int) []*identity.Identity {
	out := slices.Clone(ids)
	c.rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out[:n]
}

// admins is the admins of the scope on st, as identities, by key id.
func (c *propCase) admins(st *teamlog.State) []*identity.Identity {
	var out []*identity.Identity
	for _, id := range st.ScopeAdmins(testScope) {
		out = append(out, c.byKey[id])
	}
	return out
}

// wKnown is the W the opener holds: none, the version's, or a wrong one;
// only the version's opens.
type wKnown int

const (
	wNone wKnown = iota
	wReal
	wWrong
)

func (c *propCase) w(ver Version, k wKnown) []byte {
	switch k {
	case wReal:
		return ver.W
	case wWrong:
		w := make([]byte, len(ver.W))
		rand.Read(w)
		return w
	}
	return nil
}

// opens combines shares (raw: a modified client may combine anything) and
// reports whether the result opens ver with w; a combine error is "does
// not open". It checks the content when it opens.
func (c *propCase) opens(ver Version, shares [][]byte, w []byte) bool {
	c.t.Helper()
	if len(shares) == 0 {
		return false
	}
	a, err := shamir.Combine(shares)
	if err != nil {
		return false
	}
	defer secmem.Wipe(a)
	return c.openA(ver, a, w)
}

func (c *propCase) openA(ver Version, a, w []byte) bool {
	c.t.Helper()
	got, err := OpenVersion(ver, a, w)
	if err != nil {
		return false
	}
	if !bytes.Equal(got, c.content) {
		c.fatalf("opened to the wrong content")
	}
	return true
}

// newPropCase builds a random team: 2–4 team admins, 0–3 scope admins of
// testScope and 1–4 members of it (plus the spares, members too).
func newPropCase(t *testing.T, seed uint64) *propCase {
	t.Helper()
	c := &propCase{t: t, seed: seed, rng: mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), byKey: map[[32]byte]*identity.Identity{}}
	pool := c.pick(propIDs(t), propPoolSize)
	nTA, nSA, nM := 2+c.rng.IntN(3), c.rng.IntN(4), 1+c.rng.IntN(4)
	st := &teamlog.State{TeamID: testTeam, Members: map[[32]byte]teamlog.Member{}, TeamAdmins: map[[32]byte]bool{},
		Scopes: map[string]map[[32]byte]bool{testScope: {}, "eng": {}}, Policies: map[teamlog.PolicyKey]teamlog.Policy{}}
	add := func(id *identity.Identity, name string, scopes ...string) {
		st.Members[kid(id)] = teamlog.Member{Public: id.Public(), Name: name, Scopes: scopes}
		c.byKey[kid(id)] = id
	}
	for i, id := range pool {
		switch {
		case i < nTA:
			add(id, fmt.Sprintf("ta%d", i))
			st.TeamAdmins[kid(id)] = true
		case i < nTA+nSA:
			add(id, fmt.Sprintf("sa%d", i), testScope)
			st.Scopes[testScope][kid(id)] = true
		case i < nTA+nSA+nM:
			add(id, fmt.Sprintf("m%d", i), testScope)
			c.members = append(c.members, id)
		default:
			add(id, fmt.Sprintf("sp%d", i), testScope)
			c.spares = append(c.spares, id)
		}
	}
	c.st = st
	c.content = make([]byte, 1+c.rng.IntN(64))
	rand.Read(c.content)
	return c
}

// TestAccessRuleProperty runs the random cases (in parallel: the identity
// pool is only read); see the file comment.
func TestAccessRuleProperty(t *testing.T) {
	seed, cases := propEnv(t, 200)
	propIDs(t)
	var ran atomic.Int64
	t.Run("cases", func(t *testing.T) {
		for i := range cases {
			s := seed + uint64(i)
			t.Run(strconv.FormatUint(s, 10), func(t *testing.T) {
				t.Parallel()
				if accessRuleCase(newPropCase(t, s)) {
					ran.Add(1)
				}
			})
		}
	})
	if cases >= 50 && ran.Load() < int64(cases)/2 {
		t.Fatalf("only %d of %d cases were of an open tier", ran.Load(), cases)
	}
}

// accessRuleCase runs one case; it returns false for a top-tier case
// (refused: ErrNotImplemented, nothing else to check).
func accessRuleCase(c *propCase) bool {
	c.t.Helper()
	// The tier: top in one case of 8 (refused in this plan), else standard
	// or sensitive.
	switch c.rng.IntN(8) {
	case 0:
		admins := c.admins(c.st)
		pubs := make([]identity.Public, len(admins))
		for i, id := range admins {
			pubs[i] = id.Public()
		}
		if _, err := NewVersion(testTeam, testItem, testScope, 1, TierTop, c.content, 2, pubs, admins[0]); !errors.Is(err, ErrNotImplemented) {
			c.fatalf("a top-tier version: %v", err)
		}
		return false
	case 1, 2, 3:
		c.tier = TierSensitive
	default:
		c.tier = TierStandard
	}
	admins := c.admins(c.st)
	n := len(admins)
	k := uint8(1 + c.rng.IntN(n-1)) // 1..N−1
	pol := teamlog.DefaultPolicy(uint8(c.tier))
	pol.K = k
	c.st.Policies[teamlog.PolicyKey{Scope: testScope, Tier: uint8(c.tier)}] = pol

	pubs := make([]identity.Public, n)
	for i, id := range admins {
		pubs[i] = id.Public()
	}
	author := admins[c.rng.IntN(n)]
	b, err := NewVersion(testTeam, testItem, testScope, 1, c.tier, c.content, k, pubs, author)
	if err != nil {
		c.fatalf("NewVersion k %d of %d: %v", k, n, err)
	}
	ver := b.Version
	if _, err := AcceptVersion(c.st, b.Signed, b.Def, b.Shares, nil, nil, now); err != nil {
		c.fatalf("AcceptVersion: %v", err)
	}
	old := map[[32]byte][]byte{} // each admin's epoch-0 share
	for _, id := range admins {
		s, err := ShareOf(ver, b.Def, recOf(b, id), id)
		if err != nil {
			c.fatalf("admin's own share: %v", err)
		}
		c.t.Cleanup(func() { secmem.Wipe(s) })
		old[kid(id)] = s
	}
	// Nobody opens another holder's record.
	other := c.members[c.rng.IntN(len(c.members))]
	if _, err := ShareOf(ver, b.Def, recOf(b, admins[0]), other); err == nil {
		c.fatalf("a member opened an admin's share record")
	}
	if n > 1 {
		if _, err := ShareOf(ver, b.Def, recOf(b, admins[0]), admins[1]); err == nil {
			c.fatalf("an admin opened another admin's share record")
		}
	}

	// The rule on raw shares: any set of holders' shares, with any W.
	for range 3 {
		set := c.subset(admins)
		wk := wKnown(c.rng.IntN(3))
		var shares [][]byte
		for _, id := range set {
			shares = append(shares, old[kid(id)])
		}
		want := len(set) >= int(k) && wk == wReal
		if got := c.opens(ver, shares, c.w(ver, wk)); got != want {
			c.fatalf("epoch 0, k %d of %d: %d shares with W %d: opened %v", k, n, len(set), wk, got)
		}
	}

	// The rule through approvals: a grantee holding the shares of the
	// approvals it was given, and some W.
	grantee := c.members[c.rng.IntN(len(c.members))]
	approvers := c.subset(admins)
	rid := [16]byte{byte(c.seed), byte(c.seed >> 8), 0xa1}
	apps := c.approvals(b.Version, b.Def, func(id *identity.Identity) ShareRecord { return recOf(b, id) }, approvers, grantee, rid)
	wk := wKnown(c.rng.IntN(3))
	c.checkGrant(c.st, ver, b.Def, apps, grantee, int(k), wk)

	// One re-share between random admin sets (P2-6).
	c.reshareCase(b, k, old, apps, approvers, grantee)
	return true
}

// approvals is each approver's approval of request rid for grantee, with
// its record of def (rec).
func (c *propCase) approvals(ver Version, def ShareDef, rec func(*identity.Identity) ShareRecord, approvers []*identity.Identity,
	grantee *identity.Identity, rid [16]byte) []wire.Signed {
	c.t.Helper()
	var reason []byte
	if c.tier == TierSensitive {
		reason = rc("on call")
	}
	nb := now.Unix() - 60
	var apps []wire.Signed
	for _, id := range approvers {
		s, err := Approve(ver, def, rec(id), id, grantee.Public(), Approval{RequestID: rid, NotBefore: nb, NotAfter: nb + 3600,
			Rights: RightsUse, ReasonC: reason})
		if err != nil {
			c.fatalf("approve: %v", err)
		}
		apps = append(apps, s)
	}
	return apps
}

// checkGrant checks the rule through approvals on st: with need or more
// approvals, ValidGrant accepts them, they bind to def, and GrantKey opens
// ver exactly when W is the real one; with fewer, the grant is pending,
// GrantKey refuses it, and the grantee combining the shares it holds
// itself (a modified client) opens nothing, whatever W. A member who is not
// the grantee opens no approval's share.
func (c *propCase) checkGrant(st *teamlog.State, ver Version, def ShareDef, apps []wire.Signed, grantee *identity.Identity, need int, wk wKnown) {
	c.t.Helper()
	if len(apps) == 0 {
		return
	}
	w := c.w(ver, wk)
	g, err := ValidGrant(st, ver, apps, now)
	if len(apps) >= need {
		if err != nil {
			c.fatalf("%d approvals of %d needed: %v", len(apps), need, err)
		}
		if err := CheckGrantDef(ver, def, g); err != nil {
			c.fatalf("the grant does not bind to its def: %v", err)
		}
		a, err := GrantKey(ver, g, grantee)
		if err != nil {
			c.fatalf("grant key: %v", err)
		}
		defer secmem.Wipe(a)
		if got := c.openA(ver, a, w); got != (wk == wReal) {
			c.fatalf("a complete grant with W %d: opened %v", wk, got)
		}
	} else {
		if !errors.Is(err, ErrPending) {
			c.fatalf("%d approvals of %d needed: %v, want ErrPending", len(apps), need, err)
		}
		p, err := ValidPending(st, ver, apps, now)
		if err != nil {
			c.fatalf("pending: %v", err)
		}
		if _, err := GrantKey(ver, p, grantee); err == nil {
			c.fatalf("GrantKey combined a pending grant")
		}
		var shares [][]byte
		for _, app := range p.Approvals {
			s, err := GranteeShare(ver, app, grantee)
			if err != nil {
				c.fatalf("grantee share: %v", err)
			}
			defer secmem.Wipe(s)
			shares = append(shares, s)
		}
		if c.opens(ver, shares, ver.W) {
			c.fatalf("%d approvals' shares of %d needed opened with W", len(shares), need)
		}
	}
	for _, id := range c.byKey {
		if id == grantee {
			continue
		}
		app, err := UnmarshalApproval(apps[0].Body)
		if err != nil {
			c.fatalf("approval: %v", err)
		}
		if _, err := GranteeShare(ver, app, id); err == nil {
			c.fatalf("someone other than the grantee opened its share")
		}
		break
	}
}

// reshareCase moves the sharing of b from epoch 0 to epoch 1 over a random
// new admin set: some old admins removed (leaving at least k of them and
// two team admins), some spares added as scope admins, and a random k' ≥ k.
// The new epoch follows the same rule, mixes of fewer than k old and fewer
// than k' new shares never open, an approval set across the epochs is
// refused, and the epoch-0 grant is valid on the new state exactly when
// its approvers are still admins and it has max(k, k') approvals.
func (c *propCase) reshareCase(b Built, k uint8, old map[[32]byte][]byte, apps0 []wire.Signed, approvers0 []*identity.Identity, grantee *identity.Identity) {
	c.t.Helper()
	ver := b.Version
	from := b.Def
	st2 := c.st.Clone()
	admins := c.admins(c.st)
	// Removals: each admin at random, while at least k old admins and two
	// team admins remain.
	tas := len(c.st.TeamAdmins)
	left := len(admins)
	for _, id := range c.pick(admins, len(admins)) {
		if c.rng.IntN(3) != 0 || left <= int(k) || left <= 2 {
			continue
		}
		if st2.TeamAdmins[kid(id)] {
			if tas <= 2 {
				continue
			}
			delete(st2.TeamAdmins, kid(id))
			tas--
		} else {
			delete(st2.Scopes[testScope], kid(id))
		}
		left--
	}
	for _, id := range c.subset(c.spares) {
		st2.Scopes[testScope][kid(id)] = true
	}
	newAdmins := c.admins(st2)
	n2 := len(newAdmins)
	// A re-share keeps or raises K (final review I-1): k ≤ k' ≤ max(k, N'−1).
	hi := max(n2-1, int(k))
	k2 := uint8(int(k) + c.rng.IntN(hi-int(k)+1))
	pol := st2.Policy(testScope, uint8(c.tier))
	pol.K = k2
	st2.Policies[teamlog.PolicyKey{Scope: testScope, Tier: uint8(c.tier)}] = pol

	vh := VersionHash(b.Signed)
	to, err := DefFor(st2, ver, vh, 1)
	if err != nil {
		c.fatalf("DefFor: %v", err)
	}
	if err := CheckJob(st2, ver, vh, from, to); err != nil {
		c.fatalf("CheckJob: %v", err)
	}
	// The senders: k old holders who are still admins (P2-14).
	var stay []*identity.Identity
	for _, id := range admins {
		if isScopeAdmin(st2, testScope, kid(id)) {
			stay = append(stay, id)
		}
	}
	senders := c.pick(stay, int(k))
	recips := map[[32]byte]identity.Public{}
	for key, id := range c.byKey {
		recips[key] = id.Public()
	}
	var sent []wire.Signed
	var senderIDs [][32]byte
	for _, s := range senders {
		l, err := NewSubShares(ver, from, recOf(b, s), to, s, recips)
		if err != nil {
			c.fatalf("NewSubShares: %v", err)
		}
		sent = append(sent, l...)
		senderIDs = append(senderIDs, kid(s))
	}
	newRec := map[[32]byte]ShareRecord{}
	newShare := map[[32]byte][]byte{}
	for _, id := range newAdmins {
		var subs []SubShare
		for _, sg := range sent {
			ss, err := VerifySubShare(testTeam, sg, from, to, c.byKey[sg.Signer].Public().Sign)
			if err != nil {
				c.fatalf("VerifySubShare: %v", err)
			}
			if ss.Recipient == kid(id) {
				subs = append(subs, ss)
			}
		}
		sr, err := DeriveShare(ver, from, to, subs, id)
		if err != nil {
			c.fatalf("DeriveShare: %v", err)
		}
		rec, err := VerifyShareRecord(testTeam, sr, to, id.Public().Sign, ver.Author)
		if err != nil || rec.Senders != SendersHash(senderIDs) {
			c.fatalf("derived record: %v", err)
		}
		s, err := ShareOf(ver, to, rec, id)
		if err != nil {
			c.fatalf("new share: %v", err)
		}
		c.t.Cleanup(func() { secmem.Wipe(s) })
		newRec[kid(id)], newShare[kid(id)] = rec, s
	}

	// The new epoch's rule on raw shares.
	for range 3 {
		set := c.subset(newAdmins)
		wk := wKnown(c.rng.IntN(3))
		var shares [][]byte
		for _, id := range set {
			shares = append(shares, newShare[kid(id)])
		}
		want := len(set) >= int(k2) && wk == wReal
		if got := c.opens(ver, shares, c.w(ver, wk)); got != want {
			c.fatalf("epoch 1, k' %d of %d (from k %d): %d shares with W %d: opened %v", k2, n2, k, len(set), wk, got)
		}
	}
	// Old/new mixes: fewer than k old shares and fewer than k' new ones,
	// at distinct x's (a repeated x is refused by Combine and proves
	// nothing), never open, the real W included. With k or k' = 1 there is
	// no such mix: one share of that epoch is a_v itself.
	if k >= 2 && k2 >= 2 {
		for range 3 {
			o := c.pick(admins, 1+c.rng.IntN(int(k)-1))
			xs := map[byte]bool{}
			var shares [][]byte
			for _, id := range o {
				s := old[kid(id)]
				xs[s[0]] = true
				shares = append(shares, s)
			}
			nn := 0
			for _, id := range c.pick(newAdmins, n2) {
				s := newShare[kid(id)]
				if nn == int(k2)-1 || xs[s[0]] {
					continue
				}
				xs[s[0]] = true
				shares = append(shares, s)
				nn++
			}
			if nn == 0 {
				continue
			}
			if _, err := shamir.Combine(shares); err != nil {
				c.fatalf("a mix at distinct x's did not combine: %v", err)
			}
			if c.opens(ver, shares, ver.W) {
				c.fatalf("a mix of %d old (k %d) and %d new (k' %d) shares opened", len(o), k, nn, k2)
			}
		}
	}

	// The rule through approvals at epoch 1, on the new state; the grant
	// binds to epoch 1's def and not to epoch 0's.
	approvers := c.subset(newAdmins)
	rid := [16]byte{byte(c.seed), byte(c.seed >> 8), 0xb2}
	apps := c.approvals(ver, to, func(id *identity.Identity) ShareRecord { return newRec[kid(id)] }, approvers, grantee, rid)
	c.checkGrant(st2, ver, to, apps, grantee, int(k2), wKnown(c.rng.IntN(3)))
	if len(apps) >= int(k2) && len(apps) > 0 {
		g, err := ValidGrant(st2, ver, apps, now)
		if err != nil {
			c.fatalf("epoch-1 grant: %v", err)
		}
		if err := CheckGrantDef(ver, from, g); err == nil {
			c.fatalf("an epoch-1 grant bound to epoch 0's def")
		}
	}
	// An approval set across the epochs is never one grant.
	if len(apps0) > 0 && len(approvers) > 0 {
		mixed := []wire.Signed{apps0[0]}
		for i, id := range approvers {
			if id != approvers0[0] {
				mixed = append(mixed, c.approvals(ver, to, func(id *identity.Identity) ShareRecord { return newRec[kid(id)] },
					approvers[i:i+1], grantee, [16]byte{byte(c.seed), byte(c.seed >> 8), 0xa1})...)
				break
			}
		}
		if len(mixed) == 2 {
			if _, err := ValidPending(st2, ver, mixed, now); err == nil {
				c.fatalf("approvals of epochs 0 and 1 make one grant")
			}
		}
	}
	// The epoch-0 grant on the new state: valid exactly when its approvers
	// are still admins and it has max(k, k') of them (P2-15); a valid one
	// still opens (the server keeps epoch 0's def for it).
	if len(apps0) > 0 {
		stillAdmins := true
		for _, id := range approvers0 {
			stillAdmins = stillAdmins && isScopeAdmin(st2, testScope, kid(id))
		}
		g, err := ValidGrant(st2, ver, apps0, now)
		want := stillAdmins && len(apps0) >= int(max(k, k2))
		if (err == nil) != want {
			c.fatalf("the epoch-0 grant of %d approvals (k %d, k' %d, approvers still admins %v) on the new state: %v", len(apps0), k, k2, stillAdmins, err)
		}
		if want {
			if err := CheckGrantDef(ver, from, g); err != nil {
				c.fatalf("the epoch-0 grant does not bind to epoch 0's def: %v", err)
			}
			a, err := GrantKey(ver, g, grantee)
			if err != nil {
				c.fatalf("grant key: %v", err)
			}
			defer secmem.Wipe(a)
			if !c.openA(ver, a, ver.W) {
				c.fatalf("the epoch-0 grant no longer opens after the re-share")
			}
		}
	}
}
