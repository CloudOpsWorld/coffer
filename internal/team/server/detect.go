package server

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/flagset"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

// The behaviour rules (spec §11.2, P6-10 to P6-12): rules 1 to 4 judge
// members' requests and releases as the server sees them, on its own
// clock (s.now(), never a time a client claims), with the thresholds in
// force (s.rules); rule 5 counts the connections the listener refused.
// Their state is memory only (P6-23): the release history is rebuilt from
// the store at load, the rest starts empty.

const (
	// offHoursSpan is the history the off-hours rule judges a release
	// against (P6-10).
	offHoursSpan = 30 * 24 * time.Hour
	// maxBurstTimes caps the request times kept per member for the
	// request-burst rule (its N is at most 500).
	maxBurstTimes = 512
	// maxDenials caps the denials kept per member for the after-denial
	// rule; the oldest go first.
	maxDenials = 1024
	// maxRelPerMember caps the releases kept per member (s.rel, the rules'
	// history); the oldest go first. The rotation data (s.rot) is kept
	// apart and has no such cap.
	maxRelPerMember = 4096
	// MaxRefusalSources caps the refused-connection table (P6-12): past
	// it the oldest source is evicted.
	MaxRefusalSources = 4096
	// MaxRefusalAlertsPerTick caps the refused-connections alerts one tick
	// signs and delivers (each a chain record and a mail per admin, under
	// s.mu): an outside peer drives this rule, so the time it costs s.mu
	// is bounded per TickInterval. Sources over the threshold that would
	// need more wait for the next tick (alerts.go, raise).
	MaxRefusalAlertsPerTick = 2
)

// relRec is one release of W the server recorded (P6-10): the grant, the
// item and version, the item's scope, and the server's time. s.rel keeps
// each member's releases of the last RotationWindow, sorted by (Time,
// Grant, V).
type relRec struct {
	Grant, Item [16]byte
	V           uint64
	Scope       string
	Time        int64
}

// relKey is a (item, version) a member was released (s.rot).
type relKey struct {
	Item [16]byte
	V    uint64
}

// rotRel is one (member, item, version) of the rotation data: the latest
// release's time, the scope of the grant it was released under (an
// item's versions keep their scope), and the log size then (Seq; 0 when
// not known: a release read back at load), which the removal flags judge
// the member's admin roles at (s.roles).
type rotRel struct {
	Time  int64
	Scope string
	Seq   uint64
}

// noteRot records that member was released version v of item, of scope,
// at t (Unix seconds) and log size seq (0: not known) in the rotation
// data: one entry per (member, item, version), its latest time (F9), in
// s.rot by member and in s.rotIdx by scope, ordered (the Released
// rotation list's pages). Call with s.mu held.
func (s *Server) noteRot(member [32]byte, item [16]byte, v uint64, scope string, t int64, seq uint64) {
	m := s.rot[member]
	if m == nil {
		m = make(map[relKey]rotRel)
		s.rot[member] = m
	}
	k := relKey{item, v}
	old, ok := m[k]
	if ok && t <= old.Time {
		return
	}
	if ok && old.Scope != scope {
		s.rotDelete(member, k, old)
	}
	m[k] = rotRel{Time: t, Scope: scope, Seq: seq}
	set := s.rotIdx[scope]
	if set == nil {
		set = new(flagset.Set)
		s.rotIdx[scope] = set
	}
	set.Put(chain.Flag{Item: item, V: v, Scope: scope, Member: member, Time: t})
}

// rotDelete takes one release out of s.rotIdx (s.rot is the caller's).
func (s *Server) rotDelete(member [32]byte, k relKey, r rotRel) {
	if set := s.rotIdx[r.Scope]; set != nil {
		set.Delete(chain.Flag{Item: k.Item, V: k.V, Scope: r.Scope, Member: member})
		if set.Len() == 0 {
			delete(s.rotIdx, r.Scope)
		}
	}
}

func relCmp(a, b relRec) int {
	return cmp.Or(cmp.Compare(a.Time, b.Time), slices.Compare(a.Grant[:], b.Grant[:]), cmp.Compare(a.V, b.V))
}

// reqRec is one counted request (rule 1): its id, the digest of its
// signed bytes, and its time.
type reqRec struct {
	ID     [16]byte
	Digest [32]byte
	Time   int64
}

// grantUse is rule 3's count of one grant whose window has not ended
// (P6-10): its uses by any member, those in the last Part % of its window
// (judged by the Part in force at each use), the window's end, and
// whether late-use was raised for it (once per grant).
type grantUse struct {
	uses, late uint32
	end        int64
	done       bool
}

// lateCut is the start of the last part % of the window [nb, na).
func lateCut(nb, na time.Time, part uint8) int64 {
	b, a := nb.Unix(), na.Unix()
	return a - (a-b)*int64(part)/100
}

// lateMet reports whether u meets rule 3 (r): at least N uses, Share % or
// more of them late.
func lateMet(u *grantUse, r proto.RuleSetting) bool {
	return u.uses >= r.N && uint64(u.late)*100 >= uint64(r.Share)*uint64(u.uses)
}

// denialRec is one counted denial (P6-11): of request Request, for Item,
// by Admin, at Time (server time).
type denialRec struct {
	Request, Item [16]byte
	Admin         [32]byte
	Time          int64
}

// loadReleases builds s.rel from every complete grant's recorded releases
// of the last RotationWindow, and s.use from those of every grant whose
// window has not ended (P6-23), so no rule walks the release files under
// s.mu later. A grant whose releases do not read is logged and skipped.
// Call before the server is shared, after the thresholds are loaded.
func (s *Server) loadReleases(now time.Time) {
	s.rel = make(map[[32]byte][]relRec)
	s.rot = make(map[[32]byte]map[relKey]rotRel)
	s.rotIdx = make(map[string]*flagset.Set)
	s.use = make(map[[16]byte]*grantUse)
	from := now.Add(-RotationWindow).Unix()
	s.st.EachGrant(func(g store.Grant) bool {
		if !g.Complete || g.Uses == 0 {
			return true
		}
		rs, err := s.st.Releases(g.ID)
		if err != nil {
			s.logf("release history of grant %x: %v", g.ID[:4], err)
			return true
		}
		for _, r := range rs {
			if r.Time >= from {
				s.rel[r.Member] = append(s.rel[r.Member], relRec{Grant: g.ID, Item: g.ItemID, V: r.V, Scope: g.Scope, Time: r.Time})
				s.noteRot(r.Member, g.ItemID, r.V, g.Scope, r.Time, 0)
			}
		}
		s.loadUse(g, rs, now)
		return true
	})
	for m, l := range s.rel {
		slices.SortFunc(l, relCmp)
		if len(l) > maxRelPerMember {
			s.rel[m] = slices.Clone(l[len(l)-maxRelPerMember:])
		}
	}
}

// loadUse rebuilds rule 3's count of grant g from its releases rs, if its
// window has not ended at now. A count that meets the rule already is
// marked raised: it met it at its last use, before the restart.
func (s *Server) loadUse(g store.Grant, rs []store.Release, now time.Time) {
	if g.NotAfter != 0 && now.Unix() >= g.NotAfter {
		return
	}
	full, err := s.st.Grant(g.ID)
	if err != nil {
		s.logf("late-use count of grant %x: %v", g.ID[:4], err)
		return
	}
	apps, err := signedApprovals(full)
	if err != nil {
		s.logf("late-use count of grant %x: %v", g.ID[:4], err)
		return
	}
	nb, na := grantWindow(apps)
	if !na.After(nb) || now.Unix() >= na.Unix() {
		return
	}
	r3 := s.rules[proto.RuleLateUse]
	cut := lateCut(nb, na, r3.Part)
	u := &grantUse{end: na.Unix()}
	for _, r := range rs {
		u.uses = satAdd(u.uses, 1)
		if r.Time >= cut {
			u.late = satAdd(u.late, 1)
		}
	}
	u.done = lateMet(u, r3)
	s.use[g.ID] = u
}

// pruneDetect drops what the rules no longer read: releases older than
// RotationWindow, requests and denials outside their rule's window, and
// the late-use counts of grants whose window has ended. Called by
// tickLocked. Call with s.mu held.
func (s *Server) pruneDetect(now time.Time) {
	from := now.Add(-RotationWindow).Unix()
	for m, l := range s.rel {
		i := sort.Search(len(l), func(i int) bool { return l[i].Time >= from })
		if i == len(l) {
			delete(s.rel, m)
		} else if i > 0 {
			s.rel[m] = slices.Clone(l[i:])
		}
	}
	// The rotation data and the resolved rotation flags are walked whole:
	// at most once an hour. A flags prune that fails is retried the next
	// hour (the flags kept are harmless).
	if now.Unix()-s.rotPruned >= int64(time.Hour/time.Second) {
		s.rotPruned = now.Unix()
		for m, rs := range s.rot {
			maps.DeleteFunc(rs, func(k relKey, r rotRel) bool {
				if r.Time < from {
					s.rotDelete(m, k, r)
					return true
				}
				return false
			})
			if len(rs) == 0 {
				delete(s.rot, m)
			}
		}
		// A resolved flag's age runs from its resolution: the time of
		// the record of the version that resolved it (Task 10 review).
		written := func(item [16]byte, v uint64) (int64, bool) {
			r, ok := s.chainIdx.byVersion[itemV{item, v}]
			return r.time, ok
		}
		// A flag whose resolving version has no record ages a second
		// window from its own and its storing time (Minor 8). Planned
		// here (written reads the chain index); its files are written
		// after s.mu is released, by tick's post (M1).
		if p := s.st.PlanFlagPrune(from, now.Add(-2*RotationWindow).Unix(), written); p != nil {
			s.post = append(s.post, func() {
				if _, err := p.Finish(); err != nil {
					s.logf("prune rotation flags: %v", err)
				}
			})
		}
	}
	burst := now.Unix() - int64(s.rules[proto.RuleRequestBurst].Window)
	for m, l := range s.reqTimes {
		if l = keepFrom(l, burst); len(l) == 0 {
			delete(s.reqTimes, m)
		} else {
			s.reqTimes[m] = l
		}
	}
	deny := now.Unix() - int64(s.rules[proto.RuleAfterDenial].Window)
	for m, l := range s.denials {
		l = slices.DeleteFunc(l, func(d denialRec) bool { return d.Time < deny })
		if len(l) == 0 {
			delete(s.denials, m)
		} else {
			s.denials[m] = l
		}
	}
	for g, u := range s.use {
		if now.Unix() >= u.end {
			delete(s.use, g)
		}
	}
}

// keepFrom is the requests of l (by time, ascending) at or after from.
func keepFrom(l []reqRec, from int64) []reqRec {
	i, _ := slices.BinarySearchFunc(l, from, func(r reqRec, t int64) int { return cmp.Compare(r.Time, t) })
	return l[i:]
}

// noteRequest runs rules 1 and 4 for member's verified request (id
// request, signed bytes of SHA-256 digest) for item (of scope), at now
// (server time), whether or not it is then stored: postRequest calls it
// before its capacity refusals, so requests into full mailboxes count
// too. Rule 1 does not count again a request (id and digest) it counted
// within its Window (a repeat post of the same bytes); a reused id with
// other bytes is a new request. Rule 4 judges every post (its cooldown
// bounds the repeats), but an identical repeat (stored: the store holds
// these very bytes under the id; or one rule 1 counted within its
// Window) is a retry, not a request after a denial: the denials of that
// request itself are left out. Call with s.mu held.
//
// Rule 1 (request-burst): the member's requests over the rule's Window
// are counted, sliding; at N or more it raises (scope, subject, count).
// Rule 4 (after-denial): a request for an item the member's requests for
// which were denied N times or more within the rule's Window (each
// (request, admin) once) raises (scope, subject, item, count).
func (s *Server) noteRequest(member [32]byte, scope string, item, request [16]byte, digest [32]byte, stored bool, now time.Time) {
	r1 := s.rules[proto.RuleRequestBurst]
	l := keepFrom(s.reqTimes[member], now.Unix()-int64(r1.Window))
	repeat := stored
	if slices.ContainsFunc(l, func(r reqRec) bool { return r.ID == request && r.Digest == digest }) {
		repeat = true
		s.reqTimes[member] = l
	} else {
		l = append(l, reqRec{ID: request, Digest: digest, Time: now.Unix()})
		if len(l) > maxBurstTimes {
			l = l[len(l)-maxBurstTimes:]
		}
		s.reqTimes[member] = l
		if len(l) >= int(r1.N) {
			s.raise(proto.Alert{Rule: proto.RuleRequestBurst, Scope: scope, Subject: member, Count: uint32(len(l)),
				Note: fmt.Sprintf("%d requests within %v", len(l), time.Duration(r1.Window)*time.Second)}, true)
		}
	}
	r4 := s.rules[proto.RuleAfterDenial]
	from := now.Unix() - int64(r4.Window)
	n := 0
	for _, d := range s.denials[member] {
		if d.Item == item && d.Time >= from && !(repeat && d.Request == request) {
			n++
		}
	}
	if n >= int(r4.N) {
		s.raise(proto.Alert{Rule: proto.RuleAfterDenial, Scope: scope, Subject: member, Item: item, Count: uint32(n),
			Note: fmt.Sprintf("requested again after %d denials within %v", n, time.Duration(r4.Window)*time.Second)}, true)
	}
}

// noteDenial counts admin's denial of request (member's, for item) at now,
// once per (request, admin) (P6-11); it reports whether it was counted
// (false: counted before). Call with s.mu held.
func (s *Server) noteDenial(member, admin [32]byte, request, item [16]byte, now time.Time) bool {
	l := s.denials[member]
	if slices.ContainsFunc(l, func(d denialRec) bool { return d.Request == request && d.Admin == admin }) {
		return false
	}
	l = append(l, denialRec{Request: request, Item: item, Admin: admin, Time: now.Unix()})
	if len(l) > maxDenials {
		l = slices.Clone(l[len(l)-maxDenials:])
	}
	s.denials[member] = l
	return true
}

// noteRelease runs rules 2 and 3 for a release of version v of grant g
// to member at now (server time), the grant's window [notBefore,
// notAfter), then adds the release to s.rel. Call with s.mu held.
//
// Rule 2 (off-hours, P6-10): when the member has at least N releases in
// the 30 days before this one, and those in this release's UTC hour and
// the hours on either side (23 and 0 are neighbours) are below Share %
// of them, it raises. Rule 3 (late-use): once the uses of g by any member
// (this one included; s.use) are at least N and Share % of them fell in
// the last Part % of the window, it raises, once per grant.
func (s *Server) noteRelease(member [32]byte, g store.Grant, v uint64, notBefore, notAfter, now time.Time) {
	hist := s.rel[member]
	t := now.Unix()

	r2 := s.rules[proto.RuleOffHours]
	from := now.Add(-offHoursSpan).Unix()
	recent := hist[sort.Search(len(hist), func(i int) bool { return hist[i].Time >= from }):]
	if len(recent) >= int(r2.N) {
		h := now.UTC().Hour()
		near := 0
		for _, x := range recent {
			if d := (time.Unix(x.Time, 0).UTC().Hour() - h + 24) % 24; d <= 1 || d == 23 {
				near++
			}
		}
		if near*100 < int(r2.Share)*len(recent) {
			s.raise(proto.Alert{Rule: proto.RuleOffHours, Scope: g.Scope, Subject: member, Item: g.ItemID, Grant: g.ID, Count: uint32(len(recent)),
				Note: fmt.Sprintf("released at %02d h UTC; %d of %d releases in 30 days within an hour of it", h, near, len(recent))}, true)
		}
	}

	r3 := s.rules[proto.RuleLateUse]
	if notAfter.After(notBefore) {
		u := s.use[g.ID]
		if u == nil {
			u = &grantUse{end: notAfter.Unix()}
			s.use[g.ID] = u
		}
		u.uses = satAdd(u.uses, 1)
		if t >= lateCut(notBefore, notAfter, r3.Part) {
			u.late = satAdd(u.late, 1)
		}
		if !u.done && lateMet(u, r3) {
			u.done = true
			s.raise(proto.Alert{Rule: proto.RuleLateUse, Scope: g.Scope, Subject: member, Item: g.ItemID, Grant: g.ID, Count: u.uses,
				Note: fmt.Sprintf("%d of %d uses in the last %d%% of the grant's window", u.late, u.uses, r3.Part)}, true)
		}
	}

	s.noteRot(member, g.ItemID, v, g.Scope, t, s.cur.Seq)
	rec := relRec{Grant: g.ID, Item: g.ItemID, V: v, Scope: g.Scope, Time: t}
	i := len(hist)
	for i > 0 && relCmp(hist[i-1], rec) > 0 {
		i--
	}
	hist = slices.Insert(hist, i, rec)
	if len(hist) > maxRelPerMember {
		hist = slices.Clone(hist[len(hist)-maxRelPerMember:])
	}
	s.rel[member] = hist
}

// grantWindow is the window a grant's approvals all allow: the latest
// NotBefore and the earliest NotAfter; an approval that does not decode
// is skipped (validGrantOn checked them all).
func grantWindow(apps []wire.Signed) (notBefore, notAfter time.Time) {
	var nb, na int64
	first := true
	for _, sa := range apps {
		a, err := items.UnmarshalApproval(sa.Body)
		if err != nil {
			continue
		}
		if first || a.NotBefore > nb {
			nb = a.NotBefore
		}
		if first || a.NotAfter < na {
			na = a.NotAfter
		}
		first = false
	}
	return time.Unix(nb, 0), time.Unix(na, 0)
}

// deny records an admin's denial of a stored request (P6-11): the deny is
// signed by this session's member under items.DomainDeny, by an admin of
// its Scope (VerifyDeny: CodeNotAdmin); its request is stored
// (CodeNotFound), of the requester and item the deny names, and the
// item's current version is of that scope (CodeRefused). A first denial
// of the request by this admin is recorded (KindDeny) and counted for
// rule 4; a repeat is answered the same, and neither recorded nor counted
// again. That check is on s.denials, memory only (P6-23): after a restart,
// or once the denial has left rule 4's Window or the member's
// maxDenials, a repeat is recorded and counted again. The request stays
// for the other admins, and the requester is not told (canRead keeps the
// record from it, even when it is an admin of the scope).
func (s *Server) deny(ss *session, body []byte, now time.Time) *proto.Error {
	b, err := proto.UnmarshalBlob(body, proto.MaxBodyDeny)
	if err != nil {
		return malformed("deny", err)
	}
	sd, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return malformed("deny", err)
	}
	if sd.Signer != ss.id {
		return proto.Errf(proto.CodeRefused, "deny: not signed by this member")
	}
	d, err := items.VerifyDeny(s.cur, sd)
	switch {
	case errors.Is(err, items.ErrNotAdmin):
		return proto.Errf(proto.CodeNotAdmin, "deny: admins of the item's scope only")
	case err != nil:
		return proto.Errf(proto.CodeRefused, "deny: %v", err)
	}
	signed, _, err := s.st.Request(d.RequestID)
	if errors.Is(err, store.ErrNotFound) {
		return proto.Errf(proto.CodeNotFound, "deny: no such request")
	}
	if err != nil {
		return internal("deny", err)
	}
	sr, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return internal("deny", err)
	}
	req, err := items.UnmarshalRequest(sr.Body)
	if err != nil {
		return internal("deny", err)
	}
	if req.ItemID != d.ItemID || req.Requester != d.Requester {
		return proto.Errf(proto.CodeRefused, "deny: the request is of another item or requester")
	}
	ver, ok := s.currentVersion(d.ItemID)
	if !ok || ver.Scope != d.Scope {
		return proto.Errf(proto.CodeRefused, "deny: the item is not of scope %q", d.Scope)
	}
	if slices.ContainsFunc(s.denials[d.Requester], func(x denialRec) bool { return x.Request == d.RequestID && x.Admin == ss.id }) {
		return nil // counted already: once per (request, admin)
	}
	if _, perr := s.record(chain.Record{Kind: chain.KindDeny, Actor: ss.id, Subject: d.Requester, Scope: d.Scope, Item: d.ItemID,
		V: ver.V, Digest: sha256.Sum256(b.Data), Body: recordBody(b.Data)}); perr != nil {
		return perr
	}
	s.noteDenial(d.Requester, ss.id, d.RequestID, d.ItemID, now)
	return nil
}

// ---- rule 5: refused connections ----

// refEntry is one source's refused connections. Counting, it holds two
// buckets of the rule's Window each, aligned on the Unix epoch: cur the
// refusals in bucket epoch, prev those in the bucket before. Their sum is
// compared with the rule's N (estimate): conservative, it counts every
// refusal of the last Window, and at most those of the last two, so no
// burst timed to a bucket's edge slips through. Due (the sum reached N),
// it waits for its alert, and count holds its refusals: the sum when it
// became due, plus each since.
type refEntry struct {
	src       netip.Addr
	epoch     int64
	cur, prev uint32
	count     uint32
	due       bool
}

// roll moves e's buckets to the bucket of now (window w): the current
// becomes the previous one after one bucket; both empty after more, or if
// the clock went back.
func (e *refEntry) roll(now time.Time, w time.Duration) {
	ep := now.UnixNano() / int64(w)
	switch ep {
	case e.epoch:
		return
	case e.epoch + 1:
		e.prev, e.cur = e.cur, 0
	default:
		e.prev, e.cur = 0, 0
	}
	e.epoch = ep
}

// estimate is e's refusals in its two buckets (after roll): at least
// those within the last Window.
func (e *refEntry) estimate() uint32 { return satAdd(e.cur, e.prev) }

// refDue is a due source, as a tick takes it.
type refDue struct {
	src   netip.Addr
	count uint32
}

// refTable is rule 5's state, under Server.refMu (never s.mu): every
// source tracked (bySrc, at most max: MaxRefusalSources), each in one of
// two lists: counting (least recently refused first), or due (oldest
// first). A new source at the cap evicts the least recently refused
// counting one, or, if every source is due, the oldest due one, which is
// lost: lost counts those, summed into the rule's next aggregate alert
// (flushRefusals). n and window are the thresholds in force, copied from
// s.rules whenever they change (setRefusalRule).
type refTable struct {
	bySrc    map[netip.Addr]*list.Element // of *refEntry, in counting or due
	counting *list.List
	due      *list.List
	lost     uint32
	n        uint32
	window   time.Duration
	max      int // MaxRefusalSources (tests lower it)
}

func newRefTable() refTable {
	r := proto.DefaultRules()[proto.RuleRefusedConnections-1]
	return refTable{bySrc: make(map[netip.Addr]*list.Element), counting: list.New(), due: list.New(),
		n: r.N, window: time.Duration(r.Window) * time.Second, max: MaxRefusalSources}
}

// makeRoom evicts one source if the table is full: the least recently
// refused counting one, else the oldest due one (lost). Call with refMu
// held.
func (t *refTable) makeRoom() {
	if len(t.bySrc) < t.max {
		return
	}
	l := t.counting
	if l.Len() == 0 {
		l = t.due
		t.lost = satAdd(t.lost, 1)
	}
	old := l.Remove(l.Front()).(*refEntry)
	delete(t.bySrc, old.src)
}

// refusalSource is src as rule 5 keys it: an IPv4 address (an IPv4-mapped
// IPv6 one unmapped), or the /64 of an IPv6 address, as the transport's
// rate limit does.
func refusalSource(src netip.Addr) netip.Addr {
	src = src.Unmap()
	if src.Is6() {
		if p, err := src.WithZone("").Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return src
}

// sourceText is a rule-5 alert's Source: "192.0.2.7", or "2001:db8::/64".
func sourceText(src netip.Addr) string {
	if src.Is6() {
		return netip.PrefixFrom(src, 64).String()
	}
	return src.String()
}

// setRefusalRule copies rule 5's thresholds in force to the refusal
// table. A new Window keeps the counting sources' counts: each one's
// current bucket is re-indexed to the new bucket holding its start, so
// its next refusal rolls from there. Call with s.mu held whenever s.rules
// changes (loadSettings, applySetting: rarely); it takes refMu (the order
// is always s.mu, then refMu) and walks the table once on a change.
func (s *Server) setRefusalRule() {
	r := s.rules[proto.RuleRefusedConnections]
	s.refMu.Lock()
	defer s.refMu.Unlock()
	t := &s.ref
	old := t.window
	t.n, t.window = r.N, max(time.Duration(r.Window)*time.Second, time.Second)
	if old == t.window || old <= 0 {
		return
	}
	for el := t.counting.Front(); el != nil; el = el.Next() {
		e := el.Value.(*refEntry)
		e.epoch = e.epoch * int64(old) / int64(t.window)
	}
}

// NoteRefusal counts a connection the listener refused (P6-12;
// transport.ListenOptions.OnRefuse): from src, keyed by its /64 (IPv6) or
// address (IPv4), at stage. It takes refMu only, never s.mu, and does
// O(1) work: a new source at MaxRefusalSources evicts another
// (makeRoom); a counting source's two-bucket count (refEntry) that
// reaches the rule's N makes it due, and the next tick alerts on it
// (flushRefusals), a due source counting on until then.
func (s *Server) NoteRefusal(src netip.Addr, stage transport.RefuseStage) {
	src = refusalSource(src)
	now := s.now()
	s.refMu.Lock()
	defer s.refMu.Unlock()
	t := &s.ref
	el, ok := t.bySrc[src]
	if !ok {
		t.makeRoom()
		el = t.counting.PushBack(&refEntry{src: src, epoch: now.UnixNano() / int64(t.window)})
		t.bySrc[src] = el
	}
	e := el.Value.(*refEntry)
	if e.due {
		e.count = satAdd(e.count, 1)
		return
	}
	e.roll(now, t.window)
	e.cur = satAdd(e.cur, 1)
	t.counting.MoveToBack(el)
	if est := e.estimate(); est >= t.n {
		t.counting.Remove(el)
		e.due, e.count = true, est
		t.bySrc[src] = t.due.PushBack(e)
	}
}

// RefusalSources is how many sources the refused-connection table holds
// (counting and due): at most MaxRefusalSources.
func (s *Server) RefusalSources() int {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	return len(s.ref.bySrc)
}

// takeRefusals takes the due sources out of the table, oldest first, and
// the lost count (refMu, not s.mu): tick calls it before it takes s.mu,
// so the table is never walked under s.mu. A source taken starts afresh.
func (s *Server) takeRefusals() ([]refDue, uint32) {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	t := &s.ref
	out := make([]refDue, 0, t.due.Len())
	for el := t.due.Front(); el != nil; el = el.Next() {
		e := el.Value.(*refEntry)
		out = append(out, refDue{src: e.src, count: e.count})
		delete(t.bySrc, e.src)
	}
	t.due.Init()
	lost := t.lost
	t.lost = 0
	return out, lost
}

// returnRefusals puts back, due and ahead of those due since, the sources
// a tick had no budget left for (refMu). One counting again since is
// merged in (the counts summed); the table keeps its cap: a counting
// source is evicted for one put back, and with none, the one put back is
// lost.
func (s *Server) returnRefusals(left []refDue) {
	if len(left) == 0 {
		return
	}
	s.refMu.Lock()
	defer s.refMu.Unlock()
	t := &s.ref
	var mark *list.Element // the last one put back: the next goes after it
	for _, d := range left {
		count := d.count
		if el, ok := t.bySrc[d.src]; ok {
			e := el.Value.(*refEntry)
			if e.due {
				count = satAdd(count, e.count)
				t.due.Remove(el)
			} else {
				count = satAdd(count, e.cur+e.prev)
				t.counting.Remove(el)
			}
			delete(t.bySrc, d.src)
		} else if len(t.bySrc) >= t.max {
			if t.counting.Len() == 0 { // all due: this one, the oldest, is lost
				t.lost = satAdd(t.lost, 1)
				continue
			}
			t.makeRoom()
		}
		e := &refEntry{src: d.src, count: count, due: true}
		if mark == nil {
			mark = t.due.PushFront(e)
		} else {
			mark = t.due.InsertAfter(e, mark)
		}
		t.bySrc[d.src] = mark
	}
}

// flushRefusals raises rule 5 (refused-connections) for each due source,
// with Scope "" (the team admins), Source the source and Count its
// refusals (P6-12). Each source has its own cooldown key (F5): a raise
// only counted (its cooldown) costs O(1); at most s.maxRefusalAlerts
// alerts a tick are signed and delivered, and the sources after the
// budget is spent are returned, for the next tick. A source with no key
// (the rule's key share full) and a source the full table lost are summed
// (s.refOver) into one alert, Source "", Count the sources, at most one a
// tick and within the budget: raised first when a tick starts with some,
// else after the sources if budget is left. The aggregate has its own
// cooldown (T7-7, s.refOverAt): at most one per AlertCooldown; the
// sources summed meanwhile are carried to the next one's Count. Before genesis there is no
// one to tell: the sources are dropped, and logged. Call with s.mu held.
func (s *Server) flushRefusals(now time.Time, due []refDue, lost uint32) (left []refDue) {
	if s.cur == nil {
		if len(due) > 0 || lost > 0 {
			s.logf("refused connections: %d sources over the threshold before the team exists; not alerted on", uint64(len(due))+uint64(lost))
		}
		return nil
	}
	r := s.rules[proto.RuleRefusedConnections]
	window := time.Duration(r.Window) * time.Second
	s.refOver = satAdd(s.refOver, lost)
	budget := s.maxRefusalAlerts
	summed := false
	sum := func() {
		if summed || s.refOver == 0 || budget == 0 || !s.refOverAt.IsZero() && now.Sub(s.refOverAt) < AlertCooldown {
			return
		}
		budget--
		summed = true
		n := s.refOver
		s.refOver, s.refOverAt = 0, now
		s.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Count: n,
			Note: fmt.Sprintf("%d sources over threshold (%d refused connections within %v), not alerted on one by one", n, r.N, window)}, false)
	}
	sum()
	for _, d := range due {
		a := proto.Alert{Rule: proto.RuleRefusedConnections, Source: sourceText(d.src), Count: d.count,
			Note: fmt.Sprintf("%d refused connections within %v", d.count, window)}
		switch s.alertFateOf(a, now, 0) {
		case alertNoKey:
			s.refOver = satAdd(s.refOver, 1)
			continue
		case alertSigns:
			if budget == 0 {
				left = append(left, d)
				continue
			}
			budget--
		}
		s.raise(a, true)
	}
	sum()
	if refusalWorkHook != nil {
		refusalWorkHook(len(due), s.maxRefusalAlerts-budget)
	}
	return left
}

// refusalWorkHook, when set (tests), is called at the end of each
// flushRefusals, under s.mu, with the work it did there: the due sources
// it walked (an O(1) cooldown check each) and the alerts it raised
// (signed and written). T8-11: a flood's cost under s.mu is bounded by
// these counts, which tests check in place of wall-clock limits.
var refusalWorkHook func(walked, raised int)
