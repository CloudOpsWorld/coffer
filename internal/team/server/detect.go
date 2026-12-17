package server

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"

	"coffer/internal/team/chain"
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

func relCmp(a, b relRec) int {
	return cmp.Or(cmp.Compare(a.Time, b.Time), slices.Compare(a.Grant[:], b.Grant[:]), cmp.Compare(a.V, b.V))
}

// denialRec is one counted denial (P6-11): of request Request, for Item,
// by Admin, at Time (server time).
type denialRec struct {
	Request, Item [16]byte
	Admin         [32]byte
	Time          int64
}

// loadReleases builds s.rel from every complete grant's recorded releases
// of the last RotationWindow (P6-23), so no rule walks the release files
// under s.mu later. A grant whose releases do not read is logged and
// skipped. Call before the server is shared.
func (s *Server) loadReleases(now time.Time) {
	s.rel = make(map[[32]byte][]relRec)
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
			}
		}
		return true
	})
	for _, l := range s.rel {
		slices.SortFunc(l, relCmp)
	}
}

// pruneDetect drops what the rules no longer read: releases older than
// RotationWindow, request times and denials outside their rule's window,
// and the late-use marks of grants whose window has ended. Called by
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
	for g, end := range s.lateDone {
		if now.Unix() >= end {
			delete(s.lateDone, g)
		}
	}
}

// keepFrom is the times of l (ascending) at or after from.
func keepFrom(l []int64, from int64) []int64 {
	i, _ := slices.BinarySearch(l, from)
	return l[i:]
}

// noteRequest runs rules 1 and 4 for a newly stored request of member for
// item (of scope), at now (server time). Call with s.mu held.
//
// Rule 1 (request-burst): the member's requests over the rule's Window
// are counted, sliding; at N or more it raises (scope, subject, count).
// Rule 4 (after-denial): a request for an item the member's requests for
// which were denied N times or more within the rule's Window (each
// (request, admin) once) raises (scope, subject, item, count).
func (s *Server) noteRequest(member [32]byte, scope string, item [16]byte, now time.Time) {
	r1 := s.rules[proto.RuleRequestBurst]
	l := append(keepFrom(s.reqTimes[member], now.Unix()-int64(r1.Window)), now.Unix())
	if len(l) > maxBurstTimes {
		l = l[len(l)-maxBurstTimes:]
	}
	s.reqTimes[member] = l
	if len(l) >= int(r1.N) {
		s.raise(proto.Alert{Rule: proto.RuleRequestBurst, Scope: scope, Subject: member, Count: uint32(len(l)),
			Note: fmt.Sprintf("%d requests within %v", len(l), time.Duration(r1.Window)*time.Second)}, true)
	}
	r4 := s.rules[proto.RuleAfterDenial]
	from := now.Unix() - int64(r4.Window)
	n := 0
	for _, d := range s.denials[member] {
		if d.Item == item && d.Time >= from {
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

// noteRelease runs rules 2 and 3 for a release of grant g to member at
// now (server time), the grant's window [notBefore, notAfter), then adds
// the release to s.rel. Call with s.mu held.
//
// Rule 2 (off-hours, P6-10): when the member has at least N releases in
// the 30 days before this one, and those in this release's UTC hour and
// the hours on either side (23 and 0 are neighbours) are below Share %
// of them, it raises. Rule 3 (late-use): once the member's uses of g
// (this one included) are at least N and Share % of them fell in the last
// Part % of the window, it raises, once per grant.
func (s *Server) noteRelease(member [32]byte, g store.Grant, notBefore, notAfter, now time.Time) {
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
	if _, done := s.lateDone[g.ID]; !done && notAfter.After(notBefore) {
		nb, na := notBefore.Unix(), notAfter.Unix()
		cut := na - (na-nb)*int64(r3.Part)/100
		uses, late := 1, 0
		if t >= cut {
			late++
		}
		for _, x := range hist {
			if x.Grant == g.ID {
				uses++
				if x.Time >= cut {
					late++
				}
			}
		}
		if uses >= int(r3.N) && late*100 >= int(r3.Share)*uses {
			s.lateDone[g.ID] = na
			s.raise(proto.Alert{Rule: proto.RuleLateUse, Scope: g.Scope, Subject: member, Item: g.ItemID, Grant: g.ID, Count: uint32(uses),
				Note: fmt.Sprintf("%d of %d uses in the last %d%% of the grant's window", late, uses, r3.Part)}, true)
		}
	}

	rec := relRec{Grant: g.ID, Item: g.ItemID, V: g.V, Scope: g.Scope, Time: t}
	i := len(hist)
	for i > 0 && relCmp(hist[i-1], rec) > 0 {
		i--
	}
	s.rel[member] = slices.Insert(hist, i, rec)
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
// again. The request stays for the other admins, and the requester is
// not told (canRead keeps the record from it).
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

// refEntry is one source's refused connections: how many since first,
// the start of its count, and whether it is due (its count reached the
// rule's N within its Window: waiting for its alert).
type refEntry struct {
	src   netip.Addr
	count uint32
	first time.Time
	due   bool
}

// refDue is a due source, as a tick takes it.
type refDue struct {
	src   netip.Addr
	count uint32
}

// refTable is rule 5's state, under Server.refMu (never s.mu): every
// source tracked (bySrc, at most max: MaxRefusalSources), each in one of
// two lists, oldest first: counting, or due. A new source at the cap
// evicts the oldest counting one, or, if every source is due, the oldest
// due one, which is lost: lost counts those, carried into the rule's
// overflow at the next tick. n and window are the thresholds in force,
// copied from s.rules whenever they change (setRefusalRule).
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

// makeRoom evicts one source if the table is full: the oldest counting,
// else the oldest due (lost). Call with refMu held.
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
// table. Call with s.mu held whenever s.rules changes (loadSettings,
// applySetting); it takes refMu (the order is always s.mu, then refMu).
func (s *Server) setRefusalRule() {
	r := s.rules[proto.RuleRefusedConnections]
	s.refMu.Lock()
	s.ref.n, s.ref.window = r.N, time.Duration(r.Window)*time.Second
	s.refMu.Unlock()
}

// NoteRefusal counts a connection the listener refused (P6-12;
// transport.ListenOptions.OnRefuse): from src, keyed by its /64 (IPv6) or
// address (IPv4), at stage. It takes refMu only, never s.mu, and does
// O(1) work: a counting source whose count started more than the rule's
// Window ago starts again; a new source at MaxRefusalSources evicts the
// oldest (makeRoom); a source reaching the rule's N becomes due, and the
// next tick alerts on it (flushRefusals), a due source counting on until
// then.
func (s *Server) NoteRefusal(src netip.Addr, stage transport.RefuseStage) {
	src = refusalSource(src)
	now := s.now()
	s.refMu.Lock()
	defer s.refMu.Unlock()
	t := &s.ref
	el, ok := t.bySrc[src]
	if !ok {
		t.makeRoom()
		el = t.counting.PushBack(&refEntry{src: src, first: now})
		t.bySrc[src] = el
	}
	e := el.Value.(*refEntry)
	if !e.due && now.Sub(e.first) >= t.window {
		e.count, e.first = 0, now
		t.counting.MoveToBack(el)
	}
	e.count = satAdd(e.count, 1)
	if !e.due && e.count >= t.n {
		t.counting.Remove(el)
		e.due = true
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
// merged in; the table keeps its cap: a counting source is evicted for
// one put back, and with none, the one put back is lost.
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
			count = satAdd(count, e.count)
			if e.due {
				t.due.Remove(el)
			} else {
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
// refusals (P6-12). Lost sources go to the rule's overflow, carried in the
// note of its next alert. Each source has its own cooldown key (F5): a
// raise that is only counted (cooldown, or the rule's key share full)
// costs O(1); at most s.maxRefusalAlerts raises a tick are signed and
// delivered, and the sources after the budget is spent are returned, for
// the next tick. Call with s.mu held.
func (s *Server) flushRefusals(now time.Time, due []refDue, lost uint32) (left []refDue) {
	if s.cur == nil {
		return nil
	}
	if lost > 0 {
		s.alertOverflow[proto.RuleRefusedConnections] = satAdd(s.alertOverflow[proto.RuleRefusedConnections], lost)
	}
	budget := s.maxRefusalAlerts
	window := time.Duration(s.rules[proto.RuleRefusedConnections].Window) * time.Second
	for i, d := range due {
		a := proto.Alert{Rule: proto.RuleRefusedConnections, Source: sourceText(d.src), Count: d.count,
			Note: fmt.Sprintf("%d refused connections within %v", d.count, window)}
		if s.alertWouldSign(a, now) {
			if budget == 0 {
				return due[i:]
			}
			budget--
		}
		s.raise(a, true)
	}
	return nil
}
