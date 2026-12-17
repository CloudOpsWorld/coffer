package server

import (
	"bytes"
	"maps"
	"slices"
	"time"

	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/wire"
)

// Decoys (P6-13). Two admins of an item's scope mark it a decoy (a
// setting, settings.go). From then on:
//
//   - listItems leaves it out for everyone who is not an admin of its
//     scope, and lists it with ItemInfo.Decoy to those who are;
//   - a request for it, an approval of a grant of it to a non-admin, a
//     release of its W and a fetch of its version by anyone who is not an
//     admin of its scope each raise a decoy alert at once, never
//     suppressed (noteDecoy), to the scope's admins and the team admins;
//   - its KindVersion records are read by a member who is not an admin
//     of its scope only once a decoy alert names that member for it
//     (canRead, F2);
//   - nothing else changes: the responses, their codes and their bytes
//     are those of a normal item. The alert is raised after the response
//     is written (handleFrame), so its chain record and mail writes do
//     not lengthen the response either.
//
// A mark follows its item's current scope (T6-5): the scope of the
// item's current version, re-read when a version is stored.

// indexDecoy records set, an applied decoy setting, in the decoy index
// (s.decoys, s.decoyScope, s.decoyIdx) under its item's current scope (the
// setting's own if the item has no version) and returns that scope. Call
// with s.mu held.
func (s *Server) indexDecoy(set proto.Setting) string {
	scope := set.Scope
	if ver, ok := s.currentVersion(set.Item); ok {
		scope = ver.Scope
	}
	if set.Decoy {
		s.decoys[set.Item] = true
	} else {
		delete(s.decoys, set.Item)
	}
	s.placeDecoy(set.Item, scope)
	return scope
}

// placeDecoy files item, which has an applied decoy setting, under scope
// in s.decoyIdx (taking it out of the scope it was under). Call with s.mu
// held.
func (s *Server) placeDecoy(item [16]byte, scope string) {
	cmp := func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }
	if old, ok := s.decoyScope[item]; ok {
		if old == scope {
			return
		}
		l := s.decoyIdx[old]
		if i, found := slices.BinarySearchFunc(l, item, cmp); found {
			l = slices.Delete(l, i, i+1)
		}
		if len(l) == 0 {
			delete(s.decoyIdx, old)
		} else {
			s.decoyIdx[old] = l
		}
	}
	s.decoyScope[item] = scope
	l := s.decoyIdx[scope]
	if i, found := slices.BinarySearchFunc(l, item, cmp); !found {
		s.decoyIdx[scope] = slices.Insert(l, i, item)
	}
}

// moveDecoy re-files item under scope, its current version's scope, if it
// has a decoy setting (storeVersion, after a version is stored). Call
// with s.mu held.
func (s *Server) moveDecoy(item [16]byte, scope string) {
	if _, ok := s.decoyScope[item]; ok {
		s.placeDecoy(item, scope)
	}
}

// decoyScopeOf is the current scope of decoy item (s.decoyScope). Call
// with s.mu held.
func (s *Server) decoyScopeOf(item [16]byte) string { return s.decoyScope[item] }

// noteDecoy queues a decoy alert (P6-13) when item is a decoy and caller
// is not an admin of its scope: Scope the item's scope, Subject caller,
// Item item, Note what ("request", "approval", "release" or "version
// fetch"). It is raised without cooldown (every request and use, at once)
// once the response is written (raiseLate). It changes nothing the
// caller is answered. Call with s.mu held.
func (s *Server) noteDecoy(caller [32]byte, item [16]byte, what string, now time.Time) {
	if !s.decoys[item] {
		return
	}
	scope := s.decoyScopeOf(item)
	if s.isAdminOf(caller, scope) {
		return
	}
	s.decoyLate = append(s.decoyLate, proto.Alert{Rule: proto.RuleDecoy, Scope: scope, Subject: caller, Item: item, Note: what})
}

// takeLate takes the decoy alerts queued during a request (noteDecoy) as
// a function that raises them, nil when none are. Call with s.mu held;
// call the function without it.
func (s *Server) takeLate() func() {
	if len(s.decoyLate) == 0 {
		return nil
	}
	as := s.decoyLate
	s.decoyLate = nil
	return func() {
		s.mu.Lock()
		for _, a := range as {
			s.raise(a, false)
		}
		post := s.post
		s.post = nil
		s.mu.Unlock()
		runPost(post)
	}
}

// decoyNamed reports whether a decoy alert in the chain names member for
// item (the chain index's decoyNamed), so the member may read the item's
// version records (canRead). Call with s.mu held.
func (s *Server) decoyNamed(member [32]byte, item [16]byte) bool {
	return s.chainIdx.decoyNamed[decoyKey{member, item}]
}

// decoySettings is TypeSettings' answer for the decoys of q.Scope: for
// each item above q.After filed under that scope (s.decoyIdx) or with a
// mark waiting in it, by ascending id, its applied setting then its
// waiting one (with the signatures that still count). A page ends
// between items, before one whose entries would pass maxSettingPage
// (proto.MaxSettingList; More). Call with s.mu held, the caller an
// eligible admin of the scope.
func (s *Server) decoySettings(q proto.SettingsReq) ([]byte, *proto.Error) {
	pend := make(map[[16]byte]*pendingSetting)
	for t, p := range s.settingPend {
		if p.set.Kind == proto.SettingDecoy && p.set.Scope == q.Scope {
			pend[t.target] = p
		}
	}
	ids := slices.Clone(s.decoyIdx[q.Scope])
	for id := range maps.Keys(pend) {
		if s.decoyScope[id] != q.Scope {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	ids = slices.Compact(ids)
	var l proto.SettingList
	for _, id := range ids {
		if bytes.Compare(id[:], q.After[:]) <= 0 {
			continue
		}
		var es []proto.SettingEntry
		if s.decoyScope[id] == q.Scope {
			st, err := s.st.Setting(proto.SettingDecoy, id)
			if err != nil {
				return nil, internal("settings", err)
			}
			e, err := storedEntry(st)
			if err != nil {
				return nil, internal("settings", err)
			}
			es = append(es, e)
		}
		if p := pend[id]; p != nil {
			if sigs := s.eligibleSigs(p); len(sigs) > 0 {
				es = append(es, proto.SettingEntry{Body: p.body, Sigs: sortedSigs(sigs), Pending: true})
			}
		}
		if len(l.Entries)+len(es) > maxSettingPage {
			l.More = true
			break
		}
		l.Entries = append(l.Entries, es...)
	}
	return l.Marshal(), nil
}

// maxSettingPage is the most entries a TypeSettings page of decoys holds
// (tests lower it).
var maxSettingPage = proto.MaxSettingList

// storedEntry is a stored setting as a SettingEntry (applied).
func storedEntry(st store.StoredSetting) (proto.SettingEntry, error) {
	e := proto.SettingEntry{Body: st.Body}
	for _, b := range st.Sigs {
		sg, err := wire.UnmarshalSigned(b)
		if err != nil {
			return proto.SettingEntry{}, err
		}
		e.Sigs = append(e.Sigs, sg)
	}
	return e, nil
}
