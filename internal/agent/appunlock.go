package agent

// One-use unlock of locked items for SSH and git through the desktop app
// (desktop spec §10, §11; plan 2026-12-16-desktop-app-2-one-use-unlock).

import (
	"coffer/internal/audit"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

// opAppUnlock turns an item's app-unlock setting on or off.
const opAppUnlock = "item-app-unlock"

// planAppUnlock resolves item-app-unlock (s.mu held). Turning it on needs
// the item's SSH key or git field inside its lock (vault.AppUnlockField);
// off is always allowed.
func planAppUnlock(v *vault.Vault, a map[string]string) (change, error) {
	cur, err := getUser(v, a["name"])
	if err != nil {
		return change{}, err
	}
	ch := change{item: cur.Name, id: cur.ID, version: cur.Version,
		action: audit.ActionAppUnlockOff, reason: "stop one-use unlock through the app",
		summary: "one-use unlock through the desktop app: off"}
	ch.field, _ = vault.AppUnlockField(cur)
	if a["on"] == "true" {
		ch.action, ch.reason = audit.ActionAppUnlockOn, "allow one-use unlock through the app"
		ch.summary = "one-use unlock through the desktop app: on (" + ch.field + ")"
		if _, ok := vault.AppUnlockField(cur); !ok {
			return ch, badRequest("one-use unlock needs the item's SSH private key, password or token to be locked")
		}
	}
	return ch, nil
}

// opSetAppUnlock applies a confirmed item-app-unlock (s.mu held, the item's
// version re-checked by mutate) and records it as a put.
func (s *Server) opSetAppUnlock(v *vault.Vault, r *policy.Requester, ch change) Response {
	if err := v.SetAppUnlock(ch.id, ch.version, ch.action == audit.ActionAppUnlockOn); err != nil {
		return s.failApproved(r, opAppUnlock, ch, err)
	}
	saved, err := savedItem(v, ch.id, "")
	if err != nil {
		s.discardLocked(opAppUnlock, r)
		return fail(err)
	}
	s.gate.Revoke(ch.id)
	e := event(audit.KindPut, r)
	e.Item, e.ItemID, e.Method, e.Action, e.Field = saved.Name, saved.ID, ch.summary, ch.action, ch.field
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked(opAppUnlock, r)
		return fail(err)
	}
	return okData(metaOf(saved))
}

// attachApp counts cs as an attached app (once): a verified connection
// that polls ui-events. It stays attached until it closes (ruling P2-5).
func (s *Server) attachApp(cs *connState) {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if !cs.attached {
		cs.attached = true
		s.attachedApps++
	}
}

// detachApp ends cs's attachment when its connection closes.
func (s *Server) detachApp(cs *connState) {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if cs.attached {
		cs.attached = false
		s.attachedApps--
	}
}

// appAttached reports whether some attached app can answer an unlock
// request.
func (s *Server) appAttached() bool {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	return s.attachedApps > 0
}
