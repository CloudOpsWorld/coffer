package agent

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"

	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Every mutating op (put, delete, backup, passwd, rotate-recovery, rekey)
// runs as: validate the request (no prompt for a request that would be
// rejected anyway) -> presence confirmation naming the op and item, with
// s.mu released -> re-check the lock epoch -> the change, Save and audit
// record under s.mu. A refused confirmation is audited as denied.
//
// Partial failure: if a step fails after the vault changed in memory, the
// vault is locked without saving (discardLocked), so a change the user was
// told failed can never reach disk on a later Save. Once a change is on
// disk, an audit failure is reported in Data.audit_error, not as Err.

const maxGraceMinutes = 1440

// validate checks a mutating request before any prompt and returns the
// prompt item and reason.
func validate(q *Request) (item, reason string, ok bool) {
	a := q.Args
	switch q.Op {
	case "put":
		if p := a["policy"]; p != "" && p != vault.PolicyConfirm && p != vault.PolicyGrace {
			return "", "", false
		}
		if g, has := a["grace-minutes"]; has {
			if n, err := strconv.Atoi(g); err != nil || n < 1 || n > maxGraceMinutes {
				return "", "", false
			}
		}
		if a["id"] == "" && (a["name"] == "" || a["type"] == "") {
			return "", "", false
		}
		if _, has := a["grace-minutes"]; a["id"] == "" && a["policy"] == vault.PolicyGrace && !has {
			return "", "", false // a new grace item needs its window
		}
		item = a["name"]
		if item == "" {
			item = a["id"]
		}
		if a["id"] != "" {
			return item, "update item", true
		}
		return item, "add item", true
	case "delete":
		return a["name"], "delete item", a["name"] != ""
	case "backup":
		out := a["out"]
		return "vault", "write backup to " + out, out != "" && filepath.IsAbs(out)
	case "passwd":
		return "vault", "change vault passphrase", len(q.Secret) > 0
	case "rotate-recovery":
		return "vault", "rotate recovery key", true
	case "rekey":
		return "vault", "rekey vault", true
	}
	return "", "", false
}

func (s *Server) mutate(ctx context.Context, r policy.Requester, q *Request) Response {
	item, reason, ok := validate(q)
	if !ok {
		return fail(ErrBadRequest)
	}
	s.mu.Lock()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	epoch := s.epoch
	s.touchLocked()
	s.mu.Unlock()

	perr := s.Presence.Confirm(ctx, hw.Prompt{Item: item, Requester: displayExe(r), Reason: reason})

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil || s.epoch != epoch {
		return fail(ErrLocked)
	}
	if perr != nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method = item, "denied", q.Op
		_ = s.appendKeyed(e)
		return fail(ErrDenied)
	}
	s.touchLocked()
	switch q.Op {
	case "put":
		return s.opPut(s.v, &r, q)
	case "delete":
		return s.opDelete(s.v, &r, q)
	case "backup":
		return s.opBackup(s.v, &r, q)
	}
	return s.keyOp(s.v, &r, q)
}

func (s *Server) opPut(v *vault.Vault, r *policy.Requester, q *Request) Response {
	a := q.Args
	var it vault.Item
	if id := a["id"]; id != "" {
		cur, err := v.Get(id)
		if err != nil || cur.ID != id {
			return fail(vault.ErrNotFound)
		}
		it = cur
	}
	if a["name"] != "" {
		it.Name = a["name"]
	}
	if a["type"] != "" {
		it.Type = vault.ItemType(a["type"])
	}
	if t, ok := a["tags"]; ok {
		it.Tags = nil
		for _, tag := range strings.Split(t, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				it.Tags = append(it.Tags, tag)
			}
		}
	}
	if a["policy"] != "" {
		it.Policy = vault.Policy{Mode: a["policy"]}
	}
	if g := a["grace-minutes"]; g != "" {
		it.Policy.GraceMinutes, _ = strconv.Atoi(g) // validated before the prompt
	}
	switch {
	case it.Policy.Mode == vault.PolicyGrace && (it.Policy.GraceMinutes < 1 || it.Policy.GraceMinutes > maxGraceMinutes):
		return fail(ErrBadRequest)
	case it.Policy.Mode != vault.PolicyGrace:
		it.Policy.GraceMinutes = 0
	}
	for k, val := range a {
		if f, ok := strings.CutPrefix(k, fieldPrefix); ok {
			if it.Fields == nil {
				it.Fields = map[string]string{}
			}
			if val == "" {
				delete(it.Fields, f)
			} else {
				it.Fields[f] = val
			}
		}
	}
	it.Secret = q.Secret // nil on update keeps the current secret
	if err := v.Put(it); err != nil {
		return fail(err) // Put changes nothing on error
	}
	saved, err := v.Get(it.Name)
	if err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	s.gate.Revoke(saved.ID) // policy or secret may have changed
	e := event(audit.KindPut, r)
	e.Item, e.ItemID = saved.Name, saved.ID
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	return okData(metaOf(saved))
}

func (s *Server) opDelete(v *vault.Vault, r *policy.Requester, q *Request) Response {
	it, err := v.Get(q.Args["name"])
	if err != nil {
		return fail(err)
	}
	if err := v.Delete(it.ID); err != nil {
		return fail(err)
	}
	s.gate.Revoke(it.ID)
	e := event(audit.KindDelete, r)
	e.Item, e.ItemID = it.Name, it.ID
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked("delete", r)
		return fail(err)
	}
	return Response{OK: true}
}

// opBackup: out must be absolute (the agent's working directory is not the
// client's). Save first: backup.Write refuses unsaved changes; the audit
// append comes after the write (it would dirty the vault again).
func (s *Server) opBackup(v *vault.Vault, r *policy.Requester, q *Request) Response {
	out := q.Args["out"]
	if err := v.Save(); err != nil {
		return fail(err)
	}
	if err := backup.Write(v, out); err != nil {
		return fail(err)
	}
	e := event(audit.KindBackup, r)
	e.Item = out
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	return Response{OK: true}
}

// keyOp runs passwd / rotate-recovery / rekey (confirmed, s.mu held).
//
// passwd calls ChangePassphrase, which asks the device backend for its
// secret and runs the KDF with s.mu held (see report concerns).
func (s *Server) keyOp(v *vault.Vault, r *policy.Requester, q *Request) Response {
	switch q.Op {
	case "passwd":
		if err := v.ChangePassphrase(q.Secret); err != nil {
			return fail(err) // nothing changed
		}
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		return s.doneAfterSave(event(audit.KindPasswd, r))

	case "rotate-recovery":
		rk, err := v.RotateRecovery()
		if err != nil {
			return fail(err)
		}
		defer rk.Wipe()
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		// The new key is in effect on disk now: return it even if the
		// audit record fails (withholding it would lose the key).
		resp := s.doneAfterSave(event(audit.KindRotateRecovery, r))
		resp.Secret = []byte(rk.String())
		return resp

	case "rekey":
		// Order (Task 7): Rekey -> Save (keys [..,old,new], head unchanged)
		// -> RotateKey(old,new) -> SetLogHead -> Save; no Append in between.
		if err := v.Rekey(); err != nil {
			return fail(err)
		}
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		oldK, newK := v.PrevLogKey(), v.LogKey()
		seq, mac, err := s.log.RotateKey(oldK, newK)
		secmem.Wipe(oldK)
		secmem.Wipe(newK)
		if err == nil {
			err = v.SetLogHead(seq, mac)
		}
		if err == nil {
			err = v.Save()
		}
		if err != nil {
			// Disk holds a recoverable state (Seal completes the rotation
			// at next unlock); in memory we must not append under the new
			// key before the hand-off entry is anchored.
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		return s.doneAfterSave(event(audit.KindRekey, r))
	}
	return fail(ErrBadRequest)
}

// doneAfterSave records e for a change already saved to disk. The change
// stands either way, so an audit failure is reported in Data, not as Err.
func (s *Server) doneAfterSave(e audit.Event) Response {
	if err := s.appendKeyed(e); err != nil {
		return okData(map[string]string{"audit_error": err.Error()})
	}
	return Response{OK: true}
}
