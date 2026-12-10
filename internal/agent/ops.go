package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"

	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// handle dispatches one request. Requester identity r comes from the OS.
func (s *Server) handle(ctx context.Context, r policy.Requester, q *Request) Response {
	switch q.Op {
	case "status":
		return s.opStatus()
	case "unlock":
		return s.opUnlock(r, q.Secret)
	case "lock":
		s.mu.Lock()
		s.lockLocked("user", &r)
		s.mu.Unlock()
		return Response{OK: true}
	case "get":
		it, secret, err := s.Use(ctx, q.Args["name"], r, audit.KindReveal)
		if err != nil {
			return fail(err)
		}
		resp := okData(metaOf(it))
		resp.Secret = secret // wiped by serveConn after writing
		return resp
	case "list":
		return s.withVault(r, q, s.opList)
	case "show":
		return s.withVault(r, q, s.opShow)
	case "put":
		return s.withVault(r, q, s.opPut)
	case "delete":
		return s.withVault(r, q, s.opDelete)
	case "backup":
		return s.withVault(r, q, s.opBackup)
	case "audit-verify":
		return s.withVault(r, q, s.opAuditVerify)
	case "passwd", "rotate-recovery", "rekey":
		return s.keyOp(ctx, r, q)
	case "enroll-approve":
		return fail(ErrNotImplemented)
	}
	return fail(ErrBadRequest)
}

func fail(err error) Response {
	switch {
	case errors.Is(err, ErrLocked), errors.Is(err, policy.ErrLocked), errors.Is(err, vault.ErrClosed):
		err = ErrLocked
	case errors.Is(err, hw.ErrDenied):
		err = ErrDenied
	case errors.Is(err, vault.ErrNotFound):
		err = ErrNotFound
	case errors.Is(err, vault.ErrExists):
		err = ErrExists
	case errors.Is(err, vault.ErrWrongPassphrase):
		err = ErrWrongPassphrase
	}
	return Response{Err: err.Error()}
}

func okData(v any) Response {
	b, err := json.Marshal(v)
	if err != nil {
		return Response{Err: "agent: encode: " + err.Error()}
	}
	return Response{OK: true, Data: b}
}

func (s *Server) opStatus() Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Unlocked: s.v != nil, Vault: s.Vault, IdleTimeout: s.IdleTimeout.String(), PID: os.Getpid()}
	if s.v != nil {
		st.Weak = s.v.Weak()
		st.Items = len(s.v.Items())
	}
	return okData(st)
}

func (s *Server) opUnlock(r policy.Requester, pass []byte) Response {
	if len(pass) == 0 {
		return fail(ErrBadRequest)
	}
	s.mu.Lock()
	if s.v != nil {
		s.mu.Unlock()
		return okData(UnlockInfo{AlreadyUnlocked: true})
	}
	s.mu.Unlock()
	v, err := vault.Open(s.Vault, pass, s.Backend, s.Counter) // KDF: s.mu not held

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		e := event(audit.KindUnlockFailed, &r)
		e.Method = fail(err).Err
		s.appendLocked(e)
		return fail(err)
	}
	if s.v != nil { // another client won the race
		v.Close()
		return okData(UnlockInfo{AlreadyUnlocked: true})
	}
	q, err := s.attach(v)
	if err != nil {
		v.Close()
		return fail(err)
	}
	if err := s.appendKeyed(event(audit.KindUnlock, &r)); err != nil {
		s.discardLocked("unlock", &r)
		return fail(err)
	}
	return okData(UnlockInfo{Weak: v.Weak(), LogQuarantined: q})
}

type vaultOp func(v *vault.Vault, r *policy.Requester, q *Request) Response

// withVault runs op with s.mu held and the vault unlocked; vault ops never
// prompt. Refusals while locked are audited unkeyed.
func (s *Server) withVault(r policy.Requester, q *Request, op vaultOp) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method = q.Args["name"], "locked", q.Op
		s.appendLocked(e)
		return fail(ErrLocked)
	}
	s.touchLocked()
	return op(s.v, &r, q)
}

func (s *Server) opList(v *vault.Vault, _ *policy.Requester, _ *Request) Response {
	items := v.Items()
	out := make([]ItemMeta, 0, len(items))
	for _, it := range items {
		out = append(out, metaOf(it))
	}
	return okData(out)
}

func (s *Server) opShow(v *vault.Vault, _ *policy.Requester, q *Request) Response {
	it, err := v.Get(q.Args["name"])
	if err != nil {
		return fail(err)
	}
	return okData(metaOf(it))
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
		n, err := strconv.Atoi(g)
		if err != nil {
			return fail(ErrBadRequest)
		}
		it.Policy.GraceMinutes = n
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
		return fail(err)
	}
	saved, err := v.Get(it.Name)
	if err != nil {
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

func (s *Server) opBackup(v *vault.Vault, r *policy.Requester, q *Request) Response {
	out := q.Args["out"]
	if out == "" {
		return fail(ErrBadRequest)
	}
	// Save first: backup.Write refuses unsaved changes; the audit append
	// comes after the write (it would dirty the vault again).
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

func (s *Server) opAuditVerify(v *vault.Vault, _ *policy.Requester, _ *Request) Response {
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	rep, err := audit.VerifyReport(s.Log, s.vaultID, keys, hs, hm)
	if err != nil {
		return fail(err)
	}
	return okData(rep)
}

// keyOp runs passwd / rotate-recovery / rekey: a presence confirmation
// first (s.mu not held), then the change, Save, and the audit record. If a
// step fails after the vault was changed in memory, the vault is locked
// without saving (discardLocked) so the change cannot surface later.
func (s *Server) keyOp(ctx context.Context, r policy.Requester, q *Request) Response {
	s.mu.Lock()
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Decision, e.Method = "locked", q.Op
		s.appendLocked(e)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	epoch := s.epoch
	s.touchLocked()
	s.mu.Unlock()

	reason := map[string]string{"passwd": "change vault passphrase", "rotate-recovery": "rotate recovery key", "rekey": "rekey vault"}[q.Op]
	perr := s.Presence.Confirm(ctx, hw.Prompt{Item: "vault", Requester: displayExe(r), Reason: reason})

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil || s.epoch != epoch {
		return fail(ErrLocked)
	}
	if perr != nil {
		e := event(audit.KindDenied, &r)
		e.Decision, e.Method = "denied", q.Op
		_ = s.appendKeyed(e)
		return fail(ErrDenied)
	}
	v := s.v
	switch q.Op {
	case "passwd":
		if len(q.Secret) == 0 {
			return fail(ErrBadRequest)
		}
		if err := v.ChangePassphrase(q.Secret); err != nil {
			return fail(err) // nothing changed
		}
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, &r)
			return fail(err)
		}
		return s.doneAfterSave(event(audit.KindPasswd, &r))

	case "rotate-recovery":
		rk, err := v.RotateRecovery()
		if err != nil {
			return fail(err)
		}
		defer rk.Wipe()
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, &r)
			return fail(err)
		}
		// The new key is in effect on disk now: return it even if the
		// audit record fails (withholding it would lose the key).
		resp := s.doneAfterSave(event(audit.KindRotateRecovery, &r))
		resp.Secret = []byte(rk.String())
		return resp

	case "rekey":
		// Order (Task 7): Rekey -> Save (keys [..,old,new], head unchanged)
		// -> RotateKey(old,new) -> SetLogHead -> Save; no Append in between.
		if err := v.Rekey(); err != nil {
			return fail(err)
		}
		if err := v.Save(); err != nil {
			s.discardLocked(q.Op, &r)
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
			s.discardLocked(q.Op, &r)
			return fail(err)
		}
		return s.doneAfterSave(event(audit.KindRekey, &r))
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
