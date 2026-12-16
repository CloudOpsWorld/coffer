package agent

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Item locks in the agent (spec §5, §6).
//
// A locked field is released, and a change that needs an item's current
// lock password is made, only after a presence approval and then the lock
// password (spec §5 Q5): every guess costs a gesture. Before the prompt,
// a request with no password is refused (ErrLockPasswordRequired) and so
// is one for an item in backoff (ErrLockedOut). After the approval, a
// keyed entry A ("presence-approved") is written, then the password is
// tried under lockKDFMu and its outcome recorded as entry B (allow / the
// change, or lock-failed). Failures are counted per item in memory with
// exponential backoff; lockBlockAfter of them in a row block the item
// until the vault is unlocked again with the passphrase.
//
// Argon2id never runs with s.mu (or the vault's mutex) held, and only one
// item-lock derivation runs at a time (lockKDFMu). Lock order: lockKDFMu
// before s.mu; lockKDFMu is never acquired while s.mu is held.

// Item lock ops.
const (
	opLockSet    = "item-lock-set"
	opLockChange = "item-lock-change"
	opLockRemove = "item-lock-remove"
)

// Failed lock password limits (spec §6).
const (
	lockBlockAfter = 10
	maxLockBackoff = 15 * time.Minute
)

// lockFail counts an item's failed lock passwords in a row (s.mu).
type lockFail struct {
	n    int
	next time.Time // no attempt before this
}

// lockBackoff is the wait after the nth failure in a row: 1 s << (n-1),
// at most maxLockBackoff.
func lockBackoff(n int) time.Duration {
	if n < 1 {
		return 0
	}
	if n > 11 { // 1 s << 10 is past the cap already
		return maxLockBackoff
	}
	return min(time.Second<<(n-1), maxLockBackoff)
}

// SetLockClock makes the item-lock backoff read now instead of the wall
// clock (tests, so a backoff neither expires nor needs a sleep). Call it
// before Serve.
func (s *Server) SetLockClock(now func() time.Time) { s.lockNow = now }

func (s *Server) lockClock() time.Time {
	if s.lockNow != nil {
		return s.lockNow()
	}
	return wallNow()
}

// lockKDF is the Argon2id parameters of new item locks: Server.LockKDF if
// set (tests), else vault.DefaultLockKDF(). Never a request's choice.
func (s *Server) lockKDF() vault.LockKDF {
	if s.LockKDF == (vault.LockKDF{}) {
		return vault.DefaultLockKDF()
	}
	return s.LockKDF
}

// lockGateError is a refusal by lockGateLocked: an ErrLockedOut with the
// wait, and the audit decision (lock-backoff or lock-blocked).
type lockGateError struct {
	decision string
	err      error
}

func (e *lockGateError) Error() string { return e.err.Error() }
func (e *lockGateError) Unwrap() error { return e.err }

// lockGateLocked refuses a lock password attempt for item id while it is
// backed off ("locked out: wait Ns") or blocked; s.mu held. The error is
// a *lockGateError.
func (s *Server) lockGateLocked(id string) error {
	lf := s.lockFails[id]
	if lf == nil {
		return nil
	}
	if lf.n >= lockBlockAfter {
		return &lockGateError{"lock-blocked", fmt.Errorf("%w: blocked after %d failed lock passwords; lock and unlock "+
			"the vault to reset", ErrLockedOut, lockBlockAfter)}
	}
	if wait := lf.next.Sub(s.lockClock()); wait > 0 {
		secs := (wait + time.Second - 1) / time.Second // never "wait 0s"
		return &lockGateError{"lock-backoff", fmt.Errorf("%w: wait %ds", ErrLockedOut, secs)}
	}
	return nil
}

// decisionLockPasswordRequired is the audit decision of a request refused
// because a locked field needs the lock password and none was given, on
// every path (releases, puts, item-lock ops).
const decisionLockPasswordRequired = "lock-password-required"

// lockPasswordMissing reports whether err says the lock password is
// needed and was not given (the errors fail maps to
// ErrLockPasswordRequired).
func lockPasswordMissing(err error) bool {
	return errors.Is(err, ErrLockPasswordRequired) || errors.Is(err, vault.ErrLockPasswordNeeded) ||
		errors.Is(err, vault.ErrFieldLocked)
}

// lockDecision is the audit decision of a lockGateLocked refusal.
func lockDecision(err error) string {
	var lg *lockGateError
	if errors.As(err, &lg) {
		return lg.decision
	}
	return "refused"
}

// lockResultLocked records the outcome of a lock password attempt for item
// id: a success resets the count, a failure adds one and starts its
// backoff; s.mu held.
func (s *Server) lockResultLocked(id string, ok bool) {
	if ok {
		delete(s.lockFails, id)
		return
	}
	if s.lockFails == nil {
		s.lockFails = map[string]*lockFail{}
	}
	lf := s.lockFails[id]
	if lf == nil {
		lf = &lockFail{}
		s.lockFails[id] = lf
	}
	lf.n++
	lf.next = s.lockClock().Add(lockBackoff(lf.n))
}

// lockSection starts the derivation section: it takes lockKDFMu (the
// caller must not hold s.mu) and runs the test hook. The caller releases
// lockKDFMu once the outcome is recorded.
func (s *Server) lockSection() {
	s.lockKDFMu.Lock()
	if s.lockDeriveHook != nil {
		s.lockDeriveHook()
	}
}

// itemAtVersion reports whether item id is still at version (s.mu held).
func (s *Server) itemAtVersion(v *vault.Vault, id string, version uint64) bool {
	cur, err := v.Get(id)
	return err == nil && cur.ID == id && cur.Version == version
}

// afterDerive runs the test hook placed after a derivation (no s.mu).
func (s *Server) afterDerive() {
	if s.lockAfterDeriveHook != nil {
		s.lockAfterDeriveHook()
	}
}

// revealLocked runs steps 3 to 5 of a locked release (spec §5 Q5) once
// presence approved it (method): entry A, then under lockKDFMu the
// re-checks and RevealLocked, then entry B. Called with s.mu held, it
// returns with s.mu held, releasing it across the derivation. v and epoch
// are those the request read the item under.
func (s *Server) revealLocked(v *vault.Vault, epoch uint64, r policy.Requester, q fieldReq, it vault.Item,
	name, auditAction, method string, check SecretCheck) ([]byte, error) {
	entry := func(kind, decision string) audit.Event {
		e := event(kind, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, decision, q.kind, q.keyFP
		e.Field, e.Action = name, auditAction
		if q.appOnce {
			e.Method += "; app-unlock-once"
		}
		return e
	}
	a := entry(q.kind, "presence-approved")
	a.Method = method + "; lock password next"
	if err := s.appendKeyed(a); err != nil {
		return nil, err
	}
	s.mu.Unlock()
	s.lockSection()
	defer s.lockKDFMu.Unlock() // after s.mu is taken again below
	s.lockMu()
	if s.v != v || s.epoch != epoch {
		s.auditBestEffort(entry(audit.KindDenied, "locked"))
		return nil, ErrLocked
	}
	if err := s.lockGateLocked(it.ID); err != nil {
		e := entry(audit.KindDenied, lockDecision(err))
		e.Method += ": " + hw.CleanText(err.Error())
		s.auditBestEffort(e)
		return nil, err
	}
	s.mu.Unlock()
	// The vault takes the lock password from the request (source) as a
	// private copy for the derivation only, once it read the item (never
	// while waiting for v.mu): a lock meanwhile zeroes the request's
	// secret, never a copy in use, so no torn password is derived or
	// counted as wrong.
	if q.req == nil {
		return nil, ErrLockPasswordRequired // no request carries a password
	}
	val, err := v.RevealLockedFrom(it.ID, it.Version, name, q.req.passSource(func(q *Request) []byte {
		lock, _, _ := lockParts(q)
		return lock
	}))
	// The revealed value is reachable by a lock across the wait for s.mu
	// (an operation stuck in a Save may hold it): parked, and read again
	// only after it is unparked (the wipe set's mutex orders the two).
	locked := errors.Is(err, ErrLocked) || errors.Is(err, vault.ErrClosed)
	var vp *parked
	if val != nil {
		vp = s.wipe.park(val)
		if v.Wiped() { // a lock before the registration
			s.wipe.unpark(vp)
			secmem.Wipe(val)
			val, vp, locked = nil, nil, true
		}
	}
	s.afterDerive()
	s.lockMu()
	if vp != nil && !s.wipe.unpark(vp) {
		val, locked = nil, true // zeroed by the lock
	}
	if s.v != v || s.epoch != epoch || locked {
		secmem.Wipe(val)
		s.auditBestEffort(entry(audit.KindDenied, "locked"))
		return nil, ErrLocked
	}
	switch {
	case errors.Is(err, vault.ErrWrongLockPassword):
		s.lockResultLocked(it.ID, false)
		e := entry(audit.KindDenied, "wrong-lock-password")
		e.Action = audit.ActionLockFailed
		s.auditBestEffort(e)
		return nil, ErrWrongLockPassword
	case errors.Is(err, vault.ErrItemChanged), errors.Is(err, vault.ErrNotFound):
		s.auditBestEffort(entry(audit.KindDenied, "revoked"))
		return nil, ErrConflict
	case err != nil:
		e := entry(audit.KindDenied, "error")
		e.Method += ": " + hw.CleanText(err.Error())
		s.auditBestEffort(e)
		return nil, err
	}
	s.lockResultLocked(it.ID, true)
	if !s.itemAtVersion(v, it.ID, it.Version) {
		// Edited or deleted during the derivation (B-07).
		secmem.Wipe(val)
		s.auditBestEffort(entry(audit.KindDenied, "revoked"))
		return nil, ErrConflict
	}
	if check != nil {
		dec, cerr := check(val)
		secmem.Wipe(val)
		val = nil
		if cerr != nil {
			s.auditBestEffort(entry(audit.KindDenied, dec))
			return nil, cerr
		}
	}
	b := entry(q.kind, "allow")
	b.Method = "lock password ok"
	if q.appOnce {
		b.Method += "; app-unlock-once"
	}
	if err := s.appendKeyedHolding(b, val); err != nil { // a lock meanwhile wipes val
		secmem.Wipe(val)
		return nil, err
	}
	return val, nil
}

// lockParts parses the item lock password parts of q.Secret: only "lock"
// and "new-lock" are accepted (others: ErrBadRequest). An empty password
// counts as none (it would only cost a derivation and a failure). The
// values alias q.Secret.
func lockParts(q *Request) (lock, newLock []byte, err error) {
	if len(q.Secret) == 0 {
		return nil, nil, nil
	}
	parts, ok := decodeParts(q.Secret)
	if !ok {
		return nil, nil, badRequest("malformed secret parts")
	}
	for name, val := range parts {
		switch name {
		case partLock:
			lock = val
		case partNewLock:
			newLock = val
		default:
			return nil, nil, badRequest("unknown part %q", name)
		}
	}
	if err := lockPartsBounded(lock, newLock); err != nil {
		return nil, nil, err
	}
	return nonEmpty(lock), nonEmpty(newLock), nil
}

// lockPartsBounded refuses a lock password longer than any can be
// (vault.MaxLockPassword) as a bad request, before anything else, on
// every path (puts, releases, item-lock ops): never a prompt, a
// derivation or a counted failure for it (final review FR-5).
func lockPartsBounded(lock, newLock []byte) error {
	if len(lock) > vault.MaxLockPassword || len(newLock) > vault.MaxLockPassword {
		return badRequest("an item lock password has at most %d bytes", vault.MaxLockPassword)
	}
	return nil
}

func nonEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// checkNewLockPassword applies the lock password rules to a new lock
// password (vault.CheckLockPassword) before any prompt, with its fixed
// message (it never holds a password) as an ErrBadRequest detail.
func checkNewLockPassword(newLock, lock []byte) error {
	if newLock == nil {
		return nil
	}
	if err := vault.CheckLockPassword(newLock, lock); err != nil {
		return badRequest("%s", strings.TrimPrefix(err.Error(), "vault: "))
	}
	return nil
}

// validLockArgs checks an item-lock op's arguments: a name, for set a
// field list of valid names, each once, and only the password parts the
// op takes. A missing password is left to plan (ErrLockPasswordRequired,
// once the item is known); the new one must pass the rules.
func validLockArgs(q *Request) error {
	a := q.Args
	if a["name"] == "" {
		return ErrBadRequest
	}
	lock, newLock, err := lockParts(q)
	if err != nil {
		return err
	}
	switch q.Op {
	case opLockSet:
		if lock != nil || a["fields"] == "" {
			return ErrBadRequest
		}
		names := strings.Split(a["fields"], ",")
		for i, n := range names {
			if err := vault.ValidFieldName(n); err != nil {
				return badRequest("field %q: %v", n, err)
			}
			if slices.Contains(names[:i], n) {
				return badRequest("field %q named twice", n)
			}
		}
	case opLockChange:
	case opLockRemove:
		if newLock != nil {
			return ErrBadRequest
		}
	}
	return checkNewLockPassword(newLock, lock)
}

// planLockOp resolves an item-lock op against the unlocked vault (s.mu
// held), refusing before the prompt what is certain to fail (the vault
// has no Check* for these ops; the conditions mirror PrepareLockSet,
// PrepareLockChange and PrepareLockRemove): set needs an item without a
// lock, existing fields and a new password, and passes vault.CheckPut as
// the item with those fields locked (sizes, file total); change and
// remove need a lock, its password and no backoff.
func (s *Server) planLockOp(v *vault.Vault, q *Request) (change, error) {
	lock, newLock, _ := lockParts(q) // validated by validArgs
	ch := change{action: opAction(q.Op), lockPass: lock, newLockPass: newLock}
	cur, err := getUser(v, q.Args["name"])
	if err != nil {
		return ch, err
	}
	ch.id, ch.version, ch.name, ch.item = cur.ID, cur.Version, cur.Name, cur.Name
	ch.derive = true
	switch q.Op {
	case opLockSet:
		ch.lockFields = strings.Split(q.Args["fields"], ",")
		if len(ch.lockFields) == 1 {
			ch.field = ch.lockFields[0]
		}
		if cur.Lock != nil {
			return ch, badRequest("the item already has a lock; change its password instead")
		}
		fin := cur
		fin.Fields = make([]vault.Field, len(cur.Fields))
		for i, f := range cur.Fields {
			fin.Fields[i] = vault.Field{Name: f.Name, Kind: f.Kind, Level: f.Level, FileName: f.FileName}
		}
		for _, n := range ch.lockFields {
			i := slices.IndexFunc(fin.Fields, func(f vault.Field) bool { return f.Name == n })
			if i < 0 {
				return ch, badRequest("the item has no field %q", n)
			}
			fin.Fields[i].Level = vault.LevelLocked
		}
		if newLock == nil {
			return ch, ErrLockPasswordRequired
		}
		if err := v.CheckPut(fin, nil, nil, newLock, s.lockKDF()); err != nil {
			return ch, err
		}
		ch.item = strings.Join(ch.lockFields, ", ") + " of " + cur.Name
		ch.reason = "SET item lock (no recovery)"
		ch.summary = "locked fields: " + strings.Join(ch.lockFields, ", ")
		return ch, nil
	}
	if cur.Lock == nil {
		return ch, badRequest("the item has no lock")
	}
	ch.lockOld = true
	if lock == nil || q.Op == opLockChange && newLock == nil {
		return ch, ErrLockPasswordRequired
	}
	if err := s.lockGateLocked(cur.ID); err != nil {
		return ch, err
	}
	if q.Op == opLockChange {
		ch.reason, ch.summary = "CHANGE item lock password", "lock password changed"
	} else {
		ch.reason, ch.summary = "REMOVE item lock (fields become secret)", "lock removed; locked fields are secret"
	}
	return ch, nil
}

// mutateLocked applies a confirmed change that derives an item-lock key: a
// put that touches or creates a lock, or an item-lock op. Called with s.mu
// held after the lock epoch and the item's version were re-checked; it
// returns with s.mu held, releasing it across the derivation, which runs
// under lockKDFMu. A change needing the current lock password (lockOld)
// writes entry A first and records the password's outcome (backoff,
// lock-failed); a new lock cannot fail on a password and is recorded by
// its own entries only (a put: the put entry, then lock-set). A put that
// drops the lock (every locked field lowered or removed) is recorded as the
// put entry, then lock-remove (ruling c3), so per-item history shows the
// lock going away.
func (s *Server) mutateLocked(r *policy.Requester, q *Request, ch change, v *vault.Vault, epoch uint64,
	refuse func(decision string, err error) Response) Response {
	kind := audit.KindItemLock
	if q.Op == "put" {
		kind = audit.KindPut
	}
	entry := func(kind, action, decision string) audit.Event {
		e := event(kind, r)
		e.Item, e.ItemID, e.Decision, e.Method = ch.auditItem(), ch.id, decision, q.Op
		e.Field, e.Action = ch.field, action
		return e
	}
	if ch.lockOld {
		a := entry(kind, ch.auditAction(q.Op), "presence-approved")
		a.Method = "presence; lock password next"
		if err := s.appendKeyed(a); err != nil {
			return fail(err) // nothing changed
		}
	}
	s.mu.Unlock()
	s.lockSection()
	defer s.lockKDFMu.Unlock() // after s.mu is taken again below
	s.lockMu()
	if s.v != v || s.epoch != epoch {
		return refuse("locked", ErrLocked)
	}
	if ch.lockOld {
		if err := s.lockGateLocked(ch.id); err != nil {
			return refuse(lockDecision(err), err)
		}
	}
	s.mu.Unlock()
	var c *vault.Change
	var err error
	// The vault takes the passwords and values from the request (source),
	// as a private copy per CPU step, only once it holds what it needs
	// (never while waiting for v.mu, which another operation's Save may
	// hold across stuck I/O): a lock meanwhile zeroes the request's secret,
	// never a copy in use (no torn password is derived or counted); a lock
	// before a step stops it (ErrLocked; ErrClosed once the vault is
	// wiped), and the re-check below refuses.
	src := q.lockSource()
	switch q.Op {
	case "put":
		c, err = v.PreparePutFrom(ch.put, src, s.lockKDF())
	case opLockSet:
		c, err = v.PrepareLockSetFrom(ch.id, ch.version, ch.lockFields, src, s.lockKDF())
	case opLockChange:
		c, err = v.PrepareLockChangeFrom(ch.id, ch.version, src, s.lockKDF())
	case opLockRemove:
		c, err = v.PrepareLockRemoveFrom(ch.id, ch.version, src)
	default:
		err = ErrBadRequest
	}
	defer c.Discard() // runs after the unpark below
	// The prepared change holds the values and the sealed lock: reachable
	// by a lock from here on (WipeChange, under v.sec, which ApplyChange
	// holds while it reads the change), across the wait for s.mu, which
	// an operation stuck in a Save may hold.
	if c != nil {
		cp := s.wipe.parkFuncs(func() { v.WipeChange(c) })
		defer s.wipe.unpark(cp)
		if v.Wiped() { // a lock before the registration
			v.WipeChange(c)
		}
		if s.changePrepared != nil {
			s.changePrepared(v, c)
		}
	}
	s.afterDerive()
	s.lockMu()
	if s.v != v || s.epoch != epoch || errors.Is(err, ErrLocked) || errors.Is(err, vault.ErrClosed) ||
		c != nil && v.ChangeWiped(c) {
		return refuse("locked", ErrLocked)
	}
	switch {
	case errors.Is(err, vault.ErrWrongLockPassword) && ch.lockOld:
		s.lockResultLocked(ch.id, false)
		s.auditBestEffort(entry(audit.KindDenied, audit.ActionLockFailed, "wrong-lock-password"))
		return fail(ErrWrongLockPassword)
	case errors.Is(err, vault.ErrItemChanged), ch.id != "" && errors.Is(err, vault.ErrNotFound):
		return refuse("conflict", ErrConflict)
	case ch.id != "" && !s.itemAtVersion(v, ch.id, ch.version):
		// Review I1: s.mu was released after the confirmation's re-check,
		// and PreparePut snapshots whatever version it finds; another put
		// that landed meanwhile must not be overwritten by ch.put (the item
		// as planned). A wrong password above is still counted first.
		return refuse("conflict", ErrConflict)
	case err != nil:
		return s.failApproved(r, q.Op, ch, err) // nothing changed
	}
	if ch.lockOld {
		s.lockResultLocked(ch.id, true)
	}
	if err := v.ApplyChange(c); err != nil {
		if errors.Is(err, vault.ErrItemChanged) {
			return refuse("conflict", ErrConflict)
		}
		return s.failApproved(r, q.Op, ch, err) // ApplyChange changes nothing on error
	}
	if q.Op != "put" {
		s.gate.Revoke(ch.id)
		e := entry(audit.KindItemLock, ch.action, "")
		e.Method = ch.summary
		if err := s.appendKeyed(e); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		return Response{OK: true}
	}
	saved, err := savedItem(v, ch.id, ch.put.Name)
	if err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	s.gate.Revoke(saved.ID)
	e := event(audit.KindPut, r)
	e.Item, e.ItemID, e.Method = saved.Name, saved.ID, ch.summary
	e.Action, e.Field = ch.action, ch.field
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	meta := metaOf(saved)
	lockEntry := func(action, method string, fields []string) {
		e := event(audit.KindItemLock, r)
		e.Item, e.ItemID, e.Action = saved.Name, saved.ID, action
		e.Method = method + strings.Join(fields, ", ")
		if len(fields) == 1 {
			e.Field = fields[0]
		}
		if err := s.appendKeyed(e); err != nil {
			// The change is saved with the put entry: report the missing
			// entry as other changes do (doneAfterSave, FR-6).
			auditDropped(e, err)
			meta.AuditError = err.Error()
		}
	}
	switch {
	case ch.lockNew:
		// P4: the put created the item's lock.
		var locked []string
		for _, f := range saved.Fields {
			if f.Level == vault.LevelLocked {
				locked = append(locked, f.Name)
			}
		}
		lockEntry(audit.ActionLockSet, "locked fields: ", locked)
	case ch.lockOld && saved.Lock == nil:
		// Ruling c3: the put dropped the item's lock.
		lockEntry(audit.ActionLockRemove, "lock removed by put; formerly locked: ", ch.oldLocked)
	}
	return okData(meta)
}
