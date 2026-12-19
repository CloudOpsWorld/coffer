package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

// Bounds on request arguments (B-05), checked before anything else, so
// no requester-chosen text of unbounded size reaches a prompt, the audit
// log or a vault lookup. Item names and ids are bounded by the vault's
// own name limit.
const (
	maxArgs     = 320 // a put of MaxFields fields (field.NAME and filename.NAME each) plus its other arguments
	maxArgKey   = 128
	maxArgValue = 16 << 10
)

// argsBounded reports whether q's arguments are within the bounds.
func argsBounded(q *Request) bool {
	if len(q.Args) > maxArgs || len(q.Op) > maxArgKey {
		return false
	}
	for k, v := range q.Args {
		if len(k) > maxArgKey || len(v) > maxArgValue {
			return false
		}
		if (k == "name" || k == "id") && len(v) > vault.MaxNameLen {
			return false
		}
	}
	return true
}

// handle dispatches one request. Requester identity r comes from the OS.
//
// The request's secret (values of a put, item lock passwords, passphrases,
// a PIN) is moved into a secretBox registered in the wipe set while the
// operation runs (I-3b, ruling r4e): a lock zeroes it at once, under the
// box's mutex, which is held only to copy it. The operation reads it only
// through q.withSecret, which gives it a private copy for one CPU step (a
// parse, a vault change, a key derivation, a device call) and zeroes that
// copy right after, never across file I/O or a wait for s.mu; once the box
// is wiped, withSecret answers ErrLocked and the operation stops before it
// changes anything. A committed change is never reported as "locked".
// The unlock passphrase is boxed too (ruling r4g): it waits for the
// agent's locks in the box, and vault.OpenFrom copies it for the key
// derivation only (a lock zeroing the box never tears that copy, so it is
// never counted as a wrong passphrase).
func (s *Server) handle(ctx context.Context, cs *connState, q *Request) Response {
	r := cs.r
	if !argsBounded(q) || len(q.Secret) > maxRequestSecret {
		return fail(ErrBadRequest)
	}
	if len(q.Secret) > 0 {
		q.box = &secretBox{b: q.Secret, onCopy: s.secretCopied}
		q.Secret = nil
		p := s.wipe.parkBox(q.box)
		defer func() {
			s.wipe.unpark(p)
			q.box.wipe()
		}()
	}
	switch q.Op {
	case "status":
		return s.opStatus()
	case "ui-events": // like status: not activity
		return s.opUIEvents(ctx, cs, q)
	case "ui-capture":
		return s.opUICapture(r, q)
	case opUnlockOnce, opUnlockCancel:
		return s.opUnlockOnce(cs, q)
	case "unlock":
		return s.opUnlock(r, q)
	case "lock":
		s.lockEvents.Add(1) // an unlock under way is refused (B-09); first, so at once
		s.lockAll("user", &r, false)
		return Response{OK: true}
	case "shutdown": // lock, then end Serve once this answer is written (serveConn)
		s.opShutdown(r)
		return Response{OK: true}
	case "types":
		return opTypes()
	case "reveal-field", "copy-field":
		return s.opReleaseField(ctx, r, q)
	case "totp":
		return s.opTOTP(ctx, r, q)
	case "list":
		return s.withVault(r, q, s.opList)
	case "show":
		return s.withVault(r, q, s.opShow)
	case "audit-verify":
		return s.withLogRead(r, q, s.opAuditVerify)
	case "audit-show":
		return s.withVault(r, q, s.opAuditShow)
	case "item-history":
		return s.withLogRead(r, q, s.opItemHistory)
	case "put", "delete", "backup", "passwd", "rotate-recovery", "rekey", "enroll-approve", "device-upgrade", "device-pin",
		opLockSet, opLockChange, opLockRemove, opAppUnlock:
		return s.mutate(ctx, r, q)
	}
	if resp, ok := s.handleTeam(ctx, r, q); ok {
		return resp
	}
	return fail(ErrBadRequest)
}

func fail(err error) Response {
	var le *hw.LockoutError
	switch {
	case errors.Is(err, ErrLockedOut), errors.Is(err, ErrDeviceUnavailable), errors.Is(err, ErrItemLocked):
		return Response{Err: hw.CleanText(err.Error())} // already a wire error
	case errors.Is(err, ErrLockPasswordRequired), errors.Is(err, vault.ErrLockPasswordNeeded),
		errors.Is(err, vault.ErrFieldLocked):
		err = ErrLockPasswordRequired // exact code, no detail
	case errors.Is(err, ErrWrongLockPassword), errors.Is(err, vault.ErrWrongLockPassword):
		err = ErrWrongLockPassword
	case errors.Is(err, vault.ErrItemChanged):
		err = ErrConflict
	case errors.As(err, &le):
		// Before ErrUnavailable: a presence wraps a lockout in it.
		return Response{Err: ErrLockedOut.Error() + ": " + hw.CleanText(err.Error())}
	case errors.Is(err, ErrLocked), errors.Is(err, policy.ErrLocked), errors.Is(err, vault.ErrClosed):
		err = ErrLocked
	case errors.Is(err, hw.ErrUnavailable):
		err = ErrPresenceUnavailable
	case errors.Is(err, hw.ErrDenied):
		err = ErrDenied
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrBadRequest):
		// Already a wire error, maybe with a detail.
	case errors.Is(err, vault.ErrNoField):
		err = fmt.Errorf("%w: item has no field", ErrNotFound)
	case errors.Is(err, vault.ErrNotFound):
		err = ErrNotFound
	case errors.Is(err, vault.ErrExists):
		err = ErrExists
	case errors.Is(err, vault.ErrWrongPassphrase):
		err = ErrWrongPassphrase
	case errors.Is(err, audit.ErrTampered):
		return Response{Err: ErrAuditTampered.Error() + ": " + err.Error()}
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
	if !s.lockMuWithin(statusWait) {
		// The agent is busy (an operation stuck in file I/O): say only
		// whether the vault is unlocked, from state read without s.mu
		// (M-3); a lock meanwhile has wiped it.
		v := s.installed.Load()
		return okData(Status{Unlocked: v != nil && !v.Wiped(), Vault: s.Vault, IdleTimeout: s.IdleTimeout.String(),
			PID: os.Getpid(), Notes: []string{"the agent is busy (an operation's file I/O is not returning); " +
				"other details are unavailable"}})
	}
	defer s.mu.Unlock()
	st := Status{Unlocked: s.v != nil, Vault: s.Vault, IdleTimeout: s.IdleTimeout.String(), PID: os.Getpid()}
	if s.v == nil {
		_, err := os.Stat(s.Vault) // opens nothing (a FIFO cannot stall it)
		st.NoVault = errors.Is(err, os.ErrNotExist)
	}
	if s.v != nil {
		st.Weak = s.v.Weak()
		items := s.v.Items()
		for _, it := range items {
			if vault.IsInternalType(it.Type) {
				continue // N3: the team module's own items are not the user's
			}
			st.Items++
			if it.Type == vault.TypeSSHKey && len(st.SSHUnavailable) < maxUnavailable {
				if ok, why := vault.SSHUsable(it); !ok {
					st.SSHUnavailable = append(st.SSHUnavailable, it.Name+": "+why)
				}
			}
			if _, ok, why := gitField(it); !ok && why != "" && it.Plain(vault.FieldURL) != "" &&
				len(st.GitUnavailable) < maxUnavailable {
				st.GitUnavailable = append(st.GitUnavailable, it.Name+": "+why)
			}
		}
	}
	st.Backend = s.Backend.Name() + ", " + hw.StrengthName(s.Backend.Strength())
	st.Presence, st.Counter, st.Notes = s.PresenceName, hw.DescribeCounter(s.Counter), s.Notes
	if s.v != nil {
		st.Protection = s.v.Protection()
		slotMove, ctrMove := s.upgrades(s.v)
		st.Upgrade = slotMove && st.Weak || ctrMove != ""
		st.CounterUpgrade = ctrMove
	}
	st.SSH, st.SSHEndpoint = s.sshEndpoint != "", s.sshEndpoint
	if !st.SSH {
		switch {
		case s.NoSSHReason != "":
			st.SSHOff = s.NoSSHReason
		case s.NoSSH:
			st.SSHOff = "disabled (--no-ssh)"
		default:
			st.SSHOff = "not configured"
		}
	}
	return okData(st)
}

// opShutdown locks (keyed lock event) or, if already locked, records an
// unkeyed shutdown event, then closes the audit log for good, so nothing
// (e.g. a restore renaming the log aside) finds it open once the agent has
// answered. Serve ends after the answer is written (serveConn). If an
// unlock is opening the log meanwhile (or a lock's delayed write is still
// running), it is waited for, at most shutdownWait: the bump of lockEvents
// stops that open at its next read, and the unlock leaves the log closed
// (endLogOpen) before shutdown answers.
//
// Every secret is wiped first, whether or not s.mu is free (an operation
// may be stuck in file I/O holding it); every wait after that is bounded.
// If s.mu stays busy past shutdownWait, shutdown answers anyway.
func (s *Server) opShutdown(r policy.Requester) {
	s.lockEvents.Add(1) // an unlock under way is refused (B-09); first, so at once
	recorded := false   // the shutdown has its lock entry
	if !s.mu.TryLock() {
		recorded = s.wipeOutside("shutdown", &r)
		if !s.lockMuWithin(shutdownWait) {
			log.Printf("coffer agent: shutdown: the agent is busy (file I/O not returning); the secrets were wiped, " +
				"the audit log may lack the shutdown entry and stay open")
			return
		}
	} else {
		s.reconcileLocked()
	}
	if s.v != nil { // first: no write before the wipe (its own write is bounded)
		s.lockLocked("shutdown", &r)
		recorded = true
	}
	// The final writes may hit a hung log: bounded (finishBounded releases
	// s.mu when they end).
	var opening chan struct{}
	if !s.finishBounded("shutdown", func() {
		s.recordWipesLocked() // wipeOutside's entry, before stopping drops it
		s.flushRefusals()
		if !recorded {
			if _, err := os.Stat(s.Vault); err == nil {
				e := event(audit.KindLock, &r)
				e.Method = "shutdown (vault already locked)"
				s.appendLocked(e)
			}
		}
		s.stopping = true
		opening = s.logOpening
		if s.log != nil {
			s.log.Close()
			s.log = nil
		}
	}) {
		return
	}
	if opening != nil {
		t := time.NewTimer(shutdownWait)
		defer t.Stop()
		select {
		case <-opening:
		case <-t.C:
			log.Printf("coffer agent: shutdown: the audit log did not finish its open or write within %s", shutdownWait)
		}
	}
}

// opUnlock holds unlockMu (not s.mu) across Open, so concurrent unlocks run
// the KDF once and a loser never sees the winner's counter advance as a
// rollback; other ops keep running meanwhile.
func (s *Server) opUnlock(r policy.Requester, q *Request) Response {
	if q.box == nil {
		return fail(ErrBadRequest) // no passphrase
	}
	s.unlockMu.Lock()
	defer s.unlockMu.Unlock()
	s.lockMu()
	if s.v != nil {
		s.mu.Unlock()
		return okData(UnlockInfo{AlreadyUnlocked: true})
	}
	if s.stopping {
		s.mu.Unlock()
		return fail(ErrLocked) // shutting down
	}
	if s.logOpening != nil {
		// Only a lock's audit write that has not returned (commitBounded)
		// leaves this set here (unlocks are serialised by unlockMu): the
		// log is not responding. Nothing is opened or released.
		s.mu.Unlock()
		return fail(ErrLogStalled)
	}
	lockEvents := s.lockEvents.Load()
	s.mu.Unlock()
	// The passphrase waited for s.mu in its box, where a lock zeroes it
	// (the unlock then fails "locked"); Open copies it for the key
	// derivation only (KDF: s.mu not held).
	v, err := openVault(s.Vault, q.box.passSource(), s.Backend, s.Counter)
	q.box.wipe() // not needed any more
	opened := err == nil
	closeV := func() {
		v.Close()
		s.wipe.dropVault(v)
	}
	if opened {
		// From now until it is installed or closed, a lock reaches the
		// decrypted vault without s.mu (wipe.go). A lock that came during
		// Open (before this registration) is seen here, without s.mu,
		// which stuck I/O may hold: every lock bumps lockEvents before it
		// wipes, so a lock either is counted by this check or finds v
		// registered.
		s.wipe.addVault(v)
		if s.lockEvents.Load() != lockEvents {
			v.Wipe()
		}
	}

	s.lockMu()
	defer s.mu.Unlock()
	aborted := func() bool { return s.lockEvents.Load() != lockEvents || s.stopping || opened && v.Wiped() }
	var quarantined string
	if opened && !aborted() {
		// The audit log is opened (a whole-log read) without s.mu, so a
		// lock request is not held up by it; s.v is still nil, so nothing
		// is unlocked meanwhile. A lock request stops the open, and a lock
		// wipes v and the open's key copies at once.
		quarantined, err = s.openLogUnlocked(v, lockEvents)
		if ab := aborted(); err != nil || ab {
			closeV() // first: no decrypted vault while the queued events are written
			s.carryQuarantine(quarantined)
			if ab {
				e := event(audit.KindUnlockFailed, &r)
				e.Decision, e.Method = "locked", "a lock event, lock or shutdown arrived during the unlock"
				s.appendLocked(e) // queued; dropped on shutdown
				err = ErrLocked
			}
			s.endLogOpen()
			return fail(err)
		}
		s.endLogOpen()
	}
	if opened && aborted() {
		// The screen locked, the machine went to sleep, or a lock or
		// shutdown was requested while the vault or its audit log was
		// being opened (KDF, a device prompt, the log read): do not
		// install it. After shutdown appendLocked drops the entry (the log
		// stays closed).
		closeV()
		e := event(audit.KindUnlockFailed, &r)
		e.Decision, e.Method = "locked", "a lock event, lock or shutdown arrived during the unlock"
		s.appendLocked(e)
		return fail(ErrLocked)
	}
	if err != nil {
		var le *hw.LockoutError
		e := event(audit.KindUnlockFailed, &r)
		switch {
		case errors.Is(err, ErrLocked):
			// A lock wiped the passphrase while the unlock waited.
			e.Decision = "locked"
		case errors.As(err, &le):
			e.Decision = "lockout"
		case errors.Is(err, hw.ErrUnavailable):
			// The device backend, not the presence prompt (final-review
			// I3): say so instead of "no terminal".
			e.Decision = "device-unavailable"
			err = fmt.Errorf("%w: the %s device backend cannot be used: %v", ErrDeviceUnavailable, s.Backend.Name(), err)
		}
		e.Method = hw.CleanText(fail(err).Err) // error text may carry header data (M5)
		s.appendLocked(e)
		return fail(err)
	}
	if s.v != nil { // defensive: only unlock installs a vault
		closeV()
		s.carryQuarantine(quarantined)
		return okData(UnlockInfo{AlreadyUnlocked: true})
	}
	s.attach(v)
	defer s.unlockDone() // runs before the deferred s.mu.Unlock
	ue := event(audit.KindUnlock, &r)
	ue.Method = s.unlockMethod(v)
	if err = s.appendKeyed(ue); err == nil {
		s.teamAtUnlockLocked() // the team session, and a sync in the background
		if s.afterUnlockEntry != nil {
			s.afterUnlockEntry()
		}
	}
	if v.Wiped() {
		err = ErrLocked // a lock, or the unlock's own bound (F-5), came meanwhile
	}
	if err != nil {
		s.discardLocked("unlock", &r)
		s.carryQuarantine(quarantined) // N2b: the move stays reported
		return fail(err)
	}
	// Earlier, refused unlocks' moves are reported too, never replaced.
	earlier := s.missedQuarantine
	s.missedQuarantine = nil
	if quarantined == "" && len(earlier) > 0 {
		quarantined, earlier = earlier[len(earlier)-1], earlier[:len(earlier)-1]
	}
	s.ui.emit("unlocked", nil)
	return okData(UnlockInfo{Weak: v.Weak(), LogQuarantined: quarantined, EarlierQuarantined: earlier})
}

// carryQuarantine keeps the notice of a log a refused unlock moved aside
// (path; "" for none): it is written to agent.log at once and reported by
// the next successful unlock. s.mu held.
func (s *Server) carryQuarantine(path string) {
	if path == "" {
		return
	}
	log.Printf("coffer agent: the audit log failed verification and was moved aside to %s "+
		"(the unlock was then refused)", path)
	s.missedQuarantine = append(s.missedQuarantine, path)
	if n := len(s.missedQuarantine); n > maxMissedQuarantine {
		s.missedQuarantine = slices.Clone(s.missedQuarantine[n-maxMissedQuarantine:])
	}
}

// maxMissedQuarantine bounds the moves of refused unlocks kept for the next
// unlock's answer (all are in agent.log).
const maxMissedQuarantine = 16

// unlockMethod is the unlock entry's Method: the device slot's protection
// (a weaker configuration is on record at every unlock), the rollback
// counter, a migration or counter rebase done by this session's first
// save, and every hardware fallback of this agent.
func (s *Server) unlockMethod(v *vault.Vault) string {
	m := v.Protection() + "; rollback counter " + hw.DescribeCounter(s.Counter)
	if v.Migrated() {
		// A Plan 1 file: its first save (OpenLog's or this entry's) wrote
		// the machine rollback counter into the header (R20).
		m += "; migrated to the machine rollback counter"
	}
	if v.ItemsMigrated() {
		// A v1 body: its items were migrated to typed fields, written
		// (v2) by this session's first save.
		m += "; items migrated to the v2 body format"
	}
	if k := v.CounterUpgrade(); k != "" {
		// Guarded by the earlier (soft) counter; `coffer device upgrade`
		// moves it (never automatic: see vault.RebaseCounter).
		m += "; guarded by the soft counter, " + k + " counter available"
	}
	if k := v.CounterMovePending(); k != "" {
		m += "; an earlier move to the " + k + " counter did not complete (run `coffer device upgrade`)"
	}
	if len(s.Notes) > 0 {
		m += "; fallbacks: " + strings.Join(s.Notes, " | ")
	}
	return m
}

type vaultOp func(v *vault.Vault, r *policy.Requester, q *Request) Response

// withVault runs a read-only op with s.mu held and the vault unlocked.
// Refusals while locked are audited unkeyed.
func (s *Server) withVault(r policy.Requester, q *Request, op vaultOp) Response {
	s.lockMu()
	defer s.mu.Unlock()
	s.expireIdleLocked()
	if s.v == nil {
		s.deniedLocked(r, q)
		return fail(ErrLocked)
	}
	s.touchLocked()
	return op(s.v, &r, q)
}

func (s *Server) deniedLocked(r policy.Requester, q *Request) {
	e := event(audit.KindDenied, &r)
	e.Item, e.Decision, e.Method = q.Args["name"], "locked", q.Op
	e.Action = opAction(q.Op)
	s.lockedRefusal(e)
}

func (s *Server) opShow(v *vault.Vault, r *policy.Requester, q *Request) Response {
	it, err := getUser(v, q.Args["name"])
	if err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			s.refusedUnprompted(*r, "not-found", q.Op, q.Args["name"], nil)
		}
		return fail(err)
	}
	return okData(metaOf(it))
}

// logSnap is what a whole-log read takes under s.mu (withLogRead).
type logSnap struct {
	snap    *audit.Snapshot
	vaultID []byte
	keys    *keyRing // copies, wiped when the read ends or by a lock (wipe.go)
	headSeq uint64
	headMAC []byte
	stop    func() error // ErrLocked once the vault has been closed
}

// logRead is the part of a whole-log read that runs without s.mu.
type logRead func(ls *logSnap) Response

// logReadOp checks a whole-log read's request against the unlocked vault
// (s.mu held) and returns the read to run, or (nil, the answer).
type logReadOp func(v *vault.Vault, q *Request) (logRead, Response)

// withLogRead runs a read of the whole audit log (item-history,
// audit-verify), whose time is linear in a file any same-user process can
// grow, without holding s.mu while it reads, so locking never waits for it:
//
//   - Under s.mu: the idle check and the locked refusal (audited, as
//     withVault), then op's own checks, then the snapshot: the log opened
//     (audit.OpenSnapshot: a regular file, never blocking) and its size,
//     copies of the log keys, the head, the vault id. The open is under
//     s.mu, so no write is half done and no Seal, quarantine or rebase
//     can swap the file between the size and the read.
//   - Without s.mu: the read of that prefix only. Once the vault is closed
//     (lock, idle, screen lock, sleep, shutdown) it stops at its next read
//     and the answer is ErrLocked; a finished read is discarded too if the
//     vault was closed meanwhile. The key copies are wiped either way. They
//     live in a keyRing that a lock wipes at once (wipe.go), even while the
//     read is stuck in a file read; the read then ends with ErrLocked.
//
// One whole-log read runs at a time (logReadMu): another is refused at
// once with ErrBusy, never queued. That refusal writes no audit entry: it
// reads and releases nothing, like the audit-show and item-history reads
// themselves, which are not audited.
func (s *Server) withLogRead(r policy.Requester, q *Request, op logReadOp) Response {
	ls, read, resp := s.takeLogSnap(r, q, op)
	if read == nil {
		return resp
	}
	defer s.logReadMu.Unlock()
	defer ls.snap.Close()
	defer func() {
		ls.keys.wipe()
		s.wipe.dropRing(ls.keys)
	}()
	resp = read(ls)
	if ls.stop() != nil {
		return fail(ErrLocked)
	}
	return resp
}

// takeLogSnap is withLogRead's part under s.mu. With a read to run, it
// returns holding logReadMu.
func (s *Server) takeLogSnap(r policy.Requester, q *Request, op logReadOp) (*logSnap, logRead, Response) {
	s.lockMu()
	defer s.mu.Unlock()
	s.expireIdleLocked()
	if s.v == nil {
		s.deniedLocked(r, q)
		return nil, nil, fail(ErrLocked)
	}
	if !s.logReadMu.TryLock() {
		return nil, nil, fail(ErrBusy)
	}
	held := true
	defer func() {
		if held { // every return but the one handing the read over, panics too
			s.logReadMu.Unlock()
		}
	}()
	s.touchLocked()
	read, resp := op(s.v, q)
	if read == nil {
		return nil, nil, resp
	}
	snap, err := audit.OpenSnapshot(s.Log)
	if err != nil {
		return nil, nil, fail(err)
	}
	closes := s.closes.Load()
	ring := newKeyRing(s.v.LogKeys())
	s.wipe.addRing(ring)
	ls := &logSnap{snap: snap, vaultID: bytes.Clone(s.vaultID), keys: ring, stop: func() error {
		if s.closes.Load() != closes {
			return ErrLocked
		}
		return nil
	}}
	ls.headSeq, ls.headMAC = s.v.LogHead()
	if hook := s.afterLogSnapshot; hook != nil {
		inner := read
		read = func(ls *logSnap) Response { hook(); return inner(ls) }
	}
	held = false
	return ls, read, Response{}
}

func (s *Server) opAuditVerify(_ *vault.Vault, _ *Request) (logRead, Response) {
	return func(ls *logSnap) Response {
		rep, err := ls.snap.VerifyReportWith(ls.vaultID, ls.keys, ls.headSeq, ls.headMAC, ls.stop)
		if err != nil {
			return fail(err)
		}
		return okData(rep)
	}, Response{}
}

// maxAuditShow bounds the entries one audit-show returns, and
// maxAuditShowBytes the log tail it reads, so the answer stays well under
// auditShowLine (its pre-v2 bound, which older clients rely on).
const (
	maxAuditShow      = 1000
	maxAuditShowBytes = auditShowLine / 2
)

// opAuditShow returns the newest entries of the audit log (Args "last", default
// 20, at most maxAuditShow), oldest first. Read-only: it reads only the tail
// of the file and parses it without verifying it (audit-verify does that);
// events hold no secrets.
func (s *Server) opAuditShow(_ *vault.Vault, _ *policy.Requester, q *Request) Response {
	n := 20
	if a := q.Args["last"]; a != "" {
		v, err := strconv.Atoi(a)
		if err != nil || v < 1 {
			return fail(ErrBadRequest)
		}
		n = min(v, maxAuditShow)
	}
	lines, err := tailLines(s.Log, n, maxAuditShowBytes)
	if err != nil {
		return fail(err)
	}
	out := make([]audit.Event, 0, len(lines))
	for _, l := range lines {
		var e audit.Event
		if err := json.Unmarshal(l, &e); err != nil {
			e = audit.Event{Kind: "(unparseable entry)"}
		}
		out = append(out, e)
	}
	// Re-encoding escapes characters (up to 6x): drop the oldest entries
	// until the answer fits in auditShowLine, so older clients and
	// the CLI's limits are never exceeded (B-16).
	for len(out) > 0 {
		b, err := json.Marshal(out)
		if err == nil && len(b) <= auditShowLine-1024 {
			break
		}
		out = out[len(out)/8+1:]
	}
	return okData(out)
}

// maxHistoryBytes bounds an item-history answer, well under maxResponse.
const maxHistoryBytes = maxResponse / 2

// isItemID reports whether s has the form of an item id (16 random bytes,
// lowercase hex).
func isItemID(s string) bool {
	return len(s) == 32 && strings.Trim(s, "0123456789abcdef") == ""
}

// opItemHistory returns an item's history (audit.ItemHistory) from the
// verified chain: Args "name" (a name or id; the id of a deleted item is
// accepted), "since" (RFC 3339) and "limit". Like audit-show it needs no
// presence and is not audited: the log holds no secret values. A log that
// does not verify is ErrAuditTampered with its detail, and no records.
// The read runs without s.mu (withLogRead).
func (s *Server) opItemHistory(v *vault.Vault, q *Request) (logRead, Response) {
	nameOrID := q.Args["name"]
	if nameOrID == "" {
		return nil, fail(ErrBadRequest)
	}
	var since time.Time
	if a := q.Args["since"]; a != "" {
		t, err := time.Parse(time.RFC3339, a)
		if err != nil {
			return nil, fail(ErrBadRequest)
		}
		since = t
	}
	limit := 0
	if a := q.Args["limit"]; a != "" {
		n, err := strconv.Atoi(a)
		if err != nil || n < 1 {
			return nil, fail(ErrBadRequest)
		}
		limit = n
	}
	id := nameOrID
	if it, err := v.Get(nameOrID); err == nil && vault.IsInternalType(it.Type) {
		return nil, fail(vault.ErrNotFound) // N3: internal items have no public history
	} else if err == nil {
		id = it.ID
	} else if !errors.Is(err, vault.ErrNotFound) || !isItemID(nameOrID) {
		return nil, fail(err)
	}
	return func(ls *logSnap) Response {
		h, err := ls.snap.ItemHistoryWith(ls.vaultID, ls.keys, ls.headSeq, ls.headMAC, id, since, limit, ls.stop)
		if err != nil {
			return fail(err)
		}
		b, err := fitHistory(&h, maxHistoryBytes)
		if err != nil {
			return fail(err)
		}
		return Response{OK: true, Data: b}
	}, Response{}
}

// fitHistory encodes h, first dropping events (never a gap marker) until
// the encoding is at most max bytes: escaped fields can make an answer
// large (as audit-show, B-16). Unverified events go first, oldest first,
// so they never push verified ones out; then the oldest verified ones.
func fitHistory(h *audit.History, max int) ([]byte, error) {
	for {
		b, err := json.Marshal(h)
		if err != nil {
			return nil, err
		}
		if len(b) <= max {
			return b, nil
		}
		var nv, nu int
		for _, r := range h.Records {
			switch {
			case r.Event == nil:
			case r.Unverified:
				nu++
			default:
				nv++
			}
		}
		unverified, n := nu > 0, nu
		if !unverified {
			n = nv
		}
		if n == 0 {
			return nil, errors.New("agent: history too large")
		}
		drop := n/8 + 1
		h.Records = slices.DeleteFunc(h.Records, func(r audit.Record) bool {
			if r.Event != nil && r.Unverified == unverified && drop > 0 {
				drop--
				return true
			}
			return false
		})
		h.Truncated = true
	}
}

// tailLines returns the last n complete lines of the file at path (without
// their newlines), reading backwards in chunks and at most maxBytes. A
// missing file has no lines. If the limit cuts a line, that partial line is
// dropped. Only a regular file is read (audit.OpenRegular): a FIFO or
// other special file at the path is an error, never waited on.
func tailLines(path string, n, maxBytes int) ([][]byte, error) {
	f, err := audit.OpenRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const chunk = 32 << 10
	end := fi.Size()
	var buf []byte
	for end > 0 && bytes.Count(buf, []byte{'\n'}) <= n && len(buf) < maxBytes {
		start := max(end-chunk, 0)
		c := make([]byte, end-start)
		if _, err := f.ReadAt(c, start); err != nil {
			return nil, err
		}
		buf = append(c, buf...)
		end = start
	}
	buf = bytes.TrimRight(buf, "\n")
	if len(buf) == 0 {
		return nil, nil
	}
	lines := bytes.Split(buf, []byte{'\n'})
	if end > 0 {
		lines = lines[1:] // first line may be partial
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}
