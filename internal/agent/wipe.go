package agent

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"log"
	"sync"
	"time"

	"coffer/internal/audit"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Locking never waits for file I/O while secrets are in memory.
//
// Every operation that writes the audit log or the vault file holds s.mu
// across that I/O, and a Save holds the vault's v.mu; on a slow or hostile
// filesystem (FUSE, a hard network mount, a directory swapped after
// start) either can stall without limit. So a lock wipes every secret the
// agent holds through wipeSet, which takes neither: wipeSet.mu, vault.sec
// (vault.Wipe) and keyRing.mu are never held across I/O, a KDF or a
// prompt. The bookkeeping (s.v, epoch, grace, idle timer, the audit entry)
// follows under s.mu, now or, if s.mu is busy, once it is free.
//
// Lock order (a mutex may be held while taking one to its right, never
// the reverse):
//
//	unlockMu → s.mu → wipeSet.mu → {vault.sec, keyRing.mu}
//	s.mu → audit.Log.mu;  s.mu → vault.mu → vault.sec
//
// Shared state read without s.mu is atomic (installed, lastUse,
// lockEvents, closes, settling) or guarded by wipeSet.mu.

// Deadlines of the writes and waits a lock or shutdown does after the
// wipe (variables for tests).
var (
	// lockWriteDeadline bounds how long a lock waits for its own audit
	// entry to be written before it answers.
	lockWriteDeadline = 2 * time.Second
	// shutdownWait bounds each wait of a shutdown (s.mu, connections, an
	// audit-log open or write in progress).
	shutdownWait = 3 * time.Second
	// statusWait bounds how long status waits for the agent's lock
	// before it answers from what it can read without it.
	statusWait = time.Second
)

// openVault opens the vault (a variable for tests).
var openVault = vault.OpenFrom

// saveVault saves v (a variable for tests).
var saveVault = (*vault.Vault).Save

var (
	// errRecoveryNotDelivered: rotate-recovery's new key was wiped by a
	// lock before it could be shown (ruling r4c).
	errRecoveryNotDelivered = errors.New("agent: the vault was locked before the new recovery key could be shown; " +
		"the rotation is in effect but the key was wiped and is lost: unlock and run `coffer rotate-recovery` again " +
		"(the vault still opens with your passphrase and device)")
	errNoLog        = errors.New("agent: audit: no log open")
	errTooManyWipes = errors.New("too many locks while the agent was busy")
)

// maxPendingWipes bounds the lock entries kept for wipes done while s.mu
// was busy (one per lock request or event; agent.log notes the rest).
const maxPendingWipes = 64

// wipeSet is every secret of the agent that a lock must reach without
// s.mu: the decrypted vaults (the installed s.v and one being unlocked),
// copies of the log keys in use outside s.mu (keyRing), and plaintext an
// operation holds across an audited write (parked).
type wipeSet struct {
	mu     sync.Mutex
	vaults map[*vault.Vault]struct{}
	rings  map[*keyRing]struct{}
	parked map[*parked]struct{}
	// pending: lock entries of wipes done while s.mu was busy, written
	// unkeyed by recordWipesLocked.
	pending []audit.Event
}

func (w *wipeSet) addVault(v *vault.Vault) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.vaults == nil {
		w.vaults = map[*vault.Vault]struct{}{}
	}
	w.vaults[v] = struct{}{}
}

func (w *wipeSet) dropVault(v *vault.Vault) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.vaults, v)
}

func (w *wipeSet) addRing(r *keyRing) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.rings == nil {
		w.rings = map[*keyRing]struct{}{}
	}
	w.rings[r] = struct{}{}
}

func (w *wipeSet) dropRing(r *keyRing) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.rings, r)
}

// parked is plaintext an operation holds, untouched, across an audited
// write: a lock meanwhile wipes it. Its fields are guarded by wipeSet.mu.
type parked struct {
	bufs  [][]byte
	fns   []func()   // wipe functions (CPU only) of secrets held elsewhere
	box   *secretBox // a request's secret (handle)
	wiped bool
}

// secretBox holds a request's secret while its operation runs. mu guards
// b and wiped and is held only to copy b or to zero it (CPU, bounded by the
// request size): a lock's wipe never waits for I/O, and no read of b ever
// races with its zeroing (ruling r4e). Lock order: wipeSet.mu → box.mu;
// box.mu takes nothing.
type secretBox struct {
	mu     sync.Mutex
	b      []byte
	wiped  bool
	onCopy func([]byte) // tests: sees every private copy (Server.secretCopied)
}

// wipe zeroes the secret; every later copy fails.
func (b *secretBox) wipe() {
	b.mu.Lock()
	defer b.mu.Unlock()
	secmem.Wipe(b.b)
	b.wiped = true
}

// copyOut returns a private copy of the secret, or ErrLocked once wiped.
func (b *secretBox) copyOut() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wiped {
		return nil, ErrLocked
	}
	return bytes.Clone(b.b), nil
}

// passSource is a vault.PassSource over the whole secret in b: a private
// copy per step, ErrLocked once b was wiped.
func (b *secretBox) passSource() vault.PassSource {
	return func(use func([]byte) error) error {
		c, err := b.copyOut()
		if err != nil {
			return err
		}
		if b.onCopy != nil {
			b.onCopy(c)
		}
		defer secmem.Wipe(c)
		return use(c)
	}
}

// isWiped reports whether a lock (or the end of the request) wiped b.
func (b *secretBox) isWiped() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wiped
}

// withSecret runs fn with q.Secret set to a private copy of the request's
// secret, zeroed and cleared when fn returns. fn is one step that needs it
// (a parse, a vault change, a key derivation, a device call): it must not
// do file I/O or wait for s.mu, and must not keep the copy or slices of
// it. Once a lock wiped the secret, fn does not run: ErrLocked. Without a
// box (unlock; no secret; nested calls) fn runs on q.Secret as it is.
func (q *Request) withSecret(fn func() error) error {
	if q.box == nil || q.Secret != nil {
		return fn()
	}
	c, err := q.box.copyOut()
	if err != nil {
		return err
	}
	if q.box.onCopy != nil {
		q.box.onCopy(c)
	}
	q.Secret = c
	defer func() {
		secmem.Wipe(c)
		q.Secret = nil
	}()
	return fn()
}

// park hands bufs to w until unpark; the caller must not touch them
// meanwhile.
func (w *wipeSet) park(bufs ...[]byte) *parked {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.parked == nil {
		w.parked = map[*parked]struct{}{}
	}
	p := &parked{bufs: bufs}
	w.parked[p] = struct{}{}
	return p
}

// parkBox registers a request's secret box (handle).
func (w *wipeSet) parkBox(b *secretBox) *parked {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.parked == nil {
		w.parked = map[*parked]struct{}{}
	}
	p := &parked{box: b}
	w.parked[p] = struct{}{}
	return p
}

// parkFuncs is park for secrets this package cannot reach as buffers:
// a lock calls each fn (it must only zero memory, never do I/O or block).
func (w *wipeSet) parkFuncs(fns ...func()) *parked {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.parked == nil {
		w.parked = map[*parked]struct{}{}
	}
	p := &parked{fns: fns}
	w.parked[p] = struct{}{}
	return p
}

// isWiped reports whether a lock wiped p (p stays parked).
func (w *wipeSet) isWiped(p *parked) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return p.wiped
}

// unpark takes p's buffers back; false if a lock wiped them meanwhile.
func (w *wipeSet) unpark(p *parked) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.parked, p)
	return !p.wiped
}

// all wipes every registered secret, CPU only: it waits for no I/O. e
// (optional) is a lock entry to record later (recordWipesLocked).
// Registrations stay until their owners drop them; wiping is idempotent.
func (w *wipeSet) all(e *audit.Event) {
	if w.wipeAll(e, nil) {
		auditDropped(*e, errTooManyWipes) // after w.mu: agent.log is file I/O
	}
}

// allExcept is all(nil) but keeps keep: an operation's own close of the
// vault (not a lock) that must keep one secret it still delivers. keep
// stays registered throughout, so a real lock meanwhile still wipes it.
func (w *wipeSet) allExcept(keep *parked) {
	w.wipeAll(nil, keep)
}

// wipeAll is all under w.mu, skipping keep; true: e was not queued (too
// many).
func (w *wipeSet) wipeAll(e *audit.Event, keep *parked) (overflow bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for v := range w.vaults {
		v.Wipe()
	}
	for r := range w.rings {
		r.wipe()
	}
	for p := range w.parked {
		if p == keep {
			continue
		}
		if p.box != nil {
			p.box.wipe()
		}
		for _, b := range p.bufs {
			secmem.Wipe(b)
		}
		for _, f := range p.fns {
			f()
		}
		p.wiped = true
	}
	if e != nil {
		if len(w.pending) >= maxPendingWipes {
			return true
		}
		w.pending = append(w.pending, *e)
	}
	return false
}

// queue adds entries for recordWipesLocked (beyond the cap: agent.log).
func (w *wipeSet) queue(es ...audit.Event) {
	var over []audit.Event
	w.mu.Lock()
	for _, e := range es {
		if len(w.pending) < maxPendingWipes {
			w.pending = append(w.pending, e)
		} else {
			over = append(over, e)
		}
	}
	w.mu.Unlock()
	for _, e := range over {
		auditDropped(e, errTooManyWipes)
	}
}

func (w *wipeSet) takePending() []audit.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.pending
	w.pending = nil
	return p
}

func (w *wipeSet) hasPending() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pending) > 0
}

// keyRing is a copy of the vault's log keys for a read or log open that
// runs without s.mu. It implements audit.Keys: the keys are used only by
// MAC, under k.mu, which is never held across I/O, so a lock wipes them
// at once even while the read is stuck in a file read; MAC then fails with
// ErrLocked and the read ends (as a stop, never as tampering).
type keyRing struct {
	mu   sync.Mutex
	keys [][]byte
	dead bool
}

func newKeyRing(keys [][]byte) *keyRing { return &keyRing{keys: keys} }

// Len returns the number of keys (fixed at creation).
func (k *keyRing) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.keys)
}

// MAC returns HMAC-SHA-256 of msg under key i, or ErrLocked once wiped.
func (k *keyRing) MAC(i int, msg []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dead {
		return nil, ErrLocked
	}
	m := hmac.New(sha256.New, k.keys[i])
	m.Write(msg)
	return m.Sum(nil), nil
}

func (k *keyRing) wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, b := range k.keys {
		secmem.Wipe(b)
	}
	k.dead = true
}

// lockMu takes s.mu and first finishes a lock that wiped the vault while
// s.mu was busy (reconcileLocked). Every s.mu section takes it this way.
func (s *Server) lockMu() {
	s.mu.Lock()
	s.reconcileLocked()
}

// reconcileLocked closes s.v if a lock wiped it without s.mu (wipeOutside):
// until then s.v points at a wiped vault, which every s.mu section must
// see as locked. s.mu held.
func (s *Server) reconcileLocked() {
	if s.v != nil && s.v.Wiped() {
		s.closeVault()
	}
}

// lockAll is a lock from a path that does not hold s.mu (`coffer lock`,
// screen lock, sleep, events-lost, idle, shutdown). If s.mu is free it
// locks as lockLocked does (the keyed entry sealed before the wipe,
// written after it; idle re-checks the timeout first). If s.mu is busy,
// possibly with file I/O that never returns, it wipes every secret at
// once and leaves the rest to the settler (wipeOutside). It never waits
// for s.mu. If s.mu is busy on an idle lock, the wipe is done at once, so
// the idle timer needs no re-arming.
func (s *Server) lockAll(reason string, r *policy.Requester, idle bool) {
	if s.mu.TryLock() {
		s.reconcileLocked()
		if idle {
			s.expireIdleLocked()
			if s.v != nil {
				// Used since the timer decided: re-arm it, or the vault
				// would never idle-lock again in this session.
				left := s.IdleTimeout - wallNow().Sub(s.lastUseTime())
				s.idle.Reset(max(left, 10*time.Millisecond))
			}
		} else {
			s.lockLocked(reason, r)
		}
		s.mu.Unlock()
		return
	}
	s.wipeOutside(reason, r)
}

// wipeOutside wipes every secret without s.mu (and so without the log
// key's help: the lock entry is recorded unkeyed), stops whole-log reads,
// and starts the settler, which closes the vault and records the entry
// once s.mu is free.
// It reports whether it queued a lock entry (a vault was installed).
func (s *Server) wipeOutside(reason string, r *policy.Requester) bool {
	var e *audit.Event
	if s.installed.Load() != nil {
		ev := event(audit.KindLock, r)
		ev.Method = reason + "; recorded unkeyed: the agent was busy, so the vault was wiped at once, without its log key"
		ev.Time = wallNow()
		e = &ev
	}
	// closes first: an operation that registers a secret after this
	// wipe sees the bump (and wipes it itself), or is reached by it.
	s.closes.Add(1)
	s.wipe.all(e)
	s.endHolds()
	if e != nil {
		s.ui.emit("locked", nil)
	}
	s.settle()
	return e != nil
}

// settle runs the settler unless one is running: it waits for s.mu, then
// closes a wiped vault and records the pending lock entries.
func (s *Server) settle() {
	if !s.settling.CompareAndSwap(false, true) {
		return
	}
	go func() {
		for {
			s.lockMu()
			s.recordWipesLocked()
			s.mu.Unlock()
			s.settling.Store(false)
			// A wipe that queued its entry after the take above and saw
			// settling still set: go round again.
			if !s.wipe.hasPending() || !s.settling.CompareAndSwap(false, true) {
				return
			}
		}
	}()
}

// recordWipesLocked writes the lock entries of wipes done while s.mu was
// busy, unkeyed. s.mu held.
func (s *Server) recordWipesLocked() {
	for _, e := range s.wipe.takePending() {
		s.appendLocked(e)
	}
}

// appendKeyedHolding is appendKeyed for an operation that holds plaintext
// bufs across the write: they are parked meanwhile, so a lock wipes them;
// then the answer is ErrLocked (the caller must not release them).
func (s *Server) appendKeyedHolding(e audit.Event, bufs ...[]byte) error {
	p := s.wipe.park(bufs...)
	err := s.appendKeyed(e)
	if !s.wipe.unpark(p) && err == nil {
		err = ErrLocked
	}
	return err
}

// sealLockRun MACs the lock entry e (after the refusal summaries sums,
// unkeyed) under the log key while it still exists: CPU only, the key
// copy is wiped before it returns. s.mu held, s.v set.
func (s *Server) sealLockRun(sums []audit.Event, e audit.Event) (*audit.Pending, error) {
	if s.log == nil {
		return nil, errNoLog
	}
	key := s.v.LogKey()
	if key == nil {
		return nil, vault.ErrClosed
	}
	defer secmem.Wipe(key)
	if len(sums) == 0 {
		return s.log.Prepare(key, e)
	}
	p, err := s.log.Prepare(nil, sums...)
	if err != nil {
		return nil, err
	}
	return p.Then(key, e)
}

// commitBounded writes run (sealed before the wipe; es are its events,
// for reports) to s.log, waiting at most lockWriteDeadline. If the write
// is still running then, agent.log says so and the lock answers anyway:
// the writer keeps that Log; s.log is left nil with logOpening set, so
// locked-time events queue and unlocks are refused (ErrLogStalled) until
// the write ends, and the queue is then written after it. s.mu held.
func (s *Server) commitBounded(run *audit.Pending, es []audit.Event) {
	l := s.log
	hook := s.beforeLockCommit
	done := make(chan error, 1)
	go func() {
		if hook != nil {
			hook()
		}
		_, _, err := l.Commit(run)
		done <- err
	}()
	t := time.NewTimer(lockWriteDeadline)
	defer t.Stop()
	select {
	case err := <-done:
		if err != nil {
			for _, e := range es {
				auditDropped(e, err)
			}
		}
		return
	case <-t.C:
	}
	for _, e := range es {
		log.Printf("coffer agent: audit event %q not written within %s: the audit log is not responding "+
			"(the vault was wiped first); it is recorded if the write completes, else lost", e.Kind, lockWriteDeadline)
	}
	s.log = nil
	ch := make(chan struct{})
	s.logOpening = ch
	go func() {
		err := <-done
		l.Close()
		if err != nil {
			for _, e := range es {
				auditDropped(e, err)
			}
		} else {
			log.Printf("coffer agent: the delayed audit write completed")
		}
		s.lockMu()
		if s.logOpening == ch {
			s.endLogOpen()
		}
		s.mu.Unlock()
	}()
}

// lockMuWithin takes s.mu (then reconcileLocked) unless that takes longer
// than d; false: not taken (a goroutine that gets it later releases it at
// once).
func (s *Server) lockMuWithin(d time.Duration) bool {
	if !s.mu.TryLock() {
		got, abandon := make(chan struct{}), make(chan struct{})
		go func() {
			s.mu.Lock()
			select {
			case got <- struct{}{}:
			case <-abandon:
				s.mu.Unlock()
			}
		}()
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-got:
		case <-t.C:
			close(abandon)
			return false
		}
	}
	s.reconcileLocked()
	return true
}

// finishBounded runs fn (a shutdown's final writes) with s.mu, which the
// caller holds and hands over: fn's goroutine releases it when fn ends.
// It waits at most shutdownWait; false (noted in agent.log) if fn is still
// running then, e.g. in a write to a hung log. The secrets are wiped
// before this is called.
func (s *Server) finishBounded(what string, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer s.mu.Unlock()
		defer close(done)
		fn()
	}()
	t := time.NewTimer(shutdownWait)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		log.Printf("coffer agent: %s: the final audit writes did not finish within %s (the secrets were wiped "+
			"first); they complete or fail in the background", what, shutdownWait)
		return false
	}
}

// waitWithin waits for wg at most d; false if it is still running.
func waitWithin(wg *sync.WaitGroup, d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// isDead reports whether k was wiped (tests).
func (k *keyRing) isDead() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.dead
}

// zero reports whether every key byte is zero (tests).
func (k *keyRing) zero() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, b := range k.keys {
		for _, x := range b {
			if x != 0 {
				return false
			}
		}
	}
	return true
}

// passSource is a vault.PassSource over the part of q's secret that part
// picks (from q.Secret, the private copy): the vault takes it per step
// through withSecret, so a lock's wipe makes the next step fail
// (ErrLocked) and never tears a copy in use.
func (q *Request) passSource(part func(q *Request) []byte) vault.PassSource {
	return func(use func([]byte) error) error {
		return q.withSecret(func() error { return use(part(q)) })
	}
}

// lockSource is passSource for an item change: a put's values and the
// item lock passwords (loadSecrets).
func (q *Request) lockSource() vault.LockSource {
	return func(use func(map[string][]byte, []byte, []byte) error) error {
		return q.withSecret(func() error {
			var ch change
			if err := ch.loadSecrets(q); err != nil {
				return err
			}
			defer ch.dropSecrets()
			return use(ch.values, ch.lockPass, ch.newLockPass)
		})
	}
}

// loadSecrets sets ch's secret parts (a put's values, the lock passwords)
// from q.Secret, inside withSecret: they alias its private copy, so they
// are used in that step only (dropSecrets after).
func (ch *change) loadSecrets(q *Request) error {
	if q.Op == "put" {
		pf, err := parsePut(q)
		if err != nil {
			return err
		}
		ch.values, ch.lockPass, ch.newLockPass = pf.values, pf.lockPass, pf.newLockPass
		return nil
	}
	lock, newLock, err := lockParts(q)
	if err != nil {
		return err
	}
	ch.lockPass, ch.newLockPass = lock, newLock
	return nil
}

// dropSecrets forgets ch's secret parts (their copy is zeroed by
// withSecret).
func (ch *change) dropSecrets() {
	ch.values, ch.lockPass, ch.newLockPass = nil, nil, nil
}

// allZero reports whether b is all zero bytes (an empty b too).
func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
