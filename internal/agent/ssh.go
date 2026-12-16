package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/audit"
	"coffer/internal/ipc"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// sshMaxRequest caps one SSH agent request. Real requests (list, sign of a
// session hash or ssh-keygen -Y digest) are a few KiB.
const sshMaxRequest = 256 << 10

// listenSSH opens the SSH agent endpoint, if configured. On Windows the
// well-known pipe \\.\pipe\openssh-ssh-agent is usually held by the
// built-in OpenSSH Authentication Agent service; ipc.Listen refuses any
// existing pipe of that name (FILE_FLAG_FIRST_PIPE_INSTANCE), and we say why.
func (s *Server) listenSSH() (net.Listener, error) {
	if s.NoSSH {
		return nil, nil
	}
	if s.SSHListener != nil {
		return s.SSHListener, nil
	}
	if s.SSHSocket == "" {
		return nil, nil
	}
	l, err := listen(s.SSHSocket)
	if errors.Is(err, ipc.ErrInUse) {
		if runtime.GOOS == "windows" {
			if w := sshOwnerWarning(s.SSHSocket); w != "" {
				log.Printf("coffer agent: %s", w)
				return nil, fmt.Errorf("%w: %s (%w)", ErrSSHEndpointInUse, w, err)
			}
			return nil, fmt.Errorf("%w: SSH agent pipe %s is held by another process, usually the Windows "+
				"OpenSSH ssh-agent service (\"OpenSSH Authentication Agent\"), or another signed-in user's agent "+
				"(fast user switching); to let coffer serve SSH keys, stop it, e.g. for the service in an elevated "+
				"PowerShell: Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled (%w)", ErrSSHEndpointInUse, s.SSHSocket, err)
		}
		return nil, fmt.Errorf("%w: SSH agent socket %s is in use by another agent (%w)", ErrSSHEndpointInUse, s.SSHSocket, err)
	}
	if err != nil {
		return nil, fmt.Errorf("agent: SSH agent endpoint: %w", err)
	}
	return l, nil
}

// sshOwnerWarning returns a warning if the existing SSH endpoint name is
// held by another identity (B-15: on Windows, the well-known pipe is not
// checked by ssh.exe, which then sends every SSH request there), is owned
// by Administrators, or its owner cannot be read; "" if it is the user's
// own, LocalSystem's or the OpenSSH ssh-agent service's.
func sshOwnerWarning(name string) string {
	owner, class, err := ipc.EndpointOwner(name)
	switch {
	case err != nil:
		return fmt.Sprintf("SECURITY WARNING: the owner of SSH agent pipe %s could not be checked (%v); if it is "+
			"not the OpenSSH Authentication Agent service, ssh sends your SSH requests to whoever holds it", name, err)
	case class == ipc.OwnerAdministrators:
		return fmt.Sprintf("SECURITY WARNING: SSH agent pipe %s is owned by Administrators (%s): likely the Windows "+
			"OpenSSH agent service, but any elevated process gets this owner; check which process holds it", name, owner)
	case class == ipc.OwnerForeign:
		return fmt.Sprintf("SECURITY WARNING: SSH agent pipe %s is held by ANOTHER identity (owner %s), not by you "+
			"or the OpenSSH agent service; ssh sends your SSH requests to that process: find and stop it "+
			"before using ssh", name, owner)
	}
	return ""
}

// SSHEndpointWarning is the B-15 owner check of the production SSH
// endpoint (store.SSHSocketPath) for an agent that runs without SSH
// because the endpoint is held: "" when it is fine or not applicable.
func SSHEndpointWarning() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	p, err := store.SSHSocketPath()
	if err != nil {
		return ""
	}
	return sshOwnerWarning(p)
}

// serveSSH accepts SSH agent connections until l is closed. They count
// against SSHMaxConns (not MaxConns) and are closed on shutdown.
func (s *Server) serveSSH(ctx context.Context, l net.Listener, wg *sync.WaitGroup) {
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !s.track(ctx, c, true) {
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveSSHConn(ctx, c)
		}()
	}
}

// serveSSHConn identifies the peer from the OS (never from the protocol)
// and serves the agent protocol with one agent bound to that requester.
//
// A pump goroutine is the only reader of c: when the client goes away it
// cancels the connection context, which aborts a presence prompt in flight.
// Between requests the client may stay idle for ConnTimeout; from the first
// byte of a request until its answer is written, SSHRequestTimeout bounds
// everything (trickled bytes, the prompt, a client that does not read).
func (s *Server) serveSSHConn(parent context.Context, c net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer s.untrack(c)
	defer c.Close()
	pid, exe, err := ipc.Peer(c)
	if err != nil {
		return
	}
	r := policy.Requester{PID: pid, Exe: exe, Chain: ipc.ParentChain(pid, 4)}
	a := sshagent.New(ctx, s, r)

	in := make(chan []byte, 4)
	go func() {
		defer close(in)
		defer cancel()
		for {
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			if n > 0 {
				select {
				case in <- buf[:n]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	rd := &chanReader{in: in}

	for {
		var hdr [4]byte
		idle := time.AfterFunc(s.ConnTimeout, func() { c.Close() })
		err := rd.fill(hdr[:1])
		idle.Stop()
		if err != nil {
			return
		}
		deadline := time.AfterFunc(s.SSHRequestTimeout, func() { cancel(); c.Close() })
		reply, ok := s.sshRequest(rd, hdr, a)
		if ok {
			_, err = c.Write(reply)
		}
		deadline.Stop()
		if !ok || err != nil || ctx.Err() != nil {
			return
		}
	}
}

// SSH agent opcodes coffer serves (PROTOCOL.agent). Every other request
// (add, constrained add incl. restrict-destination, remove, lock, unlock,
// smartcard, legacy v1) is answered SSH_AGENT_FAILURE without being parsed
// (B-11): x/crypto would otherwise decode the private key or passphrase it
// carries (into memory never wiped) only for coffer to refuse it.
const (
	sshAgentcRequestIdentities = 11
	sshAgentcSignRequest       = 13
	sshAgentcExtension         = 27
)

// sshFailure is a framed SSH_AGENT_FAILURE reply.
var sshFailure = []byte{0, 0, 0, 1, 5}

// sshRequest reads the rest of one framed request (hdr[0] already read) and
// answers it with x/crypto's ServeAgent run over that single message, if
// its opcode is one coffer serves.
func (s *Server) sshRequest(rd *chanReader, hdr [4]byte, a xagent.Agent) ([]byte, bool) {
	if rd.fill(hdr[1:]) != nil {
		return nil, false
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > sshMaxRequest {
		return nil, false
	}
	body := make([]byte, n)
	if rd.fill(body) != nil {
		clear(body)
		return nil, false
	}
	switch body[0] {
	case sshAgentcRequestIdentities, sshAgentcSignRequest, sshAgentcExtension:
	default:
		clear(body)
		return bytes.Clone(sshFailure), true
	}
	one := &oneShot{r: io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(body))}
	xagent.ServeAgent(a, one) // returns at EOF after answering the one request
	clear(body)
	return one.w.Bytes(), one.w.Len() > 0
}

// chanReader reads the pump's chunks, wiping each byte it hands on.
type chanReader struct {
	in   <-chan []byte
	rest []byte
}

func (r *chanReader) fill(p []byte) error {
	for len(p) > 0 {
		if len(r.rest) == 0 {
			b, ok := <-r.in
			if !ok {
				return io.EOF
			}
			r.rest = b
		}
		n := copy(p, r.rest)
		clear(r.rest[:n]) // the pump's chunk may carry a refused key or passphrase
		r.rest, p = r.rest[n:], p[n:]
	}
	return nil
}

// oneShot feeds one request to ServeAgent and collects its framed reply.
type oneShot struct {
	r io.Reader
	w bytes.Buffer
}

func (o *oneShot) Read(p []byte) (int, error)  { return o.r.Read(p) }
func (o *oneShot) Write(p []byte) (int, error) { return o.w.Write(p) }

// SSHKeys returns the metadata of the vault's ssh-key items, or an error
// matching both ErrLocked and sshagent.ErrLocked. Listing public keys needs
// no presence and is not audited; it does not count as activity for the
// idle re-lock.
func (s *Server) SSHKeys(_ policy.Requester) ([]vault.Item, error) {
	s.lockMu()
	defer s.mu.Unlock()
	s.expireIdleLocked()
	if s.v == nil {
		return nil, fmt.Errorf("%w (%w)", ErrLocked, sshagent.ErrLocked)
	}
	var out []vault.Item
	for _, it := range s.v.Items() {
		if it.Type == vault.TypeSSHKey {
			out = append(out, it)
		}
	}
	return out, nil
}

// UseSSHKey is Use for an SSH signature: ssh-key items only, audit kind
// ssh-sign with the key fingerprint, and the secret is only lent to sign
// (see use): the allow event is written only once sign has succeeded.
//
// b is the connection's session binding (P5). A grace window applies only
// to a Graceable binding (at least one valid bind, none forwarded), and
// the grant is keyed on the bound destination host key (V-AB-01): an
// approval for one host never lets a connection bound to another sign
// silently. That matters because a forwarded connection from a local ssh
// older than 8.9 carries no forwarding bind, so the far end can bind it
// itself as a direct connection to a host key of its choice; it then gets
// at most the grace of that host key. A forwarded connection is always
// prompted, with "FORWARDED" and the destination host key in the prompt;
// an unbound one is always prompted too, and its prompt says so. The audit
// Method records the binding after "grace"/"presence".
func (s *Server) UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester, b sshagent.Binding, sign func(secret []byte) (string, error)) error {
	spec := fieldReq{nameOrID: id, field: vault.FieldPrivateKey, kind: audit.KindSSHSign, action: audit.ActionSSHSign,
		keyFP: fingerprint, use: policy.Use{Action: policy.ActionSign, Graceable: b.Graceable(), Destination: b.HostKey},
		host: b.HostKey, forwarded: b.Forwarded}
	switch {
	case b.Forwarded:
		spec.use.Reason = "FORWARDED ssh sign to"
		spec.use.Detail = "host " + b.HostKey + " with key"
		spec.note = "forwarded, host " + b.HostKey
	case b.Bound:
		spec.use.Reason = "ssh sign to"
		spec.use.Detail = "host " + b.HostKey + " with key"
		spec.note = "host " + b.HostKey
	default:
		spec.use.Reason = "ssh sign (host unknown)"
		spec.use.Detail = "no session-bind, key"
		spec.note = "no session-bind"
	}
	_, _, err := s.useField(ctx, r, spec, sign)
	return err
}

// Rate limit for refusals that involve no item use (SSH: locked, unknown
// key, SHA-1, bad session-bind; control requests while locked). Such
// events are written unkeyed (no vault Save, so a same-user process cannot
// force vault rewrites) and are bounded (B-05):
//   - at most one entry per bucket (executable, reason) per refusalWindow;
//     the requester-chosen item name or key fingerprint is not part of the
//     bucket (varying it would multiply the entries), only counted;
//   - at most refusalExeMax entries per executable, then refusalGlobalMax
//     in all, per window, so one noisy requester cannot use up the budget
//     of the others.
//
// Nothing goes unrecorded in aggregate: the first time a cap is hit in a
// window one "refusals-suppressed" entry says so (keyed while unlocked),
// and every bucket's suppressed count (with the number of distinct items
// or keys refused) is written as an entry at the end of the window, on
// lock and on shutdown (flushRefusals).
//
// The state is bounded too: at most refusalGlobalMax buckets per window;
// refusals of further (executable, reason) pairs share one overflow
// bucket, flushed as one summary entry (total suppressed, distinct
// requesters). Subjects and overflow requesters are counted as truncated
// SHA-256 hashes (8 bytes), never stored as the requester-chosen text.
const (
	refusalWindow    = time.Minute
	refusalExeMax    = 10
	refusalGlobalMax = 60  // entries written, and buckets kept, per window
	refusalDistinct  = 256 // distinct subjects (requesters) counted per bucket
)

// refusalOverflow is the bucket shared by the requesters beyond the bucket cap.
var refusalOverflow = refusalKey{"*", "*"}

type subjectHash [8]byte

func hashSubject(s string) subjectHash {
	sum := sha256.Sum256([]byte(s))
	return subjectHash(sum[:8])
}

// decisionSuppressed is the Decision of the entries recording suppressed
// refusals.
const decisionSuppressed = "refusals-suppressed"

type refusalKey struct{ exe, reason string }

type refusal struct {
	until      time.Time
	suppressed int
	subjects   map[subjectHash]struct{} // distinct items/fingerprints suppressed (at most refusalDistinct)
	more       bool                     // more distinct subjects than counted
	exes       map[subjectHash]struct{} // overflow bucket: distinct requesters suppressed
	moreExes   bool
}

// refusalState is the limiter's state (s.mu).
type refusalState struct {
	buckets  map[refusalKey]*refusal
	start    time.Time      // start of the current window
	n        int            // entries written in the window
	perExe   map[string]int // entries written per executable in the window
	noticed  bool           // the cap notice was written in the window
	timer    *time.Timer    // flushes at the end of a window with suppressions
	timerGen uint64         // bumped for every timer scheduled; a callback with an older one is stale
}

func (s *Server) refusalNow() time.Time {
	if s.refusalClock != nil {
		return s.refusalClock()
	}
	return time.Now().Round(0)
}

// SSHRefused records a refused SSH sign request (see refusalWindow). itemID
// is the item the request matched, "" when none did; the entry then carries
// the item's name and id, the attempted Field and Action.
func (s *Server) SSHRefused(r policy.Requester, itemID, fingerprint, reason string) {
	s.lockMu()
	defer s.mu.Unlock()
	write, suppressed := s.limitRefusal(refusalKey{displayExe(r), reason}, fingerprint)
	if !write {
		return
	}
	e := event(audit.KindDenied, &r)
	e.Decision, e.Method, e.Key = reason, audit.KindSSHSign, fingerprint
	e.Field, e.Action = vault.FieldPrivateKey, audit.ActionSSHSign
	if itemID != "" {
		e.ItemID = itemID
		if s.v != nil {
			if it, err := s.v.Get(itemID); err == nil {
				e.Item = it.Name
			}
		}
	}
	if suppressed > 0 {
		e.Method = fmt.Sprintf("%s (+%d similar suppressed)", audit.KindSSHSign, suppressed)
	}
	s.appendRefusal(e)
}

// appendRefusal writes a refusal entry unkeyed (the next keyed entry
// covers it); s.mu held.
func (s *Server) appendRefusal(e audit.Event) {
	if s.log == nil || s.v == nil {
		s.appendLocked(e)
		return
	}
	if err := s.log.AppendLocked(e); err != nil {
		auditDropped(e, err)
	}
}

// limitRefusal applies the refusal rate limit to bucket k with s.mu held;
// subject is the refused item name or key fingerprint (counted, not
// keyed). write is false if the event is to be dropped (counted), else
// suppressed is how many were dropped in that bucket since its last entry.
func (s *Server) limitRefusal(k refusalKey, subject string) (write bool, suppressed int) {
	rs := &s.refusals
	now := s.refusalNow()
	if rs.buckets == nil {
		rs.buckets, rs.perExe = map[refusalKey]*refusal{}, map[string]int{}
	}
	if now.Sub(rs.start) >= refusalWindow || now.Before(rs.start) {
		s.flushRefusals() // the previous window's suppressed counts
		rs.start = now
	}
	exe := k.exe
	if _, ok := rs.buckets[k]; !ok && len(rs.buckets) >= refusalGlobalMax {
		k = refusalOverflow
	}
	rf := rs.buckets[k]
	if rf == nil {
		rf = &refusal{}
		rs.buckets[k] = rf
	}
	if k == refusalOverflow {
		countDistinct(&rf.exes, &rf.moreExes, exe)
	}
	if now.Before(rf.until) {
		s.suppressRefusal(rf, subject, "")
		return false, 0
	}
	if rs.perExe[k.exe] >= refusalExeMax || rs.n >= refusalGlobalMax {
		s.suppressRefusal(rf, subject, k.exe)
		return false, 0
	}
	rs.n++
	rs.perExe[k.exe]++
	suppressed = rf.suppressed
	rf.until, rf.suppressed, rf.subjects, rf.more = now.Add(refusalWindow), 0, nil, false
	return true, suppressed
}

// suppressRefusal counts a dropped refusal in rf. capExe is set when a
// per-executable or global cap (not the bucket's own window) dropped it:
// the first such drop in a window writes one notice entry. A flush is
// scheduled for the end of the window.
func (s *Server) suppressRefusal(rf *refusal, subject, capExe string) {
	rs := &s.refusals
	rf.suppressed++
	countDistinct(&rf.subjects, &rf.more, subject)
	if capExe != "" && !rs.noticed {
		rs.noticed = true
		log.Printf("coffer agent: refusal rate limit reached (%s); further refusals this window are recorded in aggregate", capExe)
		e := audit.Event{Kind: audit.KindDenied, Requester: capExe, Decision: decisionSuppressed,
			Method: "refusal rate limit reached; further refusals in this window are recorded in aggregate at its end"}
		s.auditBestEffort(e) // keyed while unlocked
	}
	if rs.timer == nil && !s.stopping {
		left := refusalWindow - s.refusalNow().Sub(rs.start)
		rs.timerGen++
		gen := rs.timerGen
		rs.timer = time.AfterFunc(max(left, 0), func() {
			s.lockMu()
			defer s.mu.Unlock()
			if s.refusals.timerGen != gen || s.refusals.timer == nil {
				// Stale (V-AB-04): it fired while a flush already ended
				// its window (Stop came too late); a later window may
				// have its own timer now.
				return
			}
			s.refusals.timer = nil
			s.flushRefusals()
		})
	}
}

// countDistinct adds the hash of v to *set (at most refusalDistinct
// entries; *more records any beyond).
func countDistinct(set *map[subjectHash]struct{}, more *bool, v string) {
	h := hashSubject(v)
	if _, ok := (*set)[h]; ok {
		return
	}
	if len(*set) >= refusalDistinct {
		*more = true
		return
	}
	if *set == nil {
		*set = map[subjectHash]struct{}{}
	}
	(*set)[h] = struct{}{}
}

func distinctText(n int, more bool) string {
	if more {
		return fmt.Sprintf("over %d", n)
	}
	return fmt.Sprint(n)
}

// flushRefusals writes one entry per bucket with suppressed refusals (its
// requester, reason, count and distinct items/keys) and starts a new
// window; s.mu held. Called at the end of a window, on lock and on
// shutdown.
func (s *Server) flushRefusals() {
	for _, e := range s.takeRefusalSummaries() {
		s.appendRefusal(e)
	}
}

// takeRefusalSummaries returns flushRefusals' entries without writing
// them, and starts a new window (lockLocked seals them with its entry).
// s.mu held.
func (s *Server) takeRefusalSummaries() []audit.Event {
	var out []audit.Event
	rs := &s.refusals
	if rs.timer != nil {
		rs.timer.Stop()
		rs.timer = nil
	}
	keys := make([]refusalKey, 0, len(rs.buckets))
	for k, rf := range rs.buckets {
		if rf.suppressed > 0 {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b refusalKey) int { return strings.Compare(a.exe+"\x00"+a.reason, b.exe+"\x00"+b.reason) })
	for _, k := range keys {
		rf := rs.buckets[k]
		e := audit.Event{Kind: audit.KindDenied, Requester: k.exe, Decision: decisionSuppressed,
			Method: fmt.Sprintf("%s: %d refusals not recorded individually (%s distinct items/keys)", k.reason, rf.suppressed,
				distinctText(len(rf.subjects), rf.more))}
		if k == refusalOverflow {
			e.Requester = "(other requesters)"
			e.Method = fmt.Sprintf("%d refusals of %s other requesters not recorded individually (%s distinct items/keys)",
				rf.suppressed, distinctText(len(rf.exes), rf.moreExes), distinctText(len(rf.subjects), rf.more))
		}
		out = append(out, e)
	}
	// A new window starts with no buckets: at most refusalGlobalMax + 1
	// per window, so the state and the flush stay bounded.
	rs.buckets = map[refusalKey]*refusal{}
	rs.start, rs.n, rs.perExe, rs.noticed = s.refusalNow(), 0, map[string]int{}, false
	return out
}

// lockedRefusal records (rate-limited, unkeyed) a control request refused
// because the vault is locked; s.mu held.
func (s *Server) lockedRefusal(e audit.Event) {
	write, suppressed := s.limitRefusal(refusalKey{e.Requester, "locked " + e.Method}, e.Item)
	if !write {
		return
	}
	if suppressed > 0 {
		e.Method = fmt.Sprintf("%s (+%d similar suppressed)", e.Method, suppressed)
	}
	s.appendLocked(e)
}

var _ sshagent.Backend = (*Server)(nil)
