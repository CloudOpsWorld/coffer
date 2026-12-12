package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"time"

	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/audit"
	"coffer/internal/ipc"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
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
	s.mu.Lock()
	defer s.mu.Unlock()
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
// to a Graceable binding (at least one valid bind, none forwarded). A
// forwarded connection is always prompted, with "FORWARDED" and the
// destination host key in the prompt; an unbound one is always prompted
// too. The audit Method records the binding after "grace"/"presence".
func (s *Server) UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester, b sshagent.Binding, sign func(secret []byte) (string, error)) error {
	spec := useSpec{keyFP: fingerprint, use: policy.Use{Action: policy.ActionSign, Graceable: b.Graceable()}}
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
		spec.note = "no session-bind"
	}
	_, _, err := s.use(ctx, id, r, audit.KindSSHSign, spec, sign)
	return err
}

// Rate limit for refusals that involve no item use (SSH: locked, unknown
// key, SHA-1, bad session-bind; control requests while locked): such
// events are written unkeyed (no vault Save, so a same-user process cannot
// force vault rewrites), at most one per (executable, reason) per
// refusalWindow, and at most refusalGlobalMax of all of them per window;
// the next one written for a bucket carries the number suppressed
// meanwhile. The requester-chosen item name and key fingerprint are not
// part of the key (B-05: varying them would multiply the entries); the
// entry written records the first one.
const (
	refusalWindow    = time.Minute
	refusalMax       = 1024
	refusalGlobalMax = 60
)

type refusalKey struct{ exe, fp, reason string }

type refusal struct {
	until      time.Time
	suppressed int
}

// SSHRefused records a refused SSH sign request (see refusalWindow).
func (s *Server) SSHRefused(r policy.Requester, fingerprint, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	write, suppressed := s.limitRefusal(refusalKey{r.Exe, "", reason})
	if !write {
		return
	}
	e := event(audit.KindDenied, &r)
	e.Decision, e.Method, e.Key = reason, audit.KindSSHSign, fingerprint
	if suppressed > 0 {
		e.Method = fmt.Sprintf("%s (+%d similar suppressed)", audit.KindSSHSign, suppressed)
	}
	if s.log == nil || s.v == nil {
		s.appendLocked(e)
		return
	}
	if err := s.log.AppendLocked(e); err != nil { // unkeyed; the next keyed entry covers it
		auditDropped(e, err)
	}
}

// limitRefusal applies the refusal rate limit (refusalWindow) to k, with
// s.mu held: write is false if the event is to be dropped (counted), else
// suppressed is how many were dropped since the last one written. Used for
// every unkeyed refusal a same-user process can trigger at will (SSH
// refusals, control requests while locked), so none can grow audit.log
// without bound.
func (s *Server) limitRefusal(k refusalKey) (write bool, suppressed int) {
	now := time.Now()
	if s.refusals == nil {
		s.refusals = map[refusalKey]*refusal{}
	}
	if _, ok := s.refusals[k]; !ok && len(s.refusals) >= refusalMax {
		for kk, v := range s.refusals {
			if !now.Before(v.until) && v.suppressed == 0 {
				delete(s.refusals, kk)
			}
		}
		if len(s.refusals) >= refusalMax {
			k = refusalKey{"*", "*", k.reason} // overflow: one shared bucket per reason
		}
	}
	rf := s.refusals[k]
	if rf == nil {
		rf = &refusal{}
		s.refusals[k] = rf
	}
	if now.Before(rf.until) {
		rf.suppressed++
		return false, 0
	}
	if now.Sub(s.refusalStart) >= refusalWindow || now.Before(s.refusalStart) {
		s.refusalStart, s.refusalN = now, 0
	}
	if s.refusalN >= refusalGlobalMax {
		if s.refusalN == refusalGlobalMax {
			log.Printf("coffer agent: more than %d refusals in %v; further ones are counted, not recorded, until the window ends",
				refusalGlobalMax, refusalWindow)
			s.refusalN++
		}
		rf.suppressed++
		return false, 0
	}
	s.refusalN++
	suppressed = rf.suppressed
	rf.until, rf.suppressed = now.Add(refusalWindow), 0
	return true, suppressed
}

// lockedRefusal records (rate-limited, unkeyed) a control request refused
// because the vault is locked; s.mu held.
func (s *Server) lockedRefusal(e audit.Event) {
	write, suppressed := s.limitRefusal(refusalKey{e.Requester, "", "locked " + e.Method})
	if !write {
		return
	}
	if suppressed > 0 {
		e.Method = fmt.Sprintf("%s (+%d similar suppressed)", e.Method, suppressed)
	}
	s.appendLocked(e)
}

var _ sshagent.Backend = (*Server)(nil)
