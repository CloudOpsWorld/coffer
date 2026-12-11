package agent

import (
	"context"
	"errors"
	"fmt"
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

// listenSSH opens the SSH agent endpoint, if configured. On Windows the
// well-known pipe \\.\pipe\openssh-ssh-agent is usually held by the
// built-in OpenSSH Authentication Agent service; ipc.Listen refuses any
// existing pipe of that name (FILE_FLAG_FIRST_PIPE_INSTANCE), and we say why.
func (s *Server) listenSSH() (net.Listener, error) {
	if s.SSHListener != nil {
		return s.SSHListener, nil
	}
	if s.SSHSocket == "" {
		return nil, nil
	}
	l, err := ipc.Listen(s.SSHSocket)
	if errors.Is(err, ipc.ErrInUse) {
		if runtime.GOOS == "windows" {
			return nil, fmt.Errorf("agent: SSH agent pipe %s is held by another SSH agent, usually the Windows "+
				"\"OpenSSH Authentication Agent\" service (ssh-agent); to let coffer serve SSH keys, run in an "+
				"elevated PowerShell: Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled (%w)", s.SSHSocket, err)
		}
		return nil, fmt.Errorf("agent: SSH agent socket %s is in use by another agent: %w", s.SSHSocket, err)
	}
	if err != nil {
		return nil, fmt.Errorf("agent: SSH agent endpoint: %w", err)
	}
	return l, nil
}

// serveSSH accepts SSH agent connections until l is closed. Connections
// count towards MaxConns and are closed on shutdown like control ones.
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
		if !s.track(ctx, c) {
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
// and serves the agent protocol, one agent per connection bound to that
// requester.
func (s *Server) serveSSHConn(ctx context.Context, c net.Conn) {
	defer func() {
		s.connMu.Lock()
		delete(s.conns, c)
		s.connMu.Unlock()
	}()
	defer c.Close()
	pid, exe, err := ipc.Peer(c)
	if err != nil {
		return
	}
	r := policy.Requester{PID: pid, Exe: exe, Chain: ipc.ParentChain(pid, 4)}
	xagent.ServeAgent(sshagent.New(ctx, s, r), &watchedConn{Conn: c, s: s})
}

// watchedConn arms the connection watchdog around each Read and Write, so
// an idle or non-reading client is dropped after ConnTimeout, but a request
// being handled (between reading it and writing the answer, e.g. during a
// presence prompt) is never cut off. ssh reconnects per authentication.
type watchedConn struct {
	net.Conn
	s *Server
}

func (c *watchedConn) Read(b []byte) (int, error) {
	wd := c.s.watchdog(c.Conn)
	defer wd.Stop()
	return c.Conn.Read(b)
}

func (c *watchedConn) Write(b []byte) (int, error) {
	wd := c.s.watchdog(c.Conn)
	defer wd.Stop()
	return c.Conn.Write(b)
}

// SSHKeys returns the metadata of the vault's ssh-key items, or ErrLocked.
// Listing public keys needs no presence and is not audited; it does not
// count as activity for the idle re-lock.
func (s *Server) SSHKeys(_ policy.Requester) ([]vault.Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil {
		return nil, ErrLocked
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
// ssh-sign with the key fingerprint recorded.
func (s *Server) UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester) (vault.Item, []byte, error) {
	return s.use(ctx, id, r, audit.KindSSHSign, fingerprint)
}

var _ sshagent.Backend = (*Server)(nil)
