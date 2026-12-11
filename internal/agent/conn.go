package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"coffer/internal/ipc"
	"coffer/internal/policy"
	"coffer/internal/secmem"
)

// track registers c unless the server is shutting down or already serves
// MaxConns control (or SSHMaxConns SSH agent) connections.
func (s *Server) track(ctx context.Context, c net.Conn, ssh bool) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if ssh && s.sshN >= s.SSHMaxConns || !ssh && len(s.conns)-s.sshN >= s.MaxConns {
		return false
	}
	s.conns[c] = ssh
	if ssh {
		s.sshN++
	}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if ssh, ok := s.conns[c]; ok {
		delete(s.conns, c)
		if ssh {
			s.sshN--
		}
	}
}

// watchdog closes c unless stopped within ConnTimeout. It bounds both the
// wait for a request line (slowloris, idle clients) and a response write
// to a client that does not read; it is not armed while a request is being
// handled (presence prompts may take long).
func (s *Server) watchdog(c net.Conn) *time.Timer {
	return time.AfterFunc(s.ConnTimeout, func() { c.Close() })
}

// serveConn identifies the peer once from the OS (never from the request;
// other users are rejected by ipc.Peer on Unix and by the DACL on Windows)
// and then answers requests line by line.
func (s *Server) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	defer s.untrack(c)

	pid, exe, err := ipc.Peer(c)
	if err != nil {
		writeResponse(c, Response{Err: "agent: cannot identify client process"})
		return
	}
	// exe stays "" when the OS cannot tell us: Use then refuses grace.
	r := policy.Requester{PID: pid, Exe: exe, Chain: ipc.ParentChain(pid, 4)}
	lr := newLineReader(c)
	defer lr.wipe()
	for {
		wd := s.watchdog(c)
		line, err := lr.readLine()
		wd.Stop()
		if err != nil {
			if errors.Is(err, ErrBadRequest) { // oversized line: answer, then drop
				wd = s.watchdog(c)
				writeResponse(c, Response{Err: ErrBadRequest.Error()})
				wd.Stop()
			}
			return
		}
		var q Request
		err = json.Unmarshal(line, &q)
		secmem.Wipe(line)
		var resp Response
		if err != nil {
			resp = Response{Err: ErrBadRequest.Error()}
		} else {
			resp = s.handle(ctx, r, &q)
		}
		secmem.Wipe(q.Secret)
		wd = s.watchdog(c)
		err = writeResponse(c, resp)
		wd.Stop()
		secmem.Wipe(resp.Secret)
		if q.Op == "shutdown" && resp.OK {
			// After the answer (written or not: a client that went away
			// must not leave the agent stopping but still running).
			s.stop()
			return
		}
		if err != nil {
			return
		}
	}
}
