package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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
//
// A pump goroutine is the only reader of c (as for SSH connections): when
// the client goes away it cancels the connection's context, which aborts a
// presence prompt in flight, so nothing is revealed (and recorded as
// allowed) for a client that is gone (B-10). The pump's chunks are wiped
// as they are consumed (they may carry secrets).
func (s *Server) serveConn(parent context.Context, c net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer c.Close()
	defer s.untrack(c)

	pid, exe, err := ipc.Peer(c)
	if err != nil {
		writeResponse(c, Response{Err: "agent: cannot identify client process"})
		return
	}
	// exe stays "" when the OS cannot tell us: Use then refuses grace.
	cs := &connState{r: policy.Requester{PID: pid, Exe: exe, Chain: ipc.ParentChain(pid, 4)}}
	defer s.detachApp(cs)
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
					clear(buf)
					return
				}
			} else {
				clear(buf)
			}
			if err != nil {
				return
			}
		}
	}()
	pr := &pumpReader{chanReader{in: in}}
	defer pr.drain()
	lr := newLineReader(pr)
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
			resp = s.handle(ctx, cs, &q)
		}
		secmem.Wipe(q.Secret)
		if responseSize(resp) > maxResponse {
			secmem.Wipe(resp.Secret)
			resp = Response{Err: "agent: the answer is too large to send (over 16 MiB)"}
		}
		wd = s.watchdog(c)
		err = writeResponse(c, resp)
		wd.Stop()
		secmem.Wipe(resp.Secret)
		if s.afterResponse != nil {
			s.afterResponse(resp)
		}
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

// pumpReader is an io.Reader over the pump's chunks (wiped as consumed).
type pumpReader struct{ chanReader }

func (p *pumpReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if len(p.rest) == 0 {
		c, ok := <-p.in
		if !ok {
			return 0, io.EOF
		}
		p.rest = c
	}
	n := copy(b, p.rest)
	clear(p.rest[:n])
	p.rest = p.rest[n:]
	return n, nil
}

// drain wipes what the pump delivered but nobody read (call once the
// connection is closed, so the pump ends).
func (p *pumpReader) drain() {
	clear(p.rest)
	go func() {
		for c := range p.in {
			clear(c)
		}
	}()
}

// responseSize is an upper estimate of resp's encoded line length.
func responseSize(resp Response) int {
	return len(resp.Data) + 6*len(resp.Err) + (len(resp.Secret)+2)/3*4 + 64
}
