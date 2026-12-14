package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/hw/soft"
	"coffer/internal/ipc/ipctest"
	"coffer/internal/store"
)

// TestSSHDefaults: the production configuration (no Socket, no Listener)
// serves SSH on store.SSHSocketPath() unless NoSSH; a caller-supplied
// control endpoint does not get the global SSH endpoint implicitly.
func TestSSHDefaults(t *testing.T) {
	t.Setenv("COFFER_HOME", ipctest.Dir(t)) // SSHSocketPath is a socket in it: short (sun_path)
	want, err := store.SSHSocketPath()
	if err != nil {
		t.Fatal(err)
	}
	base := func() *Server {
		return &Server{Backend: soft.NewFakeHardware(), Presence: soft.NewPresence(true), Counter: soft.NewCounter(t.TempDir())}
	}

	s := base()
	if err := s.defaults(); err != nil {
		t.Fatal(err)
	}
	if s.SSHSocket != want || s.SSHMaxConns != DefaultSSHMaxConns || s.SSHRequestTimeout != DefaultSSHRequestTimeout {
		t.Fatalf("production defaults: SSHSocket=%q (want %q) SSHMaxConns=%d SSHRequestTimeout=%v", s.SSHSocket, want, s.SSHMaxConns, s.SSHRequestTimeout)
	}

	s = base()
	s.NoSSH = true
	if err := s.defaults(); err != nil {
		t.Fatal(err)
	}
	if l, err := s.listenSSH(); s.SSHSocket != "" || l != nil || err != nil {
		t.Fatalf("NoSSH: SSHSocket=%q listener=%v err=%v", s.SSHSocket, l, err)
	}

	s = base()
	s.Socket = "custom"
	if err := s.defaults(); err != nil {
		t.Fatal(err)
	}
	if s.SSHSocket != "" {
		t.Fatalf("custom control socket got SSHSocket=%q", s.SSHSocket)
	}

	s = base()
	s.Listener = &net.UnixListener{}
	if err := s.defaults(); err != nil {
		t.Fatal(err)
	}
	if s.SSHSocket != "" {
		t.Fatalf("custom listener got SSHSocket=%q", s.SSHSocket)
	}
}

// recAgent records which agent methods ServeAgent called.
type recAgent struct {
	xagent.ExtendedAgent
	calls []string
}

func (a *recAgent) Add(xagent.AddedKey) error {
	a.calls = append(a.calls, "Add")
	return errors.New("no")
}
func (a *recAgent) Remove(ssh.PublicKey) error {
	a.calls = append(a.calls, "Remove")
	return errors.New("no")
}
func (a *recAgent) RemoveAll() error             { a.calls = append(a.calls, "RemoveAll"); return errors.New("no") }
func (a *recAgent) Lock([]byte) error            { a.calls = append(a.calls, "Lock"); return errors.New("no") }
func (a *recAgent) Unlock([]byte) error          { a.calls = append(a.calls, "Unlock"); return errors.New("no") }
func (a *recAgent) List() ([]*xagent.Key, error) { a.calls = append(a.calls, "List"); return nil, nil }

// B-11: key-management opcodes (add, constrained add, remove, lock,
// unlock, smartcard) are answered SSH_AGENT_FAILURE without being parsed:
// the agent never sees the private key or passphrase, and the request
// body is wiped.
func TestSSHKeyManagementOpcodesNotParsed(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	addKey := ssh.Marshal(struct {
		Type       string
		Pub        []byte
		Priv       []byte
		Comments   string
		Constraint []byte `ssh:"rest"`
	}{ssh.KeyAlgoED25519, k.Public().(ed25519.PublicKey), k, "c", nil})
	reqs := map[string][]byte{
		"add":         append([]byte{17}, addKey...),
		"add-constr":  append(append([]byte{25}, addKey...), 255),
		"remove":      append([]byte{18}, ssh.Marshal(struct{ B []byte }{[]byte("x")})...),
		"remove-all":  {19},
		"lock":        append([]byte{22}, ssh.Marshal(struct{ P []byte }{[]byte("pw")})...),
		"unlock":      append([]byte{23}, ssh.Marshal(struct{ P []byte }{[]byte("pw")})...),
		"smartcard":   {20, 0, 0, 0, 0},
		"unknown-op":  {99},
		"v1-identity": {1},
	}
	for name, body := range reqs {
		a := &recAgent{}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
		in := make(chan []byte, 1)
		in <- append(hdr[1:4:4], body...)
		close(in)
		reply, ok := (&Server{}).sshRequest(&chanReader{in: in}, hdr, a)
		if !ok || !bytes.Equal(reply, []byte{0, 0, 0, 1, 5}) {
			t.Errorf("%s: reply %v %v, want SSH_AGENT_FAILURE", name, reply, ok)
		}
		if len(a.calls) != 0 {
			t.Errorf("%s: agent methods called: %v", name, a.calls)
		}
	}
	// List still reaches the agent.
	a := &recAgent{}
	in := make(chan []byte, 1)
	in <- []byte{0, 0, 1, 11}
	close(in)
	if _, ok := (&Server{}).sshRequest(&chanReader{in: in}, [4]byte{0}, a); !ok || len(a.calls) != 1 {
		t.Fatalf("list: %v %v", ok, a.calls)
	}
}
