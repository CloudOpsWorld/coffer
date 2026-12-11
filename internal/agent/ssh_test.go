package agent

import (
	"net"
	"testing"

	"coffer/internal/hw/soft"
	"coffer/internal/store"
)

// TestSSHDefaults: the production configuration (no Socket, no Listener)
// serves SSH on store.SSHSocketPath() unless NoSSH; a caller-supplied
// control endpoint does not get the global SSH endpoint implicitly.
func TestSSHDefaults(t *testing.T) {
	t.Setenv("COFFER_HOME", t.TempDir())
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
