//go:build swtpm && linux

package tpm2

// swtpm test harness (build tag swtpm, Linux only; never in a release
// build). It is a non-test file so that other packages' swtpm tests
// (internal/hw/linuxhw, Task 6) can start a simulator too.
//
// Framing: swtpm's --server data channel carries raw TPM 2.0 commands and
// responses, not the Microsoft simulator (mssim) framing. Sources:
//   - swtpm(8) (man/man8/swtpm.pod): --server type=unixio,path=... "Expect
//     UnixIO connections on the given path"; the TCG "TPM2_SEND_COMMAND"
//     header (4-byte command, 1-byte locality, 4-byte length) is an
//     optional feature ("may be prefixed", --print-capabilities feature
//     tpm-send-command-header).
//   - src/swtpm/tpmlib.c tpmlib_handle_tcg_tpm2_cmd_header: a buffer whose
//     tag is TPM2_ST_NO_SESSIONS/TPM2_ST_SESSIONS is a plain command (no
//     header detected).
//   - src/swtpm/mainloop.c mainLoop: the response prefix and trailer iovecs
//     have length 0 unless a header was detected, so a raw command gets a
//     raw response.
// The socket is a byte stream, so Send reads the 10-byte header and then
// exactly the size it announces (bounded by maxResponse).
//
// R16: the only dial here is net.Dial("unix", <path in a private temp
// dir>); nonet_test.go allows it only in swtpm-tagged internal/tpm2 files.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Swtpm is a running swtpm process with its state directory.
type Swtpm struct {
	tb    testing.TB
	dir   string
	sock  string
	extra []string
	cmd   *exec.Cmd
	conns []*swtpmConn
}

// StartSwtpm starts `swtpm socket --tpm2` with fresh state in a private
// temporary directory and stops it in tb.Cleanup. It skips the test (with
// the reason) when the swtpm binary is not installed. extraArgs are
// appended to the swtpm command line.
func StartSwtpm(tb testing.TB, extraArgs ...string) *Swtpm {
	tb.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		tb.Skipf("swtpm not installed (%v); install: sudo apt-get install -y swtpm swtpm-tools tpm2-tools", err)
	}
	// os.MkdirTemp, not tb.TempDir: a Unix socket path must fit sun_path
	// (108 bytes) and test temp dirs embed the (long) test name.
	dir, err := os.MkdirTemp("", "swtpm")
	if err != nil {
		tb.Fatal(err)
	}
	s := &Swtpm{tb: tb, dir: dir, sock: filepath.Join(dir, "s"), extra: extraArgs}
	tb.Cleanup(func() {
		s.Stop()
		_ = os.RemoveAll(dir)
	})
	if err := s.start(); err != nil {
		tb.Fatal(err)
	}
	return s
}

// Dir is the swtpm state directory.
func (s *Swtpm) Dir() string { return s.dir }

// Socket is the path of the swtpm data socket (for a coffer binary run with
// COFFER_TEST_TPM_SOCKET, e2e). Close every *TPM of this Swtpm before
// another process uses it: swtpm serves one connection at a time.
func (s *Swtpm) Socket() string { return s.sock }

func (s *Swtpm) start() error {
	state := filepath.Join(s.dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.sock)
	_ = os.Remove(filepath.Join(s.dir, "c"))
	args := append([]string{"socket", "--tpm2",
		"--tpmstate", "dir=" + state,
		"--server", "type=unixio,path=" + s.sock,
		"--ctrl", "type=unixio,path=" + filepath.Join(s.dir, "c"),
		"--flags", "not-need-init,startup-clear",
	}, s.extra...)
	cmd := exec.Command("swtpm", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start swtpm: %w", err)
	}
	s.cmd = cmd
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(s.sock); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			s.Stop()
			return errors.New("swtpm did not create its socket within 10s")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Stop terminates swtpm (state is kept on disk) and closes open
// connections. Safe to call twice.
func (s *Swtpm) Stop() {
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
	if s.cmd == nil {
		return
	}
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = s.cmd.Process.Kill()
		<-done
	}
	s.cmd = nil
}

// Restart stops swtpm and starts it again on the same state, or on wiped
// state (as if the TPM were cleared and its seeds changed) when wipe is
// true. Earlier transports and TPMs become unusable.
func (s *Swtpm) Restart(wipe bool) {
	s.tb.Helper()
	s.Stop()
	if wipe {
		if err := os.RemoveAll(filepath.Join(s.dir, "state")); err != nil {
			s.tb.Fatal(err)
		}
	}
	if err := s.start(); err != nil {
		s.tb.Fatal(err)
	}
}

// Open dials the swtpm data socket. swtpm serves one data connection at a
// time (a second one waits until the first closes), so share a single
// transport / *TPM per Swtpm.
func (s *Swtpm) Open() (Transport, error) {
	var lastErr error
	for i := 0; i < 50; i++ {
		c, err := net.Dial("unix", s.sock)
		if err == nil {
			sc := &swtpmConn{c: c}
			s.conns = append(s.conns, sc)
			return sc, nil
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	return nil, fmt.Errorf("dial swtpm: %w", lastErr)
}

// TPM opens a connection and wraps it; it fails the test on error. Call it
// once per Swtpm (and again after Restart) and share the result: see Open.
func (s *Swtpm) TPM() *TPM {
	s.tb.Helper()
	tr, err := s.Open()
	if err != nil {
		s.tb.Fatal(err)
	}
	return New(tr)
}

type swtpmConn struct{ c net.Conn }

func (c *swtpmConn) Send(cmd []byte) ([]byte, error) {
	_ = c.c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.c.Write(cmd); err != nil {
		return nil, err
	}
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(c.c, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size < 10 || size > maxResponse {
		return nil, fmt.Errorf("swtpm: response size %d out of range", size)
	}
	out := make([]byte, size)
	copy(out, hdr)
	if _, err := io.ReadFull(c.c, out[10:]); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *swtpmConn) Close() error { return c.c.Close() }

// DefineNVSpaceForTest defines an NV index with an arbitrary public area and
// an empty index authValue, so swtpm tests (here and in other packages) can
// plant a foreign index at a handle. swtpm builds only.
func (t *TPM) DefineNVSpaceForTest(pub NVPublic, ownerAuth []byte) error {
	return t.nvDefineSpace(pub, ownerAuth)
}

// ccDictionaryAttackParameters is TPM_CC_DictionaryAttackParameters (Part
// 2 Table 12). Defined only in this swtpm-tagged file: production code
// never changes DA parameters.
const ccDictionaryAttackParameters = 0x0000013A

// SetDAParametersForTest sends TPM2_DictionaryAttackParameters on the
// lockout hierarchy (empty lockoutAuth, as on fresh swtpm state): maxTries
// failures lock DA-protected objects out, one failure is forgotten every
// recovery seconds, and lockoutAuth may be retried after lockoutRecovery
// seconds. swtpm builds only: never send this to a real TPM.
func (t *TPM) SetDAParametersForTest(maxTries, recovery, lockoutRecovery uint32) error {
	var p buf
	p.u32(maxTries)
	p.u32(recovery)
	p.u32(lockoutRecovery)
	_, _, err := t.run(cmdSpec{
		cc: ccDictionaryAttackParameters, handles: []Handle{RHLockout},
		sessions: []Session{PasswordSession(nil)}, params: p,
	})
	return err
}
