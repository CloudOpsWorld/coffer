package ipc

import (
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkOnlyCurrentUser(t *testing.T, l net.Listener, _ string) {
	t.Helper()
	pl := l.(*pipeListener)
	pl.mu.Lock()
	h := pl.h
	pl.mu.Unlock()
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo: %v", err)
	}
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.Equals(me) {
		t.Fatalf("owner = %v (%v), want %v", owner, err, me)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v (nil=%v)", err, dacl == nil)
	}
	if dacl.AceCount != 1 {
		t.Fatalf("DACL has %d ACEs, want exactly 1 (sd=%s)", dacl.AceCount, sd)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatalf("GetAce: %v", err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		t.Fatalf("ACE type %d, want allow", ace.Header.AceType)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !sid.Equals(me) {
		t.Fatalf("ACE SID %v, want current user %v", sid, me)
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL not protected from inheritance (control %#x, %v)", ctl, err)
	}
}

func TestOnlyMeRejectsForeignOwnerOrDACL(t *testing.T) {
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, sddl := range []string{
		"O:SYD:P(A;;GA;;;SY)",                                               // owned by SYSTEM (a squatter)
		"O:" + me.String() + "D:P(A;;GA;;;WD)",                              // ours, but world-accessible
		"O:" + me.String() + "D:P(A;;GA;;;" + me.String() + ")(A;;GA;;;WD)", // extra ACE
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		if onlyMe(sd, true) == nil {
			t.Fatalf("onlyMe accepted %s", sddl)
		}
	}
	sd, _ := windows.SecurityDescriptorFromString("O:" + me.String() + "D:P(A;;GA;;;" + me.String() + ")")
	if err := onlyMe(sd, true); err != nil {
		t.Fatalf("onlyMe rejected our own descriptor: %v", err)
	}
}

func TestServerPID(t *testing.T) {
	name := "coffer-test-serverpid-" + strconv.Itoa(os.Getpid())
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			if _, err := ServerPID(c); err != ErrPeerUnknown {
				t.Errorf("ServerPID on a server conn: %v, want ErrPeerUnknown", err)
			}
			c.Close()
		}
	}()
	c, err := Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pid, err := ServerPID(c)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("ServerPID = %d, %v; want %d", pid, err, os.Getpid())
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := ServerPID(a); err != ErrPeerUnknown {
		t.Fatalf("ServerPID(net.Pipe) = %v", err)
	}
}

// TestClientGoneBeforeAcceptIsServed: a client that connects, writes and
// closes before the server's Accept (ConnectNamedPipe then reports
// ERROR_NO_DATA) is still handed over, with its request readable and its
// pid known (it used to be dropped: the agent's flaky
// TestShutdownStopsEvenIfClientGone).
// A client that wrote and left before Accept is dropped (it can no longer
// be identified safely), and the listener goes on to the next client
// instead of hanging.
func TestClientGoneBeforeAcceptIsDropped(t *testing.T) {
	name := testName(t)
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("request\n")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	next := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		c2, err := Dial(name)
		if err == nil {
			_, err = c2.Write([]byte("second\n"))
			defer c2.Close()
			time.Sleep(2 * time.Second) // stay until the server has read
		}
		next <- err
	}()
	s, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer s.Close()
	if pid, _, err := Peer(s); err != nil || pid != os.Getpid() {
		t.Fatalf("Peer = %d, %v; want %d", pid, err, os.Getpid())
	}
	b := make([]byte, 7)
	if _, err := io.ReadFull(s, b); err != nil || string(b) != "second\n" {
		t.Fatalf("read %q, %v; want the second client's request", b, err)
	}
	if err := <-next; err != nil {
		t.Fatal(err)
	}
}

// B-15: the owner of an existing pipe is reported, and classified as
// foreign unless it is the current user, LocalSystem or Administrators.
func TestEndpointOwner(t *testing.T) {
	name := "coffer-owner-test-" + strconv.Itoa(os.Getpid())
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	me, _ := currentUserSID()
	owner, foreign, err := EndpointOwner(name)
	if err != nil || foreign || owner != me.String() {
		t.Fatalf("own pipe: %q %v %v", owner, foreign, err)
	}
	for sid, want := range map[string]bool{
		me.String():           false,
		"S-1-5-18":            false, // LocalSystem (the OpenSSH service)
		"S-1-5-32-544":        false, // Administrators (a service's default owner)
		"S-1-5-21-1-2-3-1001": true,
		"S-1-5-21-9-9-9-500":  true,
	} {
		if got := foreignOwner(sid, me.String()); got != want {
			t.Errorf("foreignOwner(%s) = %v, want %v", sid, got, want)
		}
	}
}
