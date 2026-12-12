package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/ipc"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

// Client is a connection to the agent. Safe for concurrent use (calls are
// serialised on the connection).
type Client struct {
	mu   sync.Mutex
	conn net.Conn
	lr   *lineReader
}

// Dial connects to the agent at the ipc endpoint name.
func Dial(name string) (*Client, error) {
	c, err := ipc.Dial(name)
	if err != nil {
		return nil, err
	}
	return &Client{conn: c, lr: newLineReaderMax(c, maxResponse)}, nil
}

// Close closes the connection.
func (c *Client) Close() error {
	err := c.conn.Close()
	c.mu.Lock()
	c.lr.wipe()
	c.mu.Unlock()
	return err
}

// Call sends one raw request and returns the raw response. A transport
// failure is an error; an agent-side refusal is Response.Err. The caller
// owns (and must wipe) req.Secret and the returned Response.Secret.
func (c *Client) Call(req Request) (Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	grantForeground(c.conn) // a request may raise a Windows Hello prompt in the agent
	if err := writeRequest(c.conn, req); err != nil {
		return Response{}, err
	}
	line, err := c.lr.readLine()
	if err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.Unmarshal(line, &resp)
	secmem.Wipe(line)
	if err != nil {
		return Response{}, fmt.Errorf("agent: bad response: %w", err)
	}
	return resp, nil
}

func remoteErr(msg string) error {
	for _, e := range codes {
		if msg == e.Error() {
			return e
		}
	}
	for _, e := range detailCodes {
		if detail, ok := strings.CutPrefix(msg, e.Error()+": "); ok {
			return fmt.Errorf("%w: %s", e, detail)
		}
	}
	return errors.New("agent: " + msg)
}

// do runs a request; out (if non-nil) receives Data. Any returned secret is
// handed back to the caller.
func (c *Client) do(op string, args map[string]string, secret []byte, out any) ([]byte, error) {
	resp, err := c.Call(Request{Op: op, Args: args, Secret: secret})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		secmem.Wipe(resp.Secret)
		return nil, remoteErr(resp.Err)
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			secmem.Wipe(resp.Secret)
			return nil, fmt.Errorf("agent: bad response data: %w", err)
		}
	}
	return resp.Secret, nil
}

func name(n string) map[string]string { return map[string]string{"name": n} }

func (c *Client) Status() (st Status, err error) {
	_, err = c.do("status", nil, nil, &st)
	return
}

// Unlock unlocks the vault. The caller keeps (and wipes) pass.
func (c *Client) Unlock(pass []byte) (info UnlockInfo, err error) {
	_, err = c.do("unlock", nil, pass, &info)
	return
}

func (c *Client) Lock() error { _, err := c.do("lock", nil, nil, nil); return err }

// Shutdown locks the vault and stops the agent.
func (c *Client) Shutdown() error { _, err := c.do("shutdown", nil, nil, nil); return err }

func (c *Client) List() (items []ItemMeta, err error) {
	_, err = c.do("list", nil, nil, &items)
	return
}

func (c *Client) Show(nameOrID string) (m ItemMeta, err error) {
	_, err = c.do("show", name(nameOrID), nil, &m)
	return
}

// Get returns the item's secret; the caller must wipe it.
func (c *Client) Get(nameOrID string) ([]byte, error) {
	return c.do("get", name(nameOrID), nil, nil)
}

// Put creates or updates an item (see PutArgs). The caller keeps secret.
func (c *Client) Put(p PutArgs, secret []byte) (m ItemMeta, err error) {
	_, err = c.do("put", p.args(), secret, &m)
	return
}

func (c *Client) Delete(nameOrID string) error {
	_, err := c.do("delete", name(nameOrID), nil, nil)
	return err
}

// Backup makes the agent write a signed backup to out (a path on this
// machine; made absolute here, since the agent's working directory differs).
func (c *Client) Backup(out string) error {
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	_, err = c.do("backup", map[string]string{"out": abs}, nil, nil)
	return err
}

func (c *Client) AuditVerify() (rep audit.Report, err error) {
	_, err = c.do("audit-verify", nil, nil, &rep)
	return
}

// AuditShow returns the newest n audit log entries (n <= 0: the agent's
// default), oldest first. The log is not verified (see AuditVerify).
func (c *Client) AuditShow(n int) (evs []audit.Event, err error) {
	var args map[string]string
	if n > 0 {
		args = map[string]string{"last": strconv.Itoa(n)}
	}
	_, err = c.do("audit-show", args, nil, &evs)
	return
}

// Passwd changes the vault passphrase from current (checked by the
// agent) to newPass. The caller keeps both.
func (c *Client) Passwd(current, newPass []byte) error {
	if len(current) > 0xFFFF {
		return errors.New("agent: passphrase too long")
	}
	sec := encodePair(current, newPass)
	defer secmem.Wipe(sec)
	_, err := c.do("passwd", nil, sec, nil)
	return err
}

// RotateRecovery replaces the recovery key (current: the vault passphrase,
// checked by the agent; the caller keeps it) and returns the new key
// (display form); the caller must show it once and wipe it.
func (c *Client) RotateRecovery(current []byte) ([]byte, error) {
	return c.do("rotate-recovery", nil, current, nil)
}

func (c *Client) Rekey() error { _, err := c.do("rekey", nil, nil, nil); return err }

// DevicePIN enrolls or changes the presence PIN (Linux with a TPM); pass
// is the current vault passphrase (checked). The caller keeps both.
func (c *Client) DevicePIN(pass, pin []byte) error {
	if len(pass) > 0xFFFF {
		return errors.New("agent: passphrase too long")
	}
	sec := encodePair(pass, pin)
	defer secmem.Wipe(sec)
	_, err := c.do("device-pin", nil, sec, nil)
	return err
}

// DeviceUpgrade moves the vault's device slot to the agent's hardware
// backend; pass is the current passphrase (checked; the caller keeps it).
func (c *Client) DeviceUpgrade(pass []byte) error {
	_, err := c.do("device-upgrade", nil, pass, nil)
	return err
}

// EnrollApprove asks the agent to add a transfer slot for the enrollment
// code (after a presence confirmation showing its fingerprint), save, and
// write the transfer file to out (made absolute here, since the agent's
// working directory differs).
func (c *Client) EnrollApprove(code, out string) (info EnrollInfo, err error) {
	abs, err := filepath.Abs(out)
	if err != nil {
		return info, err
	}
	args := map[string]string{"code": code, "out": abs}
	_, err = c.do("enroll-approve", args, nil, &info)
	return info, err
}

// spawnAgent starts `<this executable> agent --spawned` detached from the caller's
// terminal / console, with its stdout and stderr appended to agent.log in
// store.Dir() (0600), so messages such as dropped audit events are kept.
var spawnAgent = func() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	lf, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("agent: open agent.log: %w", err)
	}
	defer lf.Close() // the child has its own handle
	cmd := exec.Command(exe, "agent", "--spawned")
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = detached()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("agent: start: %w", err)
	}
	return cmd.Process.Release()
}

// errNoSpawn is returned by EnsureRunning instead of starting an agent that
// could never confirm anything.
var errNoSpawn = fmt.Errorf("%w: no agent is running, and one started in the background would have no terminal "+
	"to ask for confirmation on", ErrPresenceUnavailable)

// EnsureRunning connects to the agent at store.SocketPath(), starting it
// detached first if it is not reachable. If the presence backend pr asks on
// the agent's own terminal (hw.NeedsTerminal), a detached agent could never
// confirm a secret use or a change, so none is started: the error matches
// ErrPresenceUnavailable and the user must run `coffer agent` in a terminal.
func EnsureRunning(pr hw.Presence) (*Client, error) {
	n, err := store.SocketPath()
	if err != nil {
		return nil, err
	}
	return ensureRunning(n, spawnAgent, !hw.NeedsTerminal(pr), 10*time.Second)
}

func ensureRunning(n string, spawn func() error, allowSpawn bool, wait time.Duration) (*Client, error) {
	if c, err := Dial(n); err == nil {
		return c, nil
	}
	if !allowSpawn {
		return nil, errNoSpawn
	}
	if err := spawn(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		c, err := Dial(n)
		if err == nil {
			return c, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("agent: not reachable after start: %w", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
