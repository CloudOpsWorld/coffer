package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// UIEvents long-polls for the UI events after seq after (blocks up to 25 s).
func (c *Client) UIEvents(after uint64) (r UIEvents, err error) {
	_, err = c.do("ui-events", map[string]string{"after": strconv.FormatUint(after, 10)}, nil, &r)
	return
}

// UICapture records the desktop app's capture-exclusion change in the
// audit log.
func (c *Client) UICapture(excluded bool) error {
	_, err := c.do("ui-capture", map[string]string{"excluded": strconv.FormatBool(excluded)}, nil, nil)
	return err
}

func (c *Client) Lock() error { _, err := c.do("lock", nil, nil, nil); return err }

// Shutdown locks the vault and stops the agent.
func (c *Client) Shutdown() error { _, err := c.do("shutdown", nil, nil, nil); return err }

// List returns the items matching f (the zero ListFilter: all), with no
// secret values and no file bytes.
func (c *Client) List(f ListFilter) (items []ItemMeta, err error) {
	_, err = c.do("list", f.args(), nil, &items)
	return
}

func (c *Client) Show(nameOrID string) (m ItemMeta, err error) {
	_, err = c.do("show", name(nameOrID), nil, &m)
	return
}

// Types returns the item type catalogue.
func (c *Client) Types() (ts []TypeMeta, err error) {
	_, err = c.do("types", nil, nil, &ts)
	return
}

// Get returns the value of the item's Main field (see RevealField); the
// caller must wipe it.
func (c *Client) Get(nameOrID string) ([]byte, error) {
	v, _, err := c.RevealField(nameOrID, "", nil)
	return v, err
}

// RevealField returns the value of one field of an item (field "": the
// type's Main field) and its descriptor; the caller must wipe the value.
// lockPass is the item lock password for a locked field (nil otherwise);
// the caller keeps it.
func (c *Client) RevealField(nameOrID, field string, lockPass []byte) ([]byte, FieldInfo, error) {
	return c.releaseField("reveal-field", nameOrID, field, lockPass, "")
}

// RevealForGit returns the secret git is given for the item (a login's
// password or an api-token's token), prompted and audited as a
// git-credential release; the caller must wipe it. A locked one is refused
// with ErrItemLocked (git cannot carry a lock password), before any prompt.
func (c *Client) RevealForGit(nameOrID string) ([]byte, error) {
	v, _, err := c.releaseField("reveal-field", nameOrID, "", nil, purposeGit)
	return v, err
}

// CopyField is RevealField for a value the caller puts on the clipboard
// (prompted and audited as a copy).
func (c *Client) CopyField(nameOrID, field string, lockPass []byte) ([]byte, FieldInfo, error) {
	return c.releaseField("copy-field", nameOrID, field, lockPass, "")
}

func (c *Client) releaseField(op, nameOrID, field string, lockPass []byte, purpose string) ([]byte, FieldInfo, error) {
	var sec []byte
	if lockPass != nil {
		sec = encodeParts([]Part{{Name: partLock, Value: lockPass}})
		defer secmem.Wipe(sec)
	}
	var info FieldInfo
	args := map[string]string{"name": nameOrID, "field": field}
	if purpose != "" {
		args["purpose"] = purpose
	}
	v, err := c.do(op, args, sec, &info)
	if err != nil {
		return nil, FieldInfo{}, err
	}
	if v == nil {
		v = []byte{}
	}
	return v, info, nil
}

// TOTP returns the current code of a totp field of the item (field "": the
// first one) and how long it is valid; the seed never leaves the agent.
// lockPass is the item lock password when the field is locked (nil
// otherwise; the caller keeps it). The caller must wipe the code.
func (c *Client) TOTP(nameOrID, field string, lockPass []byte) (code []byte, info TOTPInfo, err error) {
	var sec []byte
	if lockPass != nil {
		sec = encodeParts([]Part{{Name: partLock, Value: lockPass}})
		defer secmem.Wipe(sec)
	}
	code, err = c.do("totp", map[string]string{"name": nameOrID, "field": field}, sec, &info)
	if err != nil {
		return nil, TOTPInfo{}, err
	}
	return code, info, nil
}

// Put creates or updates an item (see PutArgs). values maps field names
// to their new values (plain ones too); lockPass is the item lock password
// when the change touches locked fields, newLockPass a new one for an
// item that gets its first locked field (both nil otherwise). The caller
// keeps all of them. Values that cannot travel in one request (over
// maxRequestSecret in all: e.g. two large files) are refused here with
// ErrBadRequest, before anything is sent.
func (c *Client) Put(p PutArgs, values map[string][]byte, lockPass, newLockPass []byte) (m ItemMeta, err error) {
	ps := valueParts(values)
	if lockPass != nil {
		ps = append(ps, Part{Name: partLock, Value: lockPass})
	}
	if newLockPass != nil {
		ps = append(ps, Part{Name: partNewLock, Value: newLockPass})
	}
	var sec []byte
	if ps != nil {
		if err := checkParts(ps); err != nil {
			return m, err
		}
		sec = encodeParts(ps)
		defer secmem.Wipe(sec)
	}
	_, err = c.do("put", p.args(), sec, &m)
	return
}

// ErrPutTooLarge: a put's values cannot travel in one request (e.g. two
// large files). It matches ErrBadRequest too.
var ErrPutTooLarge = fmt.Errorf("%w: the values are more than one request carries", ErrBadRequest)

// CheckPutValues refuses values that Put could not send in one request
// (ErrPutTooLarge), so a caller can refuse before asking for anything else.
// Put checks again with its lock passwords.
func CheckPutValues(values map[string][]byte) error { return checkParts(valueParts(values)) }

func valueParts(values map[string][]byte) []Part {
	var ps []Part
	for _, k := range slices.Sorted(maps.Keys(values)) {
		ps = append(ps, Part{Name: partValuePrefix + k, Value: values[k]})
	}
	return ps
}

// checkParts refuses parts that encodeParts cannot frame or that exceed
// what one request carries.
func checkParts(ps []Part) error {
	n := 2
	for _, pt := range ps {
		if len(pt.Name) > maxPartName {
			return fmt.Errorf("%w: field name too long", ErrBadRequest)
		}
		n += 1 + len(pt.Name) + 4 + len(pt.Value)
	}
	if n > maxRequestSecret || len(ps) > maxParts {
		return fmt.Errorf("%w (%d bytes in all, at most %d); add large files one per put", ErrPutTooLarge, n, maxRequestSecret)
	}
	return nil
}

// SetAppUnlock allows (or stops) one-use unlock of an item's locked SSH
// key or git field through the desktop app; the agent prompts.
func (c *Client) SetAppUnlock(nameOrID string, on bool) error {
	_, err := c.do(opAppUnlock, map[string]string{"name": nameOrID, "on": strconv.FormatBool(on)}, nil, nil)
	return err
}

// UnlockOnce answers a held request (an unlock-request event) with the
// item lock password (the caller keeps and wipes it): the agent prompts,
// checks it and releases the item once to the waiting SSH or git client.
// Only the installed desktop app may answer.
func (c *Client) UnlockOnce(request string, lockPass []byte) error {
	sec := encodeParts([]Part{{Name: partLock, Value: lockPass}})
	defer secmem.Wipe(sec)
	_, err := c.do(opUnlockOnce, map[string]string{"request": request}, sec, nil)
	return err
}

// UnlockCancel refuses a held request at once.
func (c *Client) UnlockCancel(request string) error {
	_, err := c.do(opUnlockCancel, map[string]string{"request": request}, nil, nil)
	return err
}

// ItemLockSet locks the named fields of an item under a new item lock
// password (the caller keeps and wipes newPass). There is no recovery: a
// forgotten lock password loses the locked fields.
func (c *Client) ItemLockSet(nameOrID string, fields []string, newPass []byte) error {
	return c.lockOp(opLockSet, map[string]string{"name": nameOrID, "fields": strings.Join(fields, ",")}, nil, newPass)
}

// ItemLockChange changes an item's lock password (the caller keeps and
// wipes both).
func (c *Client) ItemLockChange(nameOrID string, oldPass, newPass []byte) error {
	return c.lockOp(opLockChange, name(nameOrID), oldPass, newPass)
}

// ItemLockRemove removes an item's lock (pass: its lock password, kept by
// the caller); the locked fields become secret.
func (c *Client) ItemLockRemove(nameOrID string, pass []byte) error {
	return c.lockOp(opLockRemove, name(nameOrID), pass, nil)
}

func (c *Client) lockOp(op string, args map[string]string, lock, newLock []byte) error {
	var ps []Part
	if lock != nil {
		ps = append(ps, Part{Name: partLock, Value: lock})
	}
	if newLock != nil {
		ps = append(ps, Part{Name: partNewLock, Value: newLock})
	}
	var sec []byte
	if ps != nil {
		sec = encodeParts(ps)
		defer secmem.Wipe(sec)
	}
	_, err := c.do(op, args, sec, nil)
	return err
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

// ItemHistory returns the history of one item (by name, or by id, which
// may be a deleted item's) from the verified audit chain and the side logs
// it anchors: events at or after since (zero: all), the newest limit
// (<= 0: the agent's default), with gap markers.
func (c *Client) ItemHistory(nameOrID string, since time.Time, limit int) (h audit.History, err error) {
	args := name(nameOrID)
	if !since.IsZero() {
		args["since"] = since.UTC().Format(time.RFC3339Nano)
	}
	if limit > 0 {
		args["limit"] = strconv.Itoa(limit)
	}
	_, err = c.do("item-history", args, nil, &h)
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
	return spawnAgentExe(exe)
}

// spawnAgentExe starts `exe agent --spawned` as spawnAgent does.
func spawnAgentExe(exe string) error {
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

// EnsureRunningExe is EnsureRunning for a process that is not the coffer
// binary itself (the desktop app): an agent it starts is `exe agent
// --spawned`, where exe is the absolute path of an existing coffer
// executable (never looked up on PATH).
func EnsureRunningExe(pr hw.Presence, exe string) (*Client, error) {
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("agent: coffer executable path %q is not absolute", exe)
	}
	if fi, err := os.Stat(exe); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("agent: no coffer executable at %s", exe)
	}
	n, err := store.SocketPath()
	if err != nil {
		return nil, err
	}
	return ensureRunning(n, func() error { return spawnAgentExe(exe) }, !hw.NeedsTerminal(pr), 10*time.Second)
}

func ensureRunning(n string, spawn func() error, allowSpawn bool, wait time.Duration) (*Client, error) {
	c, err := Dial(n)
	if err == nil {
		return c, nil
	}
	if errors.Is(err, ipc.ErrPathTooLong) {
		return nil, err // no agent can listen there either: say why, start none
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

// Team runs a team op (op is its full name, "team-status" etc.; see
// team.go for the args of each); out (if non-nil) receives Data. The
// returned secret (a founding or invite code, team-get content) is the
// caller's to wipe.
func (c *Client) Team(op string, args map[string]string, secret []byte, out any) ([]byte, error) {
	if !strings.HasPrefix(op, "team-") {
		return nil, ErrBadRequest
	}
	return c.do(op, args, secret, out)
}
