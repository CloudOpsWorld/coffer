//go:build windows

package winhost

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/desktop/bridge"
	"coffer/internal/hw/platform"
	"coffer/internal/store"
)

// defaultConnect connects to the agent of the coffer.exe installed next to
// this executable, starting it if needed (never a coffer.exe found on
// PATH).
func defaultConnect() (bridge.Agent, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := store.Dir()
	if err != nil {
		return nil, err
	}
	c, err := agent.EnsureRunningExe(platform.Select(dir).Presence, filepath.Join(filepath.Dir(exe), "coffer.exe"))
	if err != nil {
		return nil, err
	}
	return clientAgent{c}, nil
}

// defaultEvents opens the event connection to the same agent (started by
// the page's connection, or here if it is not running yet).
func defaultEvents() (EventSource, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := store.Dir()
	if err != nil {
		return nil, err
	}
	return agent.EnsureRunningExe(platform.Select(dir).Presence, filepath.Join(filepath.Dir(exe), "coffer.exe"))
}

// clientAgent is an agent.Client as a bridge.Agent.
type clientAgent struct{ *agent.Client }

// lazyAgent connects on first use and again after the connection broke.
// Only the worker goroutine uses it.
type lazyAgent struct {
	connect func() (bridge.Agent, error)
	a       bridge.Agent
}

func (l *lazyAgent) get() (bridge.Agent, error) {
	if l.a == nil {
		a, err := l.connect()
		if err != nil {
			return nil, err
		}
		l.a = a
	}
	return l.a, nil
}

// check drops the connection if err says it broke.
func (l *lazyAgent) check(err error) error {
	if err != nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, os.ErrClosed)) {
		l.close()
	}
	return err
}

func (l *lazyAgent) close() {
	if c, ok := l.a.(io.Closer); ok {
		c.Close()
	}
	l.a = nil
}

func (l *lazyAgent) Status() (s agent.Status, err error) {
	a, err := l.get()
	if err == nil {
		s, err = a.Status()
	}
	return s, l.check(err)
}

func (l *lazyAgent) Unlock(p []byte) (i agent.UnlockInfo, err error) {
	a, err := l.get()
	if err == nil {
		i, err = a.Unlock(p)
	}
	return i, l.check(err)
}

func (l *lazyAgent) Lock() error {
	a, err := l.get()
	if err == nil {
		err = a.Lock()
	}
	return l.check(err)
}

func (l *lazyAgent) List(f agent.ListFilter) (m []agent.ItemMeta, err error) {
	a, err := l.get()
	if err == nil {
		m, err = a.List(f)
	}
	return m, l.check(err)
}

func (l *lazyAgent) Show(n string) (m agent.ItemMeta, err error) {
	a, err := l.get()
	if err == nil {
		m, err = a.Show(n)
	}
	return m, l.check(err)
}

func (l *lazyAgent) Types() (t []agent.TypeMeta, err error) {
	a, err := l.get()
	if err == nil {
		t, err = a.Types()
	}
	return t, l.check(err)
}

func (l *lazyAgent) RevealField(n, f string, lp []byte) (v []byte, i agent.FieldInfo, err error) {
	a, err := l.get()
	if err == nil {
		v, i, err = a.RevealField(n, f, lp)
	}
	return v, i, l.check(err)
}

func (l *lazyAgent) CopyField(n, f string, lp []byte) (v []byte, i agent.FieldInfo, err error) {
	a, err := l.get()
	if err == nil {
		v, i, err = a.CopyField(n, f, lp)
	}
	return v, i, l.check(err)
}

func (l *lazyAgent) TOTP(n, f string, lp []byte) (c []byte, i agent.TOTPInfo, err error) {
	a, err := l.get()
	if err == nil {
		c, i, err = a.TOTP(n, f, lp)
	}
	return c, i, l.check(err)
}

func (l *lazyAgent) Put(p agent.PutArgs, v map[string][]byte, lp, nlp []byte) (m agent.ItemMeta, err error) {
	a, err := l.get()
	if err == nil {
		m, err = a.Put(p, v, lp, nlp)
	}
	return m, l.check(err)
}

func (l *lazyAgent) ItemLockSet(n string, f []string, np []byte) error {
	a, err := l.get()
	if err == nil {
		err = a.ItemLockSet(n, f, np)
	}
	return l.check(err)
}

func (l *lazyAgent) ItemLockChange(n string, op, np []byte) error {
	a, err := l.get()
	if err == nil {
		err = a.ItemLockChange(n, op, np)
	}
	return l.check(err)
}

func (l *lazyAgent) ItemLockRemove(n string, p []byte) error {
	a, err := l.get()
	if err == nil {
		err = a.ItemLockRemove(n, p)
	}
	return l.check(err)
}

func (l *lazyAgent) Delete(n string) error {
	a, err := l.get()
	if err == nil {
		err = a.Delete(n)
	}
	return l.check(err)
}

func (l *lazyAgent) Backup(out string) error {
	a, err := l.get()
	if err == nil {
		err = a.Backup(out)
	}
	return l.check(err)
}

func (l *lazyAgent) AuditVerify() (r audit.Report, err error) {
	a, err := l.get()
	if err == nil {
		r, err = a.AuditVerify()
	}
	return r, l.check(err)
}

func (l *lazyAgent) AuditShow(n int) (e []audit.Event, err error) {
	a, err := l.get()
	if err == nil {
		e, err = a.AuditShow(n)
	}
	return e, l.check(err)
}

func (l *lazyAgent) ItemHistory(n string, s time.Time, lim int) (h audit.History, err error) {
	a, err := l.get()
	if err == nil {
		h, err = a.ItemHistory(n, s, lim)
	}
	return h, l.check(err)
}

func (l *lazyAgent) UICapture(ex bool) error {
	a, err := l.get()
	if err == nil {
		err = a.UICapture(ex)
	}
	return l.check(err)
}

func (l *lazyAgent) SetAppUnlock(n string, on bool) error {
	a, err := l.get()
	if err == nil {
		err = a.SetAppUnlock(n, on)
	}
	return l.check(err)
}

func (l *lazyAgent) UnlockOnce(req string, lockPass []byte) error {
	a, err := l.get()
	if err == nil {
		err = a.UnlockOnce(req, lockPass)
	}
	return l.check(err)
}

func (l *lazyAgent) UnlockCancel(req string) error {
	a, err := l.get()
	if err == nil {
		err = a.UnlockCancel(req)
	}
	return l.check(err)
}
