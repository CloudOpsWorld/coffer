// Package agent implements the coffer agent daemon and its control protocol.
//
// Wire format: one JSON Request per line from the client, answered by one
// JSON Response per line, over the user-only ipc endpoint. Secrets travel
// only in Request.Secret (unlock / passwd passphrase, put value) and
// Response.Secret (get, rotate-recovery); never in Args, Data or Err.
//
// Ops and their Args:
//
//	status                        Data: Status (does not count as activity)
//	unlock          Secret=pass   Data: UnlockInfo
//	lock
//	list                          Data: []ItemMeta
//	show            name          Data: ItemMeta (no secret)
//	get             name          Data: ItemMeta, Secret: the item secret
//	put             see PutArgs   Data: ItemMeta; Secret = new value (nil on update keeps it)
//	delete          name
//	backup          out           (Save, then signed backup to out)
//	audit-verify                  Data: audit.Report
//	passwd          Secret=new passphrase
//	rotate-recovery               Secret: the new recovery key (display form)
//	rekey
//	enroll-approve  code          not implemented yet (Task 13)
//
// Err is one of the fixed codes below (ErrLocked etc. by their text) or a
// free-form message that never contains secret material.
package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Request is one control request.
type Request struct {
	Op     string            `json:"op"`
	Args   map[string]string `json:"args,omitempty"`
	Secret []byte            `json:"secret,omitempty"`
}

// Response is the answer to one Request.
type Response struct {
	OK     bool            `json:"ok"`
	Err    string          `json:"err,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Secret []byte          `json:"secret,omitempty"`
}

// Error codes carried in Response.Err; Client methods return these values.
var (
	ErrLocked          = errors.New("locked")
	ErrDenied          = errors.New("denied")
	ErrNotFound        = errors.New("not found")
	ErrExists          = errors.New("exists")
	ErrWrongPassphrase = errors.New("wrong passphrase")
	ErrNotImplemented  = errors.New("not implemented")
	ErrBadRequest      = errors.New("bad request")
)

var codes = []error{ErrLocked, ErrDenied, ErrNotFound, ErrExists, ErrWrongPassphrase, ErrNotImplemented, ErrBadRequest}

// Status describes the agent.
type Status struct {
	Unlocked    bool   `json:"unlocked"`
	Vault       string `json:"vault"`
	Weak        bool   `json:"weak,omitempty"`
	Items       int    `json:"items,omitempty"`
	IdleTimeout string `json:"idle_timeout"`
	PID         int    `json:"pid"`
}

// UnlockInfo is the Data of a successful unlock.
type UnlockInfo struct {
	AlreadyUnlocked bool   `json:"already_unlocked,omitempty"`
	Weak            bool   `json:"weak,omitempty"`
	LogQuarantined  string `json:"log_quarantined,omitempty"` // tampered log moved here and rebased
}

// ItemMeta is an item's non-secret metadata.
type ItemMeta struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	Tags         []string          `json:"tags,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	Policy       string            `json:"policy"`
	GraceMinutes int               `json:"grace_minutes,omitempty"`
	Version      uint64            `json:"version"`
	Created      time.Time         `json:"created"`
	Updated      time.Time         `json:"updated"`
}

func metaOf(it vault.Item) ItemMeta {
	return ItemMeta{ID: it.ID, Name: it.Name, Type: string(it.Type), Tags: it.Tags, Fields: it.Fields,
		Policy: it.Policy.Mode, GraceMinutes: it.Policy.GraceMinutes, Version: it.Version,
		Created: it.Created, Updated: it.Updated}
}

// PutArgs describes a put. With ID empty a new item is created (Name and
// Type required). With ID set, the item is updated: empty Name/Type/Policy
// keep the current value, a non-nil Tags replaces the tags, and Fields are
// merged (an empty value deletes the field).
type PutArgs struct {
	ID, Name, Type string
	Tags           []string
	Fields         map[string]string
	Policy         string // "confirm" | "grace"
	GraceMinutes   int
}

const fieldPrefix = "field."

func (p PutArgs) args() map[string]string {
	a := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			a[k] = v
		}
	}
	set("id", p.ID)
	set("name", p.Name)
	set("type", p.Type)
	set("policy", p.Policy)
	if p.GraceMinutes != 0 {
		a["grace-minutes"] = strconv.Itoa(p.GraceMinutes)
	}
	if p.Tags != nil {
		a["tags"] = strings.Join(p.Tags, ",")
	}
	for k, v := range p.Fields {
		a[fieldPrefix+k] = v
	}
	return a
}

// maxLine bounds one protocol line (requests and responses).
const maxLine = 1 << 20

// readLine reads one line; the returned slice aliases the reader's buffer
// and must be wiped by the caller once decoded.
func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		secmem.Wipe(line)
		return nil, ErrBadRequest
	}
	if err != nil {
		if len(line) > 0 && errors.Is(err, io.EOF) {
			secmem.Wipe(line)
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return line, nil
}

// writeJSON writes v as one line and wipes the encoding (it may hold a
// base64 secret).
func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	line := append(b, '\n') // may reallocate: wipe both
	_, err = w.Write(line)
	secmem.Wipe(line)
	secmem.Wipe(b)
	return err
}
