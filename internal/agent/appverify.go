package agent

import (
	"log"
	"path/filepath"
	"strings"
	"sync"

	"coffer/internal/policy"
)

// connState is what the agent knows about one control connection: the
// requester the OS identified, and (checked once, on first need) whether
// it is the installed desktop app (desktop spec §10.8).
type connState struct {
	r        policy.Requester
	once     sync.Once
	app      bool
	attached bool // counted in s.attachedApps (uievents.go); s.attachMu
}

// isApp reports whether cs's peer passes the app identity check
// (Server.AppVerifier, else verifyApp). Only such a connection receives
// unlock-request events or may answer one. The check runs once per
// connection: the peer's executable cannot change under it.
func (s *Server) isApp(cs *connState) bool {
	if cs == nil || cs.r.Exe == "" {
		return false
	}
	cs.once.Do(func() {
		check := s.AppVerifier
		if check == nil {
			check = verifyApp
		}
		err := check(cs.r.Exe)
		cs.app = err == nil
		if err != nil && strings.EqualFold(strings.TrimSuffix(filepath.Base(cs.r.Exe), ".exe"), "coffer-desktop") {
			// Say why one-use unlock is off for this app (a development
			// build, or one not installed beside the agent).
			log.Printf("coffer agent: one-use unlock is off for %s: %v", cs.r.Exe, err)
		}
	})
	return cs.app
}
