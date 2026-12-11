package cli

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// stopTimeout bounds how long stopAgent waits for the agent to go away.
const stopTimeout = 10 * time.Second

// stopAgent shuts down a running agent (it locks and closes its audit log
// first) and waits, bounded by stopTimeout, until its endpoint is gone and
// its process has exited, so nothing it held (vault, audit log) is still
// open. stopped is false if no agent was running.
func stopAgent(e *Env) (stopped bool, err error) {
	c, err := e.Running()
	if err != nil {
		return false, nil // none running
	}
	pid := 0
	if st, err := c.Status(); err == nil {
		pid = st.PID
	}
	err = c.Shutdown()
	c.Close()
	if err != nil {
		return false, fmt.Errorf("cannot stop the running agent: %w", err)
	}
	deadline := time.Now().Add(stopTimeout)
	for {
		c, err := e.Running()
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(deadline) {
			return false, errors.New("the running agent did not stop")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// An in-process agent (tests) shares our pid: its Serve has returned.
	if pid > 0 && pid != os.Getpid() {
		if err := waitExit(pid, time.Until(deadline)); err != nil {
			return false, fmt.Errorf("the agent (pid %d) closed its endpoint but did not exit: %w", pid, err)
		}
	}
	fmt.Fprintf(e.Stderr, "stopped the running agent (pid %d)\n", pid)
	return true, nil
}
