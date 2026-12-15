package agent

import (
	"errors"
	"testing"

	"coffer/internal/policy"
)

func TestIsAppCachedPerConnection(t *testing.T) {
	n := 0
	s := &Server{AppVerifier: func(exe string) error {
		n++
		if exe == "app" {
			return nil
		}
		return errors.New("not the app")
	}}
	cs := &connState{r: policy.Requester{Exe: "app"}}
	if !s.isApp(cs) || !s.isApp(cs) || n != 1 {
		t.Fatalf("isApp twice: verifier called %d times", n)
	}
	if s.isApp(&connState{r: policy.Requester{Exe: "other"}}) {
		t.Fatal("another exe passed")
	}
	if s.isApp(&connState{}) || s.isApp(nil) {
		t.Fatal("an unidentified peer passed")
	}
}
