package main

import "testing"

func TestParseFlags(t *testing.T) {
	o, err := parseFlags([]string{"--hidden", "--hotkey", "ctrl+alt+k"})
	if err != nil || !o.hidden || o.hotkey != "ctrl+alt+k" {
		t.Fatalf("%+v %v", o, err)
	}
	if o, err := parseFlags(nil); err != nil || o.hidden || o.hotkey != "ctrl+shift+space" {
		t.Fatalf("defaults: %+v %v", o, err)
	}
	if _, err := parseFlags([]string{"extra"}); err == nil {
		t.Fatal("an extra argument was accepted")
	}
}
