//go:build !race

package client

// raceEnabled: the test binary was built with -race.
const raceEnabled = false
