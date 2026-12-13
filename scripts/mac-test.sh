#!/bin/sh
# mac-test.sh: build and test coffer's macOS backend (internal/hw/machw) on
# a Mac, then print a summary to paste back.
#
# The machw code was written on a machine without a macOS SDK and has
# never been compiled before this script runs it.
#
# Needs: Xcode Command Line Tools (xcode-select --install), Go >= 1.25.
# No network access (GOPROXY=off, GOTOOLCHAIN=local, vendored modules) and
# no sudo. Step 5 raises Touch ID / password dialogs and shows its output
# live: answer each dialog as the "PROMPT n/m" line just printed says.
# Set SKIP_REALHW=1 to skip that step. Set COFFER_MANUAL_LOCK=1 to also
# check screen-lock events by hand: when "LOCK THE SCREEN NOW" appears,
# press Ctrl-Cmd-Q within 60 s, then unlock.
set -eu

cd "$(dirname "$0")/.."

GOPROXY=off
GOTOOLCHAIN=local
GOFLAGS=-mod=vendor
export GOPROXY GOTOOLCHAIN GOFLAGS

LOGDIR=$(mktemp -d "${TMPDIR:-/tmp}/coffer-mac-test.XXXXXX")
RESULTS=""
FAILED=0

record() { # name status
	RESULTS="${RESULTS}$(printf '%-34s %s' "$1" "$2")
"
	if [ "$2" = "FAIL" ]; then
		FAILED=1
	fi
}

# step name logfile cmd...: runs cmd, logging to $LOGDIR/logfile.
step() {
	name=$1
	log=$LOGDIR/$2
	shift 2
	printf '==> %s\n' "$name"
	if "$@" >"$log" 2>&1; then
		record "$name" "PASS"
	else
		record "$name" "FAIL"
		printf '    FAILED, last lines of %s:\n' "$log"
		tail -n 25 "$log" | sed 's/^/    | /'
	fi
}

# step_tee name logfile cmd...: like step, but also shows the output live
# (the realhw step prints the PROMPT instructions the user must follow).
# POSIX sh has no pipefail, so cmd's exit status goes through a file.
step_tee() {
	name=$1
	log=$LOGDIR/$2
	rcfile=$LOGDIR/$2.rc
	shift 2
	printf '==> %s\n' "$name"
	echo 1 >"$rcfile"
	# A tee failure (e.g. a full disk) must not end the script under set -e
	# before the summary: the step's own status is in rcfile.
	{
		rc=0
		"$@" 2>&1 || rc=$?
		echo "$rc" >"$rcfile"
	} | tee "$log" || printf '    (tee failed; the log may be incomplete)\n'
	if [ "$(cat "$rcfile")" = "0" ]; then
		record "$name" "PASS"
	else
		record "$name" "FAIL"
	fi
}

# 0. Environment.
OS_VER=$(sw_vers -productVersion 2>/dev/null || echo unknown)
ARCH=$(uname -m)
if CLT=$(xcode-select -p 2>/dev/null) && [ -n "$CLT" ] && command -v clang >/dev/null 2>&1; then
	record "Xcode Command Line Tools" "PASS"
else
	CLT="missing"
	record "Xcode Command Line Tools" "FAIL"
	echo "Xcode Command Line Tools are missing: run 'xcode-select --install' first." >&2
fi
if ! command -v go >/dev/null 2>&1; then
	echo "go is not on PATH; install Go 1.25 or newer." >&2
	exit 2
fi
# Under set -e a failing `go env` would end the script before the summary.
GO_VER=$(go env GOVERSION 2>/dev/null) || GO_VER="unknown (go env failed)"
case "$GO_VER" in
go1.2[5-9]* | go1.[3-9][0-9]* | go[2-9]*) record "Go version ($GO_VER)" "PASS" ;;
*) record "Go version ($GO_VER, need >= 1.25)" "FAIL" ;;
esac

# 1. Formatting and the cgo-free build (must fall back to soft).
step "gofmt -l (clean)" gofmt.log sh -c 'out=$(gofmt -l internal/hw/machw cmd internal); echo "$out"; [ -z "$out" ]'
step "CGO_ENABLED=0 go build ./..." build-nocgo.log env CGO_ENABLED=0 go build ./...
# Without cgo only the pure-Go handle.go and point.go remain (no backend
# registered).
# A go list error fails the step even when the file lists still print.
step "CGO_ENABLED=0: machw cgo excluded" nocgo-list.log sh -c 'out=$(CGO_ENABLED=0 go list -f "{{.GoFiles}}{{.CgoFiles}}" ./internal/hw/machw) || { echo "$out"; exit 1; }; echo "$out"; [ "$out" = "[handle.go point.go][]" ]'

# 2. cgo build and vet.
step "CGO_ENABLED=1 go vet ./..." vet.log env CGO_ENABLED=1 go vet ./...
step "CGO_ENABLED=1 go build ./..." build.log env CGO_ENABLED=1 go build ./...
step "go vet platform + cmd (testhooks)" vet-platform.log env CGO_ENABLED=1 go vet -tags testhooks ./internal/hw/platform/ ./cmd/coffer/
step "go vet -tags realhw machw" vet-realhw.log env CGO_ENABLED=1 go vet -tags realhw ./internal/hw/machw/

# 3. machw unit tests (no prompts) and the mode.
step "go test machw (no prompts)" machw.log env CGO_ENABLED=1 go test -count=1 -v ./internal/hw/machw/
MODE=$(sed -n 's/.*MACHW_MODE=\([a-z-]*\).*/\1/p' "$LOGDIR/machw.log" | head -n 1)
MODE=${MODE:-unknown}

# 4. Full test suite.
step "go test ./... (CGO_ENABLED=1)" all.log env CGO_ENABLED=1 go test -count=1 ./...

# 5. Real hardware: Touch ID / password dialogs.
if [ "${SKIP_REALHW:-0}" = "1" ]; then
	record "realhw machw (prompts)" "SKIPPED"
else
	cat <<'EOF'
==> realhw machw tests: Touch ID / password dialogs follow.
    TestSERoundTrip: approve 2. TestSECancel: CANCEL 1.
    TestLAPresence: approve 1, CANCEL 1, leave the 3rd alone (it closes itself).
    TestRealKeychainCounter: may ask once for Keychain access (Allow).
    TestRealLockEvents (only with COFFER_MANUAL_LOCK=1): on "LOCK THE SCREEN NOW",
    press Ctrl-Cmd-Q within 60 s, then unlock.
EOF
	step_tee "realhw machw (prompts)" realhw.log env CGO_ENABLED=1 COFFER_REAL_HW=1 go test -tags realhw -count=1 -v -timeout 15m ./internal/hw/machw/
fi
PERSIST=$(sed -n 's/.*MACHW_PERSISTENT_SE=\([a-z]*\).*/\1/p' "$LOGDIR/realhw.log" 2>/dev/null | head -n 1)
SEAVAIL=$(sed -n 's/.*MACHW_SE_AVAILABLE=\([a-z]*\).*/\1/p' "$LOGDIR/realhw.log" 2>/dev/null | head -n 1)

# Summary.
echo
echo "=================== coffer mac-test summary (paste this back) ==================="
echo "macOS $OS_VER ($ARCH), $GO_VER, CLT: $CLT"
case "$MODE" in
ephemeral-dev) echo "machw mode: ephemeral-dev (unsigned build: no keychain access group; persistent SE keys only where the OS allows)" ;;
signed) echo "machw mode: signed" ;;
*) echo "machw mode: $MODE" ;;
esac
echo "Secure Enclave available: ${SEAVAIL:-not checked}; persistent SE key: ${PERSIST:-not checked}"
printf '%s' "$RESULTS"
if [ -f "$LOGDIR/realhw.log" ]; then
	echo "--- realhw test results ---"
	grep -E '^(=== RUN|--- (PASS|FAIL|SKIP)|PASS|FAIL|ok|    [a-z_]+\.go:[0-9]+:)' "$LOGDIR/realhw.log" | grep -v '^=== RUN' || true
fi
if [ "$FAILED" -ne 0 ]; then
	echo "--- failures (first 40 lines of each failing log) ---"
	for f in "$LOGDIR"/*.log; do
		if grep -qE '(^FAIL|--- FAIL|error:|cannot|undefined|\.go:[0-9]+:[0-9]+:)' "$f"; then
			echo "## $(basename "$f")"
			grep -E '(FAIL|error|warning:|undefined|cannot|\.(go|m|h):[0-9]+)' "$f" | head -n 40
		fi
	done
	echo "RESULT: FAIL (full logs in $LOGDIR)"
	exit 1
fi
echo "RESULT: PASS (logs in $LOGDIR)"
