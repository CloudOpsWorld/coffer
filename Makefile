# coffer build targets (Unix). On Windows use make.ps1 (same targets).
#
#   make test   vet + unit tests; -race only if cgo and a C compiler are available
#               (RACE_EXCLUDE=<import paths>: -race skips those packages)
#   make race-agent  -race for internal/agent alone (macOS CI runs it in a
#               separate job: there it alone takes over an hour under -race)
#   make e2e    end-to-end tests against a testhooks build of the binary
#   make cross  release builds for every platform (into dist/): CGO_ENABLED=0,
#               modules from vendor/ only, version from git describe; plus
#               the desktop app for windows/amd64 (coffer-desktop-windows-amd64.exe)
#   make build  release binaries for this machine (./coffer, ./coffer-server)
#   make testhooks-cross  TEST-HOOK builds (NOT for release; into
#               dist-testhooks/, named coffer-TESTHOOKS-<os>-<arch>)
#   make swtpm-test  Linux: the swtpm-tagged TPM tests and the swtpm e2e test
#               against a software TPM (needs swtpm: sudo apt-get install -y
#               swtpm swtpm-tools tpm2-tools). Never touches a real TPM.
#
# Real-hardware tests (Windows Hello, the real TPM) run with make.ps1
# realhw-test on Windows; they raise OS prompts and need the user present.

GO        ?= go
PLATFORMS := windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64
CONCURRENT_PKGS := ./internal/agent ./internal/sshagent ./internal/policy ./internal/ipc ./internal/team/...
# go test's default -timeout (10m) is per package binary: internal/agent
# alone takes ~5-7 min a pass on the CI runners, so -count=3 and -race
# need more. Explicit limits, so a real hang still fails.
# internal/team/client takes ~6 min alone, ~20 min under the whole
# ./... (TestRekeyTenThousand, the 10 000-member scale test, is ~5 min
# of it): 30m (T12-4).
TEST_TIMEOUT  := 30m
COUNT_TIMEOUT := 75m
RACE_TIMEOUT  := 60m
# Packages for -race: all, less RACE_EXCLUDE (import paths, e.g.
# RACE_EXCLUDE=coffer/internal/agent, which macOS CI races separately).
RACE_EXCLUDE ?=
RACE_PKGS = $(if $(strip $(RACE_EXCLUDE)),$(filter-out $(RACE_EXCLUDE),$(shell $(GO) list ./...)),./...)
# Packages with tests tagged swtpm (grep -rl '^//go:build.*swtpm').
SWTPM_PKGS := ./internal/tpm2 ./internal/hw/tpmhw ./internal/hw/linuxhw
# Release builds: the version from git, modules only from vendor/, never the
# network or another toolchain (audit C-19).
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# A tag name (or VERSION=...) may hold shell metacharacters: only a single
# word of [A-Za-z0-9._+-] is used, anything else becomes "dev" with a
# warning. The check strips the allowed characters with make functions (the
# value never reaches a shell or $(eval) unexpanded) and must leave nothing.
VERSION_CHARS := A B C D E F G H I J K L M N O P Q R S T U V W X Y Z \
	a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 . _ + -
version_rest := $(VERSION)
$(foreach c,$(VERSION_CHARS),$(eval version_rest := $$(subst $(c),,$$(version_rest))))
ifeq ($(strip $(version_rest))$(words $(VERSION)),1)
SAFE_VERSION := $(VERSION)
else
$(warning VERSION has characters outside [A-Za-z0-9._+-] (or is not one word); using "dev")
SAFE_VERSION := dev
endif
LDFLAGS   := -ldflags '-X main.Version=$(SAFE_VERSION)'
# The desktop app is a GUI-subsystem program (no console window).
DESKTOP_LDFLAGS := -ldflags '-H windowsgui -X main.Version=$(SAFE_VERSION)'
RELEASE_ENV := CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local

.PHONY: all build test vet e2e swtpm-test cross testhooks-cross clean race-agent

all: test

build:
	$(RELEASE_ENV) $(GO) build -trimpath $(LDFLAGS) -o coffer ./cmd/coffer
	$(RELEASE_ENV) $(GO) build -trimpath -o coffer-server ./cmd/coffer-server

vet:
	$(GO) vet ./...
	$(GO) vet -tags e2e,testhooks ./...

# The -count=3 and -race passes run with -short (T12-10): the scale tests
# (TestRekeyTenThousand, ~5 min; TestReplayAllocs) are deterministic and
# run once, in the plain pass; repeating or racing them buys nothing (the
# re-key's concurrency is raced by the smaller re-key tests).
test: vet
	$(GO) test -timeout $(TEST_TIMEOUT) ./...
	$(GO) test -timeout $(COUNT_TIMEOUT) -short -count=3 $(CONCURRENT_PKGS)
	@if [ "$$($(GO) env CGO_ENABLED)" = "1" ] && command -v "$$($(GO) env CC)" >/dev/null 2>&1; then \
		echo "$(GO) test -timeout $(RACE_TIMEOUT) -short -race $(RACE_PKGS)"; $(GO) test -timeout $(RACE_TIMEOUT) -short -race $(RACE_PKGS); \
	else \
		echo "skipping -race: it needs cgo and a C compiler (CGO_ENABLED=$$($(GO) env CGO_ENABLED), CC=$$($(GO) env CC))"; \
	fi

# internal/agent under -race on its own, with room for slow runners.
race-agent:
	$(GO) test -timeout 150m -race ./internal/agent

e2e:
	$(GO) test -timeout $(TEST_TIMEOUT) -count=1 -v -tags e2e,testhooks ./e2e/

# The swtpm tests skip when swtpm is missing; this target fails instead, so
# a green run always means they ran.
swtpm-test:
	@if [ "$$(uname -s)" != Linux ]; then echo "swtpm-test runs on Linux (e.g. WSL)"; exit 1; fi
	@command -v swtpm >/dev/null 2>&1 || { echo "swtpm is not installed: sudo apt-get install -y swtpm swtpm-tools tpm2-tools"; exit 1; }
	$(GO) vet -tags swtpm $(SWTPM_PKGS)
	$(GO) vet -tags e2e,testhooks,swtpm ./e2e/
	$(GO) test -count=1 -v -tags swtpm $(SWTPM_PKGS)
	$(GO) test -timeout $(TEST_TIMEOUT) -count=1 -v -tags e2e,testhooks,swtpm -run Swtpm ./e2e/

cross:
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		$(RELEASE_ENV) GOOS=$$os GOARCH=$$arch $(GO) build -trimpath $(LDFLAGS) -o dist/coffer-$$os-$$arch$$ext ./cmd/coffer; \
		$(RELEASE_ENV) GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o dist/coffer-server-$$os-$$arch$$ext ./cmd/coffer-server; \
		$(RELEASE_ENV) GOOS=$$os GOARCH=$$arch $(GO) vet ./...; \
	done
	@# The desktop app: windows/amd64 only (only the x64 WebView2 loader is vendored).
	$(RELEASE_ENV) GOOS=windows GOARCH=amd64 $(GO) build -trimpath $(DESKTOP_LDFLAGS) -o dist/coffer-desktop-windows-amd64.exe ./cmd/coffer-desktop

# Test-hook binaries (piped passphrases, auto-approve presence, fake hardware):
# for tests only, never shipped. Separate root and TESTHOOKS in the name
# (audit C-05); they refuse to run outside a COFFER_HOME under the temp dir.
testhooks-cross:
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		echo "build $$os/$$arch (TESTHOOKS)"; \
		$(RELEASE_ENV) GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -tags testhooks -o dist-testhooks/coffer-TESTHOOKS-$$os-$$arch$$ext ./cmd/coffer; \
	done

clean:
	rm -rf dist dist-testhooks coffer coffer-server
