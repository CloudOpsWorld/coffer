# coffer build targets (Unix). On Windows use make.ps1 (same targets).
#
#   make test   vet + unit tests; -race only if cgo and a C compiler are available
#   make e2e    end-to-end tests against a testhooks build of the binary
#   make cross  CGO_ENABLED=0 builds for every release platform, with and
#               without -tags testhooks (into dist/)
#   make build  release binary for this machine (./coffer)
#   make swtpm-test  Linux: the swtpm-tagged TPM tests and the swtpm e2e test
#               against a software TPM (needs swtpm: sudo apt-get install -y
#               swtpm swtpm-tools tpm2-tools). Never touches a real TPM.
#
# Real-hardware tests (Windows Hello, the real TPM) run with make.ps1
# realhw-test on Windows; they raise OS prompts and need the user present.

GO        ?= go
PLATFORMS := windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64
CONCURRENT_PKGS := ./internal/agent ./internal/sshagent ./internal/policy ./internal/ipc
# Packages with tests tagged swtpm (grep -rl '^//go:build.*swtpm').
SWTPM_PKGS := ./internal/tpm2 ./internal/hw/tpmhw ./internal/hw/linuxhw

.PHONY: all build test vet e2e swtpm-test cross clean

all: test

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o coffer ./cmd/coffer

vet:
	$(GO) vet ./...
	$(GO) vet -tags e2e,testhooks ./...

test: vet
	$(GO) test ./...
	$(GO) test -count=3 $(CONCURRENT_PKGS)
	@if [ "$$($(GO) env CGO_ENABLED)" = "1" ] && command -v "$$($(GO) env CC)" >/dev/null 2>&1; then \
		echo "$(GO) test -race ./..."; $(GO) test -race ./...; \
	else \
		echo "skipping -race: it needs cgo and a C compiler (CGO_ENABLED=$$($(GO) env CGO_ENABLED), CC=$$($(GO) env CC))"; \
	fi

e2e:
	$(GO) test -count=1 -v -tags e2e,testhooks ./e2e/

# The swtpm tests skip when swtpm is missing; this target fails instead, so
# a green run always means they ran.
swtpm-test:
	@if [ "$$(uname -s)" != Linux ]; then echo "swtpm-test runs on Linux (e.g. WSL)"; exit 1; fi
	@command -v swtpm >/dev/null 2>&1 || { echo "swtpm is not installed: sudo apt-get install -y swtpm swtpm-tools tpm2-tools"; exit 1; }
	$(GO) vet -tags swtpm $(SWTPM_PKGS)
	$(GO) vet -tags e2e,testhooks,swtpm ./e2e/
	$(GO) test -count=1 -v -tags swtpm $(SWTPM_PKGS)
	$(GO) test -count=1 -v -tags e2e,testhooks,swtpm -run Swtpm ./e2e/

cross:
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o dist/coffer-$$os-$$arch$$ext ./cmd/coffer; \
		echo "build $$os/$$arch (testhooks)"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -tags testhooks -o dist/testhooks/coffer-$$os-$$arch$$ext ./cmd/coffer; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) vet ./...; \
	done

clean:
	rm -rf dist coffer
