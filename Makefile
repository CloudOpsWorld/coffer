# coffer build targets (Unix). On Windows use make.ps1 (same targets).
#
#   make test   vet + unit tests; -race only if cgo and a C compiler are available
#   make e2e    end-to-end tests against a testhooks build of the binary
#   make cross  CGO_ENABLED=0 builds for every release platform, with and
#               without -tags testhooks (into dist/)
#   make build  release binary for this machine (./coffer)

GO        ?= go
PLATFORMS := windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64
CONCURRENT_PKGS := ./internal/agent ./internal/sshagent ./internal/policy ./internal/ipc

.PHONY: all build test vet e2e cross clean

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
