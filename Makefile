GO ?= $(shell command -v go 2>/dev/null || printf /usr/local/go/bin/go)
CLANG ?= clang
BIN_DIR ?= bin
DIST_DIR ?= dist
# Release builds run from a clone at tag vX.Y.Z, so the version is X.Y.Z.
# Untagged trees get a describe/commit string; a tree without git gets "dev".
# Treat git tags and explicit versions as data, never as recipe text.
ifeq ($(origin VERSION),undefined)
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
else
override VERSION := $(value VERSION)
endif
ifndef VERSION
override VERSION := dev
endif
export VERSION

.PHONY: test vet bpf-syntax generate-ebpf validate-version build image-binaries check clean

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

bpf-syntax:
	$(CLANG) -target bpf -O2 -g -Wall -Werror -fsyntax-only internal/collector/bpf/flow.bpf.c

generate-ebpf:
	./scripts/generate-ebpf-linux.sh

validate-version:
	@LC_ALL=C; export LC_ALL; \
	case "$${VERSION}" in \
		''|*[!A-Za-z0-9+._-]*) printf '%s\n' 'Invalid VERSION: expected 1..64 ASCII letters, digits, +, ., - or _' >&2; exit 1 ;; \
	esac; \
	if [ "$${#VERSION}" -gt 64 ]; then \
		printf '%s\n' 'Invalid VERSION: maximum length is 64 bytes' >&2; exit 1; \
	fi

build: validate-version
	mkdir -p "$(BIN_DIR)"
	$(GO) build -trimpath -ldflags "-X main.version=$${VERSION}" -o "$(BIN_DIR)/agentkubenetwork" ./cmd/agentkubenetwork
	$(GO) build -trimpath -o "$(BIN_DIR)/network-edge-submit" ./cmd/network-edge-submit

check: bpf-syntax test vet build

# Cross-compile outside Docker so shared image builders need no Go/module cache.
image-binaries: validate-version
	@set -eu; for arch in amd64 arm64; do \
		mkdir -p "$(DIST_DIR)/linux/$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$${VERSION}" \
			-o "$(DIST_DIR)/linux/$$arch/agentkubenetwork" ./cmd/agentkubenetwork; \
	done

clean:
	rm -rf bin agentkubenetwork
