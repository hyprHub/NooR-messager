GO      ?= go
LDFLAGS := -s -w

.PHONY: all fmt vet test race build build-windows build-storage-windows fuzz check clean

all: check build

fmt:
	gofmt -w .

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Everything that must pass before a change is considered done.
check: fmt vet test race

build:
	@mkdir -p bin
	CGO_ENABLED=1 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/noor ./cmd/noor
	CGO_ENABLED=1 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/noor-server ./cmd/noor-server
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/noor-storage ./cmd/noor-storage

# noor-storage needs no cgo, so this works anywhere (including CI without mingw).
build-storage-windows:
	@mkdir -p bin
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/noor-storage.exe ./cmd/noor-storage

# Needs mingw-w64 (Arch: pacman -S mingw-w64-gcc) because go-sqlite3 uses cgo.
build-windows:
	BUILD_WINDOWS=1 ./scripts/build.sh

fuzz:
	$(GO) test ./internal/transfer -run xxx -fuzz FuzzManifestValidate -fuzztime 20s
	$(GO) test ./internal/transfer -run xxx -fuzz FuzzOpenChunk -fuzztime 20s

clean:
	rm -rf bin
