GO      ?= go
LDFLAGS := -s -w

.PHONY: all fmt vet test race fuzz build build-all check clean

all: check build-all

fmt:
	gofmt -w .

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

fuzz:
	$(GO) test ./internal/network -run xxx -fuzz FuzzReadFrame -fuzztime 10s
	$(GO) test ./internal/events -run xxx -fuzz FuzzUnmarshalAndVerifyEnvelope -fuzztime 10s

check: fmt vet test race

build:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o bin/noor ./cmd/noor

build-all:
	./scripts/build.sh

clean:
	rm -rf bin
