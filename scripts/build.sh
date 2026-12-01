#!/usr/bin/env bash
set -euo pipefail

mkdir -p bin
LDFLAGS="-s -w"

echo "Building NOOR unified binary for Linux and Windows (CGO_ENABLED=0)..."
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o bin/noor-linux-amd64 ./cmd/noor
GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o bin/noor-linux-arm64 ./cmd/noor
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o bin/noor-windows-amd64.exe ./cmd/noor
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o bin/noor-windows-arm64.exe ./cmd/noor

cp bin/noor-linux-amd64 bin/noor
cp bin/noor-windows-amd64.exe bin/noor.exe

(cd bin && sha256sum noor-linux-amd64 noor-linux-arm64 noor-windows-amd64.exe noor-windows-arm64.exe > SHA256SUMS)
ls -lh bin/
cat bin/SHA256SUMS
