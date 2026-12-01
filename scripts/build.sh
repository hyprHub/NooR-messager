#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
CGO_ENABLED=1 go build -trimpath -ldflags='-s -w' -o bin/noor ./cmd/noor
CGO_ENABLED=1 go build -trimpath -ldflags='-s -w' -o bin/noor-server ./cmd/noor-server
# noor-storage is pure Go: no cgo, cross-compiles to Windows without mingw.
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/noor-storage ./cmd/noor-storage
if [[ "${BUILD_WINDOWS:-0}" == "1" ]]; then
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/noor-storage.exe ./cmd/noor-storage
fi
if [[ "${BUILD_WINDOWS:-0}" == "1" ]]; then
  compiler="${WINDOWS_CC:-x86_64-w64-mingw32-gcc}"
  command -v "$compiler" >/dev/null 2>&1 || {
    echo "Windows cross-build needs $compiler (Arch package: mingw-w64-gcc)." >&2
    exit 1
  }
  GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC="$compiler" go build -trimpath -o bin/noor.exe ./cmd/noor
  GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC="$compiler" go build -trimpath -o bin/noor-server.exe ./cmd/noor-server
fi
