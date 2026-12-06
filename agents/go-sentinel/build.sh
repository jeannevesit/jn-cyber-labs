#!/usr/bin/env bash
# Cross-compile JN Sentinel native binaries for macOS (ARM64) and Windows (ARM64 + AMD64).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/agents"
mkdir -p "${OUT_DIR}"

cd "${ROOT_DIR}/agents/go-sentinel"

echo "Building jn-sentinel-macos-arm64..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-macos-arm64" .

echo "Building jn-sentinel-windows-arm64.exe (UTM Apple Silicon Windows)..."
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-windows-arm64.exe" .

echo "Building jn-sentinel-windows-amd64.exe (Standard x64 Windows)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-windows-amd64.exe" .

ls -lh "${OUT_DIR}"
