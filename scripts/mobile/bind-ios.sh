#!/usr/bin/env bash
# Build an iOS XCFramework for the Netclient mobile SDK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${ROOT}/build/mobile"
OUT_XCF="${OUT_DIR}/Netclient.xcframework"
PKG="github.com/gravitl/netclient/mobile"

mkdir -p "${OUT_DIR}"

if ! command -v gomobile >/dev/null 2>&1; then
  echo "gomobile not found. Install with: go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init" >&2
  exit 1
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "iOS XCFramework bind requires macOS with Xcode" >&2
  exit 1
fi

echo "Binding ${PKG} → ${OUT_XCF}"
gomobile bind \
  -target=ios \
  -o "${OUT_XCF}" \
  "${PKG}"

echo "Wrote ${OUT_XCF}"
