#!/usr/bin/env bash
# Build an Android AAR for the Netclient mobile SDK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${ROOT}/build/mobile"
OUT_AAR="${OUT_DIR}/netclient.aar"
PKG="github.com/gravitl/netclient/mobile"

mkdir -p "${OUT_DIR}"

if ! command -v gomobile >/dev/null 2>&1; then
  echo "gomobile not found. Install with: go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init" >&2
  exit 1
fi

echo "Binding ${PKG} → ${OUT_AAR}"
gomobile bind \
  -androidapi 24 \
  -javapkg io.netmaker.netclient \
  -o "${OUT_AAR}" \
  "${PKG}"

echo "Wrote ${OUT_AAR}"
