#!/usr/bin/env bash
# Build Netclient.xcframework and copy it into the sibling netmaker-ios repo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIND="${ROOT}/scripts/mobile/bind-ios.sh"
SRC_XCF="${ROOT}/build/mobile/Netclient.xcframework"

# Default: sibling checkout next to netclient
IOS_ROOT="${NETMAKER_IOS_ROOT:-$(cd "${ROOT}/../netmaker-ios" 2>/dev/null && pwd || true)}"
if [[ -z "${IOS_ROOT}" || ! -d "${IOS_ROOT}" ]]; then
  echo "netmaker-ios checkout not found. Set NETMAKER_IOS_ROOT=/path/to/netmaker-ios" >&2
  exit 1
fi

DEST_DIR="${IOS_ROOT}/ThirdParty"
DEST_XCF="${DEST_DIR}/Netclient.xcframework"

"${BIND}"

mkdir -p "${DEST_DIR}"
rm -rf "${DEST_XCF}"
cp -R "${SRC_XCF}" "${DEST_XCF}"
echo "Published ${DEST_XCF}"
