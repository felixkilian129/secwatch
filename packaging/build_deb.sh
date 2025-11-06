#!/usr/bin/env bash
# Build SecWatch Debian package. Requires debhelper and pybuild tooling.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACKAGING_DIR="${ROOT_DIR}/packaging/debian"
DEBIAN_DIR="${ROOT_DIR}/debian"

cleanup() {
  rm -rf "${DEBIAN_DIR}"
}

trap cleanup EXIT

mkdir -p "${DEBIAN_DIR}"
cp -R "${PACKAGING_DIR}/." "${DEBIAN_DIR}"

cd "${ROOT_DIR}"

echo "Cleaning previous build artifacts..."
rm -f ../secwatch_*.deb ../secwatch_*.build ../secwatch_*.changes 2>/dev/null || true

echo "Building Debian package from ${ROOT_DIR}"
dpkg-buildpackage -us -uc

echo
echo "Build complete. Packages are located in ${ROOT_DIR}/.."
