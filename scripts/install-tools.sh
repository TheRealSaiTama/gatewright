#!/usr/bin/env bash
# Fetch the pinned scanner binaries into tools/bin.
# Project local: nothing outside this directory is modified, no sudo, no
# package manager. Every download is verified against a pinned SHA256.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/tools/bin"
CACHE="$ROOT/tools/cache"
mkdir -p "$BIN" "$CACHE"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_ASSET="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
GITLEAKS_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

TRIVY_VERSION="0.77.0"
TRIVY_ASSET="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
TRIVY_SHA="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"

OSV_VERSION="2.7.1"
OSV_ASSET="osv-scanner_linux_amd64"
OSV_SHA="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"

fetch() {
  local url="$1" dest="$2" want="$3"
  if [[ -f "$dest" ]] && [[ "$(sha256sum "$dest" | cut -d' ' -f1)" == "$want" ]]; then
    echo "  cached  $(basename "$dest")"
    return 0
  fi
  echo "  fetch   $(basename "$dest")"
  curl -sSfL --retry 3 --retry-delay 2 -o "$dest" "$url"
  local got
  got="$(sha256sum "$dest" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    rm -f "$dest"
    echo "  checksum mismatch for $(basename "$dest")" >&2
    echo "    expected $want" >&2
    echo "    got      $got" >&2
    return 1
  fi
  echo "  sha256  ok"
}

echo "gitleaks ${GITLEAKS_VERSION}"
fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_ASSET}" \
  "$CACHE/$GITLEAKS_ASSET" "$GITLEAKS_SHA"
tar -xzf "$CACHE/$GITLEAKS_ASSET" -C "$CACHE" --no-same-owner gitleaks
install -m 0755 "$CACHE/gitleaks" "$BIN/gitleaks"

echo "trivy ${TRIVY_VERSION}"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TRIVY_ASSET}" \
  "$CACHE/$TRIVY_ASSET" "$TRIVY_SHA"
tar -xzf "$CACHE/$TRIVY_ASSET" -C "$CACHE" --no-same-owner trivy
install -m 0755 "$CACHE/trivy" "$BIN/trivy"

echo "osv-scanner ${OSV_VERSION}"
fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/${OSV_ASSET}" \
  "$CACHE/$OSV_ASSET" "$OSV_SHA"
install -m 0755 "$CACHE/$OSV_ASSET" "$BIN/osv-scanner"

echo
echo "installed into $BIN"
"$BIN/gitleaks" version
"$BIN/trivy" --version | head -1
"$BIN/osv-scanner" --version
