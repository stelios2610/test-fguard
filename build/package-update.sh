#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION="${1:-}"
OUT_ZIP="${2:-}"

if [ -z "$VERSION" ] || [ -z "$OUT_ZIP" ]; then
  echo "Usage: build/package-update.sh <version> <out-zip>" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
ROOT="${STAGE}/fguard-${VERSION}"
mkdir -p "$ROOT"

copy() {
  cp -a "${PROJECT_DIR}/$1" "${ROOT}/$1"
}

copy build
copy core
copy db
copy web
copy resources
copy README.md
copy SECURITY.md
copy version.json
copy requirements.txt
copy main.py
copy install.sh
copy sign_update.py

find "$STAGE" -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
find "$STAGE" -type f -name '*.pyc' -delete 2>/dev/null || true

(cd "$STAGE" && zip -qr "$OUT_ZIP" "fguard-${VERSION}")
rm -rf "$STAGE"
