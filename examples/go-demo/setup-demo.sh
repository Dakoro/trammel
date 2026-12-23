#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TARGET_DIR="${1:-$SCRIPT_DIR/.demo-repo}"

rm -rf "$TARGET_DIR"
mkdir -p "$TARGET_DIR"
cp -R "$SCRIPT_DIR/src/." "$TARGET_DIR/"

git -C "$TARGET_DIR" init -b main >/dev/null
git -C "$TARGET_DIR" config user.email "demo@trammel.local"
git -C "$TARGET_DIR" config user.name "Trammel Demo"
git -C "$TARGET_DIR" add -A
git -C "$TARGET_DIR" commit -m "initial go-demo baseline" >/dev/null

echo "Initialized demo git repository at $TARGET_DIR"
