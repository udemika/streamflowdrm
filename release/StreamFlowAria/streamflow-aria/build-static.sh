#!/usr/bin/env bash
set -euo pipefail

# Builds a static x86_64-unknown-linux-musl release binary (or native fallback)
TARGET="x86_64-unknown-linux-musl"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Error: cargo not found. Install Rust from https://rustup.rs" >&2
  exit 1
fi

if [ "$(uname -m)" = "x86_64" ] && rustup target add "$TARGET" >/dev/null 2>&1; then
  if command -v musl-gcc >/dev/null 2>&1; then
    export CC_x86_64_unknown_linux_musl=musl-gcc
  fi
  export RUSTFLAGS="-C target-feature=+crt-static"
  echo "[*] Building static release binary for $TARGET ..."
  if cargo build --release --target "$TARGET"; then
    cp -f "target/$TARGET/release/streamflow-aria" ./streamflow-aria
    chmod 755 ./streamflow-aria
    echo "[+] Built static binary: $SCRIPT_DIR/streamflow-aria"
    ls -lh ./streamflow-aria
    exit 0
  fi
fi

echo "[*] Building native release binary ..."
cargo build --release
cp -f target/release/streamflow-aria ./streamflow-aria
chmod 755 ./streamflow-aria
echo "[+] Built native binary: $SCRIPT_DIR/streamflow-aria"
ls -lh ./streamflow-aria
