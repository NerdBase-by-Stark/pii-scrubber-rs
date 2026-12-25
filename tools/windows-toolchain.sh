#!/bin/sh
# Install the Windows build route (decision Q7, spec 15) for this user only: Zig under
# work/toolchains/, the Rust Windows target and cargo-zigbuild. No sudo, nothing outside
# this project, ~/.cargo and ~/.rustup. Safe to run again: a part already there is kept.
set -eu
ZIG_VERSION=0.17.1
ZIG_HOST=aarch64-linux
# from https://ziglang.org/download/index.json (0.17.1, aarch64-linux)
ZIG_SHA256=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795
ZIGBUILD_VERSION=0.25.1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TC="$ROOT/work/toolchains"
ZIG_DIR="$TC/zig-$ZIG_HOST-$ZIG_VERSION"
export PATH="$HOME/.cargo/bin:$PATH"

if [ ! -x "$ZIG_DIR/zig" ]; then
    mkdir -p "$TC/downloads"
    tarball="$TC/downloads/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
    curl -sSfL -o "$tarball" "https://ziglang.org/download/$ZIG_VERSION/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
    echo "$ZIG_SHA256  $tarball" | sha256sum -c -
    tar -xJf "$tarball" -C "$TC"
fi
echo "zig $("$ZIG_DIR/zig" version)"

rustup target add x86_64-pc-windows-gnu
if [ "$(cargo-zigbuild --version 2>/dev/null)" != "cargo-zigbuild $ZIGBUILD_VERSION" ]; then
    cargo install --locked -j 4 cargo-zigbuild --version "$ZIGBUILD_VERSION"
fi
cargo-zigbuild --version
