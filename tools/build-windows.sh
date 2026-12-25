#!/bin/sh
# Cross-build piiscrub-rs.exe, piiscrub-rs-llm.exe and piiscrub-rs-gui.exe for 64-bit
# Windows on this box with the Zig toolchain (decision Q7, spec 15). Install the
# toolchain first with tools/windows-toolchain.sh. Run from anywhere; output goes to
# target/x86_64-pc-windows-gnu/release/.
#
# Settings, each with its reason:
# - link-time optimisation on: without it the standard
#   program imports socket functions from WS2_32.dll that it never calls;
# - --remap-path-prefix: the builder's home folder does not ship inside the .exe;
# - -Wl,/Brepro: the PE time stamp becomes a hash of the content, so two builds of one
#   commit give the same SHA-256, which the Windows result file is bound to;
# - Zig's and cargo-zigbuild's caches inside work/, so nothing is written to ~/.cache.
#
# `tools/build-windows.sh clippy` builds nothing and runs clippy for the Windows target
# instead, with each set of features.
#
# It also builds the library's test program (piiscrub-rs-tests.exe, in its own target
# folder target/wintests), with the same settings, so the two Windows-only unit tests
# can be run on a Windows PC from the kit (audit C7-1, item 8).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W="$ROOT/work"
ZIG_DIR="$W/toolchains/zig-aarch64-linux-0.17.1"
TRIPLE=x86_64-pc-windows-gnu
if [ ! -x "$ZIG_DIR/zig" ]; then
    echo "error: Zig is not installed; run tools/windows-toolchain.sh first" >&2
    exit 1
fi
export PATH="$ZIG_DIR:$HOME/.cargo/bin:$PATH"
export ZIG_GLOBAL_CACHE_DIR="$W/cache/zig"
export XDG_CACHE_HOME="$W/cache"
export CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR="$ROOT/target"
export CARGO_PROFILE_RELEASE_LTO=true
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="--remap-path-prefix=$HOME/.cargo/registry/src=/cargo --remap-path-prefix=$HOME/.rustup=/rustup --remap-path-prefix=$ROOT=/src -C link-arg=-Wl,/Brepro"

cd "$ROOT"
if [ "${1:-}" = clippy ]; then
    # through cargo-zigbuild, which supplies the C compiler for SQLite and ring
    for f in "" gui llm llm,test-faults gui,llm,test-faults; do
        echo "clippy for $TRIPLE, features: ${f:-none}"
        cargo-zigbuild clippy --release --locked --offline -j 4 --target "$TRIPLE" \
            --all-targets --features "$f" -- -D warnings
    done
    exit
fi
cargo zigbuild --release --locked --offline -j 4 --target "$TRIPLE" --bin piiscrub-rs
cargo zigbuild --release --locked --offline -j 4 --target "$TRIPLE" --features llm --bin piiscrub-rs-llm
cargo zigbuild --release --locked --offline -j 4 --target "$TRIPLE" --features gui --bin piiscrub-rs-gui
for exe in piiscrub-rs.exe piiscrub-rs-llm.exe piiscrub-rs-gui.exe; do
    f="$CARGO_TARGET_DIR/$TRIPLE/release/$exe"
    echo "$exe $(stat -c %s "$f") bytes sha256 $(sha256sum "$f" | cut -d' ' -f1)"
done
T="$ROOT/target/wintests"
LIBTEST=$(CARGO_TARGET_DIR="$T" cargo zigbuild --release --locked --offline -j 4 --target "$TRIPLE" \
    --lib --tests --message-format=json-render-diagnostics |
    python3 -I -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["kind"] == ["lib"] and m["profile"]["test"]:
        print(m["executable"])')
cp "$LIBTEST" "$T/piiscrub-rs-tests.exe"
f="$T/piiscrub-rs-tests.exe"
echo "piiscrub-rs-tests.exe $(stat -c %s "$f") bytes sha256 $(sha256sum "$f" | cut -d' ' -f1)"
