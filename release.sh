#!/usr/bin/env bash
# Build distributable release artifacts for all supported platforms.
#
# Outputs to dist/:
#   secretprobe-<version>-<triple>.tar.gz   one per platform (binary + README en/zh + LICENSE)
#   secretprobe-<version>-checksums.txt     SHA-256 of every tarball
#   secretprobe-docker-<version>.tar.gz  Docker image export (when Docker is up)
#
# Linux artifacts are musl static binaries built inside rust:alpine containers
# (amd64 natively, arm64 natively on Apple Silicon). macOS cross-targets use
# rustup. Steps that need a missing toolchain are skipped with a note, so the
# script always produces whatever the current machine can.
set -euo pipefail
cd "$(dirname "$0")"

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
DIST=dist
rm -rf "$DIST"
mkdir -p "$DIST"

echo "==> secretprobe ${VERSION}: release build"

# Sanity gate: never ship a broken build.
cargo test --release --quiet

pack() {
    # pack <triple> <binary-path>
    local triple=$1 bin=$2
    local name="secretprobe-${VERSION}-${triple}"
    local stage="${DIST}/stage"
    rm -rf "$stage"
    mkdir -p "$stage"
    cp "$bin" "$stage/secretprobe"
    cp README.md README.zh-CN.md LICENSE "$stage/"
    tar -czf "${DIST}/${name}.tar.gz" -C "$stage" secretprobe README.md README.zh-CN.md LICENSE
    rm -rf "$stage"
    echo "    ${DIST}/${name}.tar.gz ($(du -h "${DIST}/${name}.tar.gz" | cut -f1))"
}

# ---------- macOS (host + cross) ----------
HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
    arm64)  HOST_TRIPLE=aarch64-apple-darwin ;;
    x86_64) HOST_TRIPLE=x86_64-apple-darwin ;;
    *)      echo "unsupported host arch: $HOST_ARCH" >&2; exit 1 ;;
esac

echo "==> macOS ${HOST_TRIPLE} (host)"
cargo build --release
pack "$HOST_TRIPLE" "target/release/secretprobe"

CROSS_TRIPLE=x86_64-apple-darwin
[ "$HOST_ARCH" = "x86_64" ] && CROSS_TRIPLE=aarch64-apple-darwin
if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "$CROSS_TRIPLE"; then
        rustup target add "$CROSS_TRIPLE"
    fi
    echo "==> macOS ${CROSS_TRIPLE} (cross)"
    cargo build --release --target "$CROSS_TRIPLE"
    pack "$CROSS_TRIPLE" "target/${CROSS_TRIPLE}/release/secretprobe"
else
    echo "==> rustup unavailable — skipping macOS cross-target"
fi

# ---------- Linux (musl static, via Docker) ----------
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    # A named volume keeps the cargo registry between container runs.
    for plat in amd64 arm64; do
        case "$plat" in
            amd64) TRIPLE=x86_64-unknown-linux-musl ;;
            arm64) TRIPLE=aarch64-unknown-linux-musl ;;
        esac
        echo "==> Linux ${TRIPLE} (docker rust:alpine ${plat})"
        docker run --rm --platform "linux/${plat}" \
            -v "$PWD":/src -w /src \
            -e CARGO_HOME=/cargo -v entropy-cargo-cache:/cargo \
            rust:alpine \
            cargo build --release --target "$TRIPLE"
        pack "$TRIPLE" "target/${TRIPLE}/release/secretprobe"
    done

    echo "==> Docker image export"
    docker build -q -t secretprobe:local . >/dev/null
    docker save secretprobe:local | gzip > "${DIST}/secretprobe-docker-${VERSION}.tar.gz"
    echo "    ${DIST}/secretprobe-docker-${VERSION}.tar.gz"
else
    echo "==> Docker unavailable — skipping Linux artifacts and image export"
fi

# ---------- checksums ----------
( cd "$DIST" && shasum -a 256 *.tar.gz > "secretprobe-${VERSION}-checksums.txt" )
echo "==> done:"
ls -1 "$DIST"