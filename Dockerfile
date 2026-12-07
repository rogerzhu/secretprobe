# syntax=docker/dockerfile:1
# Multi-stage build for the Rust port of entropy.
#
# Builder uses rust:alpine, whose toolchain targets musl — the resulting
# binary is fully static, so the runtime stage can be an empty `scratch`
# image (~2 MB total). The weak-password dictionary is compiled in, so no
# data files need to be shipped.
#
# Build (architecture is handled by the base image variants):
#   docker build -t secretprobe:local .
# Run:
#   docker run --rm -v "$PWD":/data -w /data secretprobe:local -top 10 .

FROM rust:alpine AS builder
WORKDIR /build

# Dependency layer first: cached across source-only changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Real source; [profile.release] strip=true in Cargo.toml strips the binary.
# NOTE: docker COPY preserves source mtimes, which can be OLDER than the
# dependency-layer build above — cargo would then consider the dummy binary
# up to date and skip the rebuild. Touch the files to force it.
COPY src ./src
RUN find src -type f -exec touch {} + && cargo build --release

FROM scratch
COPY --from=builder /build/target/release/secretprobe /secretprobe
ENTRYPOINT ["/secretprobe"]