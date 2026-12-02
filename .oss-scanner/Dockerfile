# Builds rustjunosmcp for the OSS Scanner. Network is available through
# `cargo fetch`; everything after CARGO_NET_OFFLINE runs without it.
# The image matches rust-toolchain.toml so rustup has nothing to download later.
FROM rust:1.100.0-trixie

ENV DEBIAN_FRONTEND=noninteractive

# build-essential, clang and cmake cover aws-lc-sys/ring; pkg-config for -sys crates.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4

ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    RUSTUP_TOOLCHAIN=1.100.0 \
    RUSTFLAGS="-C force-frame-pointers=yes"

# Fetch every git and registry dependency (mecmcp crates, rustnetconf) up front.
# Retry: a transient DNS or TLS failure should not fail the whole build.
RUN for attempt in 1 2 3 4 5; do cargo fetch --locked && exit 0; sleep 5; done; exit 1

ENV CARGO_NET_OFFLINE=true

# Default features (tls, srx) plus the one opt-in feature, for every member and test target.
RUN cargo build --locked --workspace --all-targets --all-features

# Junos-only build, as CI does.
RUN cargo build --locked -p rust-junosmcp --no-default-features

# Tests as CI runs them. They use loopback fake NETCONF/SSH servers only;
# the real-device integration test is #[ignore]d and stays skipped.
RUN cargo test --locked --workspace --all-features && \
    cargo test --locked -p rust-junosmcp --no-default-features
