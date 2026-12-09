# syntax=docker/dockerfile:1
#
# The Linux binaries of a release (docs/releasing.md §6), built by
# .github/workflows/release-linux.yml and exported with
# `docker build --target export --output type=local,dest=<dir>`; no image is
# kept. Inside the same pinned rust image as the root Dockerfile: Debian 12,
# so glibc 2.36 is the floor of every binary it builds.
#
# No compile cache: a fat-LTO release build with one codegen unit gets
# nothing from one, and the build sees no token (docs/releasing.md §6).
# deploy/linux/Dockerfile.dockerignore replaces the root .dockerignore for
# this build, because the root one leaves out skill/.

# The root Dockerfile's image, digest included; raise them together.
FROM rust:1.98.1-slim-bookworm@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730 AS build
WORKDIR /src
# What the build reads: the workspace manifests, crates/, and skill/,
# which klav-cli and klav-forward embed with include_str!.
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY skill skill
# The server tarball's systemd unit and example configuration (ADR 0048 §5.2),
# and the private bridge's unit (ADR 0058 §5.1).
COPY deploy/server/klav-server.service deploy/server/server.toml.example deploy/server/
COPY deploy/bridge/klav-bridge.service deploy/bridge/
# The Mac app's release settings for its helpers (scripts/macos/build-app.sh):
# stripped, fat LTO, one codegen unit. /out gets the public tarball's three
# binaries; the server tarball's klav-server with its systemd unit and example
# configuration; the sandbox binaries (not part of a release); and dist/'s
# four forwarder/bridge folders, x86_64 and aarch64. glibc.txt records the
# newest glibc symbol version each binary needs.
#
# The commit and its committer time (Unix seconds), from the workflow's
# --build-arg: the build identity that `klav --version`, `klavd --version`,
# `klav-forward --version`, `klav-proxy --version` and `klav-server --version`
# print (crates/klav-daemon/build.rs). The source here has no .git, so
# without them the binaries say "commit unknown". Declared last, right before
# the build, so the layers above stay cached across commits;
# RUN sees each ARG as an environment variable of the same name.
# The arm64 forwarder and bridge cross-compile in the same Debian 12 image,
# so their floor is the same glibc 2.36. QEMU is not needed (and is not
# installed on every runner); aws-lc-rs and the build scripts still run as
# x86_64 host programs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils-aarch64-linux-gnu gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add aarch64-unknown-linux-gnu

ARG KLAV_BUILD_COMMIT
ARG KLAV_BUILD_COMMIT_TIME
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --target x86_64-unknown-linux-gnu \
        -p klav-cli -p klav-daemon -p klav-forward -p klav-proxy -p klav-server -p klav-bridge \
        --bin klav --bin klavd --bin klav-native-host --bin klav-forward --bin klav-proxy \
        --bin klav-server --bin klav-bridge \
        --config 'profile.release.strip="symbols"' \
        --config 'profile.release.lto="fat"' \
        --config 'profile.release.codegen-units=1' \
    && CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
        cargo build --release --locked --target aarch64-unknown-linux-gnu \
        -p klav-forward -p klav-bridge --bin klav-forward --bin klav-bridge \
        --config 'profile.release.strip="symbols"' \
        --config 'profile.release.lto="fat"' \
        --config 'profile.release.codegen-units=1' \
    && mkdir -p /out/klav-linux-x86_64 /out/klav-server-linux-x86_64 /out/sandbox \
        /out/dist/klav-forward-linux-x86_64 /out/dist/klav-forward-linux-aarch64 \
        /out/dist/klav-bridge-linux-x86_64 /out/dist/klav-bridge-linux-aarch64 \
    && cp target/x86_64-unknown-linux-gnu/release/klav target/x86_64-unknown-linux-gnu/release/klavd target/x86_64-unknown-linux-gnu/release/klav-native-host /out/klav-linux-x86_64/ \
    && cp target/x86_64-unknown-linux-gnu/release/klav-server /out/klav-server-linux-x86_64/ \
    && install -m 0644 deploy/server/klav-server.service deploy/server/server.toml.example \
        /out/klav-server-linux-x86_64/ \
    && cp target/x86_64-unknown-linux-gnu/release/klav-forward target/x86_64-unknown-linux-gnu/release/klav-proxy /out/sandbox/ \
    && cp target/x86_64-unknown-linux-gnu/release/klav-forward /out/dist/klav-forward-linux-x86_64/ \
    && cp target/aarch64-unknown-linux-gnu/release/klav-forward /out/dist/klav-forward-linux-aarch64/ \
    && cp target/x86_64-unknown-linux-gnu/release/klav-bridge /out/dist/klav-bridge-linux-x86_64/ \
    && cp target/aarch64-unknown-linux-gnu/release/klav-bridge /out/dist/klav-bridge-linux-aarch64/ \
    && install -m 0644 deploy/bridge/klav-bridge.service /out/dist/klav-bridge-linux-x86_64/ \
    && install -m 0644 deploy/bridge/klav-bridge.service /out/dist/klav-bridge-linux-aarch64/ \
    && for spec in x86_64:objdump aarch64:aarch64-linux-gnu-objdump; do \
        arch=${spec%%:*}; tool=${spec#*:}; \
        for bin in /out/klav-linux-x86_64/* /out/klav-server-linux-x86_64/klav-server /out/sandbox/* /out/dist/*/*; do \
            [ -f "$bin" ] || continue; \
            case "$bin" in */klav-bridge.service) continue ;; esac; \
            case "$bin" in */klav-forward-linux-aarch64/*|*/klav-bridge-linux-aarch64/*) [ "$arch" = aarch64 ] || continue ;; \
            *) [ "$arch" = x86_64 ] || continue ;; esac; \
            printf '%s/%s %s\n' "$arch" "$(basename "$bin")" \
                "$($tool -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1)"; \
        done; \
    done > /out/glibc.txt \
    && cat /out/glibc.txt

FROM scratch AS export
COPY --from=build /out/ /
