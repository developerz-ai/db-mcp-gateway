# syntax=docker/dockerfile:1.7

# Base images are pinned by multi-arch index digest, not just tag: a tag is
# mutable, so the same commit could build on different bases. Bump the tag and
# digest together (`docker buildx imagetools inspect <image>:<tag>`).

# ---- chef-bin ----
# The prebuilt cargo-chef release binary, verified by checksum, instead of
# `cargo install` compiling it from source on every builder-cache miss.
# Both arches are fetched because `ADD --checksum` takes a literal; the
# build's own arch is picked by TARGETARCH. busybox only unpacks the .tar.xz
# (the rust slim image ships no xz).
FROM busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS chef-bin
ARG TARGETARCH
ADD --checksum=sha256:ff390181459f53c787a496c4ee9a52d8c9c7975ab8d02c8dbd1a0fa1626171f4 \
    https://github.com/LukeMathWalker/cargo-chef/releases/download/v0.1.77/cargo-chef-x86_64-unknown-linux-gnu.tar.xz \
    /dl/amd64.tar.xz
ADD --checksum=sha256:64cd1b405894f587a461a0dd0f60127330b1ebd204fd46b1a36fb0ff6da157e0 \
    https://github.com/LukeMathWalker/cargo-chef/releases/download/v0.1.77/cargo-chef-aarch64-unknown-linux-gnu.tar.xz \
    /dl/arm64.tar.xz
RUN tar -xJf "/dl/${TARGETARCH}.tar.xz" -C /dl --strip-components=1

# ---- chef ----
# Matches rust-toolchain.toml exactly. When the two drift, the toolchain file
# wins and rustup re-downloads inside the builder on every cache miss — bump
# both together.
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS chef
COPY --from=chef-bin /dl/cargo-chef /usr/local/cargo/bin/cargo-chef
WORKDIR /src

# ---- planner ----
# Produces a dependency-only recipe. `prepare` normalises the manifest — the
# package's own version is masked — so the recipe changes when a *dependency*
# changes, and not when `version = "1.5.0"` is bumped for a release.
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ---- builder ----
# `cook` compiles dependencies only. Because the recipe is version-masked, a
# release version bump no longer invalidates this layer. Previously every `v*`
# tag rebuilt the whole dependency graph: the dummy-main trick was fed by
# `COPY Cargo.toml`, so bumping the version busted that layer and everything
# below it.
#
# BuildKit `--mount=type=cache` is deliberately NOT used. CI caches with
# `cache-to: type=gha`, which does not persist cache mounts
# (moby/buildkit#2370, docker/build-push-action#1011), so mounts would help
# only local rebuilds while tempting us to drop the layer split that actually
# carries between CI runs. Keeping this layer *valid* is the win.
#
# A gha-cache miss cold-fetches the whole graph in one shot, and crates.io
# drops connections in bursts: run 43362461536 lost the amd64 build 19 s in on
# a single reset (h2 0.4.16, curl [56], exit 101) while arm64 built the same
# recipe green. Retries stay inside one RUN so cargo resumes from crates
# already downloaded (CARGO_NET_RETRY widens cargo's own budget, default 3);
# the final attempt still exits 1, so a persistent error keeps failing.
FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
ENV CARGO_NET_RETRY=10
RUN for attempt in 1 2 3 4 5; do \
      if cargo chef cook --release --recipe-path recipe.json; then \
        break; \
      elif [ "$attempt" = 5 ]; then \
        exit 1; \
      else \
        echo "cargo chef cook failed on attempt $attempt/5; retrying" >&2; \
        sleep 15; \
      fi; \
    done

COPY . .
# Keyed on the build context alone: a commit that changes none of it reuses
# this layer. GIT_SHA is set in the runtime stage for that reason; here, every
# commit recompiled the crate to write its own SHA into the binary.
RUN cargo build --release --locked

# ---- runtime ----
# Distroless Debian 13 (nonroot, glibc). The previous pin (sha256:29ee7076...) shipped
# libc6 2.41-12+deb13u5 and libssl3t64 3.5.9-1~deb13u1, whose HIGH CVE-2026-136270,
# CVE-2026-107494 and CVE-2026-124709 fail the pinned weekly Trivy scan (weekly.yml).
# If these CVEs appear in a scan of `:latest` and its published index is confirmed
# to predate this pin, a release is needed: `:latest` only moves on a v* tag
# (release.yml). Other scan findings need their own investigation.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
WORKDIR /app

COPY --from=builder /src/target/release/db-mcp-gateway /usr/local/bin/db-mcp-gateway
# Reference copy. The live config is mounted at /etc/gateway/config.yml.
COPY --from=builder /src/config/example.yaml /etc/gateway/example.yaml

# Canonical config path. Supplied via the --config env fallback (clap), so a
# bare `docker run -v ./config.yml:/etc/gateway/config.yml ...` boots, while
# extra CLI flags still compose and an explicit `--config <path>` overrides.
ENV DB_MCP_GATEWAY_CONFIG=/etc/gateway/config.yml
# The binary's own default is loopback (safe for a dev `cargo run`); in a
# container loopback is unreachable, so the image listens on all interfaces.
# METRICS_BIND keeps its loopback default: set `0.0.0.0:9090` to scrape, and
# fence that port to the Prometheus namespace.
ENV GATEWAY_BIND=0.0.0.0:8443
# The commit this image was built from: `build_info{git_sha}` and `--check
# --json` read it at run time (src/startup/metrics/loaded.rs). Last, so a new
# SHA invalidates no layer.
ARG GIT_SHA=unknown
ENV GIT_SHA=${GIT_SHA}

EXPOSE 8443
USER nonroot

ENTRYPOINT ["/usr/local/bin/db-mcp-gateway"]
