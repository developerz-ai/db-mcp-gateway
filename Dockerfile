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
FROM busybox:1.38.0-musl@sha256:d08c8fa1bd2ff48a2e28bab531d5076edf66eed42730a526557206210ebe529c AS chef-bin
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
#
# CARGO_FLAGS is for ci.yml's `image-check` alone, whose image nobody runs. What
# is published is built without it (test_ci_workflow.py). Declared below the
# dependencies, or their layer in main's cache would not serve that job.
ARG CARGO_FLAGS=
RUN cargo build --release --locked ${CARGO_FLAGS}

# ---- libgcc ----
# The one library the binary links that the runtime base below lacks.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS cc

# ---- runtime ----
# Distroless Debian 13 (nonroot, glibc) without OpenSSL: the binary links glibc
# and libgcc_s, and its TLS is aws-lc, compiled in. The `cc` variant also ships
# libssl, libstdc++, libgomp, zlib and zstd, which nothing here loads and the
# weekly Trivy scan (weekly.yml) reports on: an earlier pin of it failed on
# libssl3t64 3.5.9-1~deb13u1 and libc6 2.41-12+deb13u5 (HIGH CVE-2026-136270,
# CVE-2026-107494, CVE-2026-124709). Bump both digests together, so that
# libgcc_s matches its glibc. A finding on `:latest` that this pin already
# fixes needs a release: `:latest` only moves on a v* tag (release.yml).
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
# To /usr/lib, which the loader searches on every architecture, and with its
# package record, or a scanner would not know the library is there.
COPY --from=cc /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=cc /var/lib/dpkg/status.d/libgcc-s1* /var/lib/dpkg/status.d/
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

# glibc raises this threshold up to 32 MiB as large buffers are freed, and from
# then on keeps such buffers per thread instead of giving them back to the
# system. ANSWER_MEMORY_MIB (spec 03 §Resource safety) counts on them going back.
ENV MALLOC_MMAP_THRESHOLD_=1048576
# Smaller buffers come from heaps that keep what is freed, by default up to
# eight for every CPU. Many answers of tiny values at once then outgrow a
# 512 MiB container; with two heaps they do not, for a few percent of latency.
ENV MALLOC_ARENA_MAX=2
# The MCP registry lists an image only under the server name that its label
# gives (server.json). In here, so every architecture has it from the build:
# release.yml re-tags the image and never relabels it.
LABEL io.modelcontextprotocol.server.name="io.github.developerz-ai/db-mcp-gateway"
# The commit this image was built from: `build_info{git_sha}` and `--check
# --json` read it at run time (src/startup/metrics/loaded.rs). Last, so a new
# SHA invalidates no layer.
ARG GIT_SHA=unknown
ENV GIT_SHA=${GIT_SHA}

EXPOSE 8443
USER nonroot

ENTRYPOINT ["/usr/local/bin/db-mcp-gateway"]
