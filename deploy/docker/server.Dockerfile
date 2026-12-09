# kubeify-server: static musl binary on distroless/static, non-root (uid 65532),
# with the dashboard (the web app's static export, web/out) in
# /usr/share/kubeify/web: the server serves it next to the API, so no Node.js
# runs in production (crates/server/src/http/ui.rs).
#
# Where the binary comes from (build arg BIN_SOURCE):
#   build     (default) compile from source inside this build. Local/dev use.
#   prebuilt  copy <arch>/kubeify-server from the named build context "dist".
#             The release workflow uses this so the image carries exactly the
#             same bytes as the signed release binary.
#
#   docker buildx build -f deploy/docker/server.Dockerfile -t kubeify-server:dev .
#   docker buildx build -f deploy/docker/server.Dockerfile \
#     --build-arg BIN_SOURCE=prebuilt --build-context dist=dist/docker \
#     --platform linux/amd64,linux/arm64 .
#
# Base images are pinned by digest (Docker Hub images through mirror.gcr.io:
# same digests, no anonymous pull rate limits). Bump tag and digest together
# (`docker buildx imagetools inspect <image>:<tag>`); Dependabot proposes
# updates for the gcr.io base.

ARG BIN_SOURCE=build

# --- the dashboard (static export; the same files on every platform) ----------
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/node:24-trixie-slim@sha256:83079001d4ca6bf276035aa1c7b819b9542fc87a858a4fdc52ccc014bbf92143 AS web
# Matches web/package.json "packageManager".
ARG PNPM_VERSION=11.28.12
ENV CI=1 \
    NEXT_TELEMETRY_DISABLED=1 \
    npm_config_fund=false \
    npm_config_audit=false
RUN npm install -g "pnpm@${PNPM_VERSION}"
WORKDIR /app/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=kubeify-pnpm-store,target=/pnpm-store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir /pnpm-store
COPY web/ ./
ARG SOURCE_DATE_EPOCH=0
# Next.js build ID (web/next.config.ts): the commit, so a given commit always
# produces identical output. There is no .git in the build context; without it
# the build uses a fixed "kubeify-dev" ID.
ARG KUBEIFY_GIT_COMMIT=
ARG KUBEIFY_BUILD_ID=${KUBEIFY_GIT_COMMIT}
RUN KUBEIFY_BUILD_ID="${KUBEIFY_BUILD_ID}" pnpm build \
 && node scripts/precompress.mjs out

# --- from source (native build for the target platform) ---------------------
FROM mirror.gcr.io/library/rust:1.100.0-alpine@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
# The image's toolchain is the pinned one; skip rust-toolchain.toml's extra
# components/targets (not needed to build).
ENV RUSTUP_TOOLCHAIN=1.100.0 \
    CARGO_TERM_COLOR=never \
    SQLX_OFFLINE=true
COPY . .
ARG SOURCE_DATE_EPOCH=0
ARG KUBEIFY_GIT_COMMIT=unknown
RUN --mount=type=cache,id=kubeify-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=kubeify-server-target,target=/src/target,sharing=locked \
    RUSTFLAGS="--remap-path-prefix=/src=/kubeify --remap-path-prefix=/usr/local/cargo=/cargo" \
    cargo build --release --locked -p kubeify-server \
 && mkdir -p /out \
 && cp target/release/kubeify-server /out/kubeify-server

# --- prebuilt release binary ---------------------------------------------------
FROM scratch AS prebuilt
ARG TARGETARCH
COPY --from=dist ${TARGETARCH}/kubeify-server /out/kubeify-server

FROM ${BIN_SOURCE} AS bin

# --- runtime -------------------------------------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime-base

FROM runtime-base
ARG VERSION=dev
ARG KUBEIFY_GIT_COMMIT=unknown
LABEL org.opencontainers.image.title="kubeify-server" \
      org.opencontainers.image.description="Kubeify control plane" \
      org.opencontainers.image.source="https://github.com/elitaxis/kubeify" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${KUBEIFY_GIT_COMMIT}"
COPY --from=bin --chmod=0755 /out/kubeify-server /usr/local/bin/kubeify-server
# Owned by root, read-only for the server (server.web_root's default).
COPY --from=web /app/web/out /usr/share/kubeify/web
# Writable data dir owned by the runtime user (named volumes inherit it).
COPY --from=runtime-base --chown=65532:65532 /home/nonroot /var/lib/kubeify
USER 65532:65532
EXPOSE 8080
# The API binds 127.0.0.1 by default; runners (the kubeify installer, the dev
# compose file) set KUBEIFY_SERVER_LISTEN for the isolated container network.
# `kubeify-server healthcheck` probes GET /readyz on that same address (from
# the same config/env as `serve`; 0.0.0.0 is probed on 127.0.0.1) and exits
# 0/1 silently-on-success, so no shell or curl is needed in distroless. The
# start period covers first-boot migrations. The installer sets an equivalent
# check explicitly and still verifies /api/v1/ready through Traefik at the end.
HEALTHCHECK --interval=10s --timeout=5s --start-period=240s --retries=3 \
    CMD ["/usr/local/bin/kubeify-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/kubeify-server"]
CMD ["serve"]
