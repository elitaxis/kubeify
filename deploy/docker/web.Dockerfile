# kubeify-web: Next.js standalone server on distroless Node.js, non-root.
#
#   docker buildx build -f deploy/docker/web.Dockerfile -t kubeify-web:dev \
#     --build-arg KUBEIFY_GIT_COMMIT="$(git rev-parse HEAD)" .
#
# Built natively per platform (the standalone output can contain
# platform-specific packages such as sharp), so the release builds amd64 and
# arm64 on matching runners and merges the digests.
#
# Base images are pinned by digest (Docker Hub images through mirror.gcr.io,
# same digests). The pnpm version matches web/package.json "packageManager".

FROM mirror.gcr.io/library/node:24-trixie-slim@sha256:83079001d4ca6bf276035aa1c7b819b9542fc87a858a4fdc52ccc014bbf92143 AS build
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
# Next.js build ID (web/next.config.ts): pass the commit so a given commit
# always produces identical output. There is no .git in the build context, so
# without it the build falls back to a fixed "kubeify-dev" ID (still
# deterministic, but not distinguishable between commits).
ARG KUBEIFY_GIT_COMMIT=
ARG KUBEIFY_BUILD_ID=${KUBEIFY_GIT_COMMIT}
RUN KUBEIFY_BUILD_ID="${KUBEIFY_BUILD_ID}" pnpm build \
 && mkdir -p /empty-dir

FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:8beef58914f2d015cc01f24e8b004761363b7613163049cb7b751eb475cfe5a7
ARG VERSION=dev
ARG KUBEIFY_GIT_COMMIT=unknown
LABEL org.opencontainers.image.title="kubeify-web" \
      org.opencontainers.image.description="Kubeify dashboard" \
      org.opencontainers.image.source="https://github.com/elitaxis/kubeify" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${KUBEIFY_GIT_COMMIT}"
WORKDIR /app
# Application files are owned by root and read-only for the runtime user, so
# a compromised process cannot modify the code it runs. Only Next.js' cache
# directory is writable (the installer also mounts a tmpfs there and runs the
# container with a read-only root filesystem).
COPY --from=build /app/web/.next/standalone ./
COPY --from=build /app/web/.next/static ./.next/static
COPY --from=build --chown=65532:65532 /empty-dir ./.next/cache
# (web/ has no public/ directory yet; copy it here when one is added.)
ENV NODE_ENV=production \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    NEXT_TELEMETRY_DISABLED=1
USER 65532:65532
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/').then(r=>process.exit(r.status<500?0:1),()=>process.exit(1))"]
CMD ["server.js"]
