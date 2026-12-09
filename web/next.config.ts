import { execFileSync } from "node:child_process"

import type { NextConfig } from "next"

const apiUrl = process.env.KUBEIFY_API_URL ?? "http://127.0.0.1:8080"
const isDev = process.env.NODE_ENV === "development"
// The design gallery (/_gallery) is built only in development or with KUBEIFY_GALLERY=1.
// Its routes use the .gallery.tsx extension, so release builds never see them as pages.
const galleryEnabled = isDev || process.env.KUBEIFY_GALLERY === "1"

/** Build ID used when neither KUBEIFY_BUILD_ID nor git is available. */
const DEV_BUILD_ID = "kubeify-dev"
const BUILD_ID_RE = /^[A-Za-z0-9._-]{1,64}$/

/**
 * Deterministic build ID so the same commit always yields the same `.next`
 * output (and so reproducible images): `KUBEIFY_BUILD_ID` (set by the image
 * build / release workflow), else the current git commit, else a fixed value.
 * Next.js would otherwise generate a random ID per build.
 */
function buildId(): string {
  const fromEnv = process.env.KUBEIFY_BUILD_ID?.trim()
  if (fromEnv) {
    if (!BUILD_ID_RE.test(fromEnv)) {
      throw new Error(`KUBEIFY_BUILD_ID must match ${BUILD_ID_RE} (got "${fromEnv}")`)
    }
    return fromEnv
  }
  try {
    const commit = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: process.cwd(),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
    }).trim()
    if (BUILD_ID_RE.test(commit)) return commit
  } catch {
    // No git (e.g. inside an image build without .git): fall through.
  }
  return DEV_BUILD_ID
}

const nextConfig: NextConfig = {
  // A static export (out/), served by kubeify-server; no Node.js server in production. `next dev` keeps the
  // regular server so it can proxy /api to the Rust API (rewrites don't exist in an export).
  output: isDev ? undefined : "export",
  poweredByHeader: false,
  pageExtensions: galleryEnabled ? ["tsx", "ts", "gallery.tsx"] : ["tsx", "ts"],
  reactStrictMode: true,
  typedRoutes: true,
  allowedDevOrigins: ["127.0.0.1", "localhost"],
  generateBuildId: async () => buildId(),
  // In production kubeify-server serves the API and the pages on one origin, so only dev proxies /api (an
  // export has no rewrites, so the key exists only in development).
  ...(isDev ? { rewrites: async () => [{ source: "/api/:path*", destination: `${apiUrl}/api/:path*` }] } : {}),
}

export default nextConfig
