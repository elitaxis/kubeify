import { defineConfig, devices } from "@playwright/test"

// The core flows in a browser against a real runtime: kubeify-server, a real agent on the local Docker
// Engine (enrolled with the join command from the UI), the GitHub mock and MinIO. One serial project,
// started from a fresh install (its own backend, ports and state directory: tests/core-flows/support).
//   pnpm test:e2e:core
// Ports: E2E_PORT (dashboard, default 3300; a proxy to the server like Traefik), E2E_API_PORT
// (default 18280). State lives in $TMPDIR/kubeify-core-flows. See docs/testing/core-flows.md.
const port = Number(process.env.E2E_PORT ?? 3300)
const apiPort = Number(process.env.E2E_API_PORT ?? 18280)
// localhost, not 127.0.0.1: the server's public URL uses it (cookies, the GitHub manifest's redirect).
const baseURL = `http://localhost:${port}`
process.env.E2E_BASE_URL = baseURL
process.env.E2E_API_PORT = String(apiPort)

export default defineConfig({
  testDir: "./tests/core-flows",
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  // One fresh install per run: a retry would start from a half-finished state.
  retries: 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  // Image pulls and rollouts against a real Docker Engine: generous, but bounded.
  timeout: 300_000,
  expect: { timeout: 15_000 },
  globalSetup: "./tests/core-flows/support/global-setup.ts",
  // Apart from the main suite's results (both can run from one checkout).
  outputDir: "test-results/core-flows",
  use: {
    baseURL,
    trace: "retain-on-failure",
    // The GitHub mock serves HTTPS with a certificate from a throwaway CA.
    ignoreHTTPSErrors: true,
  },
  projects: [
    {
      name: "core-flows",
      testMatch: /\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } },
    },
  ],
  webServer: {
    command: process.env.E2E_SKIP_BUILD ? "node scripts/e2e-serve.mjs" : "KUBEIFY_GALLERY=1 pnpm build && node scripts/e2e-serve.mjs",
    // The proxy itself: kubeify-server (pages and API) starts in the global setup, after the build.
    url: `${baseURL}/__e2e/ready`,
    env: { PORT: String(port), E2E_API_PORT: String(apiPort), NEXT_TELEMETRY_DISABLED: "1", KUBEIFY_GALLERY: "1" },
    reuseExistingServer: false,
    timeout: 240_000,
  },
})
