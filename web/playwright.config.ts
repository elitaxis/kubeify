import { defineConfig, devices } from "@playwright/test"

const port = Number(process.env.E2E_PORT ?? 3100)
const baseURL = `http://127.0.0.1:${port}`

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  use: {
    baseURL,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } } }],
  webServer: {
    // The suite also covers the design gallery, which only exists in builds made with KUBEIFY_GALLERY=1.
    command: process.env.E2E_SKIP_BUILD ? "node scripts/serve.mjs" : "KUBEIFY_GALLERY=1 pnpm build && node scripts/serve.mjs",
    url: `${baseURL}/projects`,
    env: { PORT: String(port), HOSTNAME: "127.0.0.1", NEXT_TELEMETRY_DISABLED: "1", KUBEIFY_GALLERY: "1" },
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
  },
})
