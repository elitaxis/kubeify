import { defineConfig, devices } from "@playwright/test"
import { ownerStatePath } from "./tests/e2e/support/backend"

const port = Number(process.env.E2E_PORT ?? 3100)
// localhost, not 127.0.0.1: passkeys need a domain name, and the server's public URL uses it.
const baseURL = `http://localhost:${port}`

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  // Flows run axe in both themes and capture four screenshots per screen.
  timeout: 90_000,
  // The real API runs against a throwaway Postgres container (scripts/e2e-backend.mjs).
  globalSetup: "./tests/e2e/support/global-setup.ts",
  globalTeardown: "./tests/e2e/support/global-teardown.ts",
  use: {
    baseURL,
    trace: "retain-on-failure",
  },
  projects: [
    // First run: setup in the UI, TOTP enrollment and sign-in with it. Leaves a signed-in owner session behind.
    { name: "first-run", testMatch: /first-run\.setup\.ts$/, use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } } },
    {
      name: "chromium",
      dependencies: ["first-run"],
      testIgnore: [/first-run\.setup\.ts$/, /phase-3\//, /phase-4\//, /phase-5\//],
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 3 adds a (fake, agentless) server to the pool so resources can be placed; it runs after the
    // suite above, whose empty-pool checks would otherwise see it.
    {
      name: "phase-3",
      // E2E_PHASE3_ONLY=1 with --project=phase-3 skips the main suite while iterating on these tests.
      dependencies: process.env.E2E_PHASE3_ONLY ? ["first-run"] : ["chromium"],
      testMatch: /phase-3\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 4: GitHub settings, deploy controls and approvals. Runs after Phase 3 (it adds its own agentless server).
    {
      name: "phase-4",
      // E2E_PHASE4_ONLY=1 with --project=phase-4 skips the earlier suites while iterating on these tests.
      dependencies: process.env.E2E_PHASE4_ONLY ? ["first-run"] : ["phase-3"],
      testMatch: /phase-4\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 5: domains, panel domain and generated names. Runs after Phase 4 (it adds its own agentless server).
    {
      name: "phase-5",
      // E2E_PHASE5_ONLY=1 with --project=phase-5 skips the earlier suites while iterating on these tests.
      dependencies: process.env.E2E_PHASE5_ONLY ? ["first-run"] : ["phase-4"],
      testMatch: /phase-5\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
  ],
  webServer: {
    // The suite also covers the design gallery, which only exists in builds made with KUBEIFY_GALLERY=1.
    command: process.env.E2E_SKIP_BUILD ? "node scripts/e2e-serve.mjs" : "KUBEIFY_GALLERY=1 pnpm build && node scripts/e2e-serve.mjs",
    url: `${baseURL}/login`,
    env: { PORT: String(port), NEXT_TELEMETRY_DISABLED: "1", KUBEIFY_GALLERY: "1" },
    reuseExistingServer: !process.env.CI,
    timeout: 240_000,
  },
})
