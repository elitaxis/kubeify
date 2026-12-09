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
      testIgnore: [/first-run\.setup\.ts$/, /phase-3\//, /phase-4\//, /phase-5\//, /phase-6-workloads\//, /phase-6-clusters\//, /phase-8\//, /phase-8-selfupdate\//, /phase-7\//, /phase-9\//, /phase-9-mobile\//],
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
    // Phase 6 (workloads): Kubernetes-mode resource screens. The cluster endpoints are mocked (the suite has
    // no cluster); everything else uses the real API. Runs after Phase 5 (it adds its own agentless server).
    {
      name: "phase-6-workloads",
      // E2E_PHASE6W_ONLY=1 with --project=phase-6-workloads skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE6W_ONLY ? ["first-run"] : ["phase-5"],
      testMatch: /phase-6-workloads\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 6 (clusters): the Clusters view under Servers. The suite has no agents or cluster, so a k3s
    // cluster is seeded in the database; validation and refusals come from the real API.
    {
      name: "phase-6-clusters",
      // E2E_PHASE6C_ONLY=1 with --project=phase-6-clusters skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE6C_ONLY ? ["first-run"] : ["phase-6-workloads"],
      testMatch: /phase-6-clusters\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 8 (host maintenance): the server Updates tab. No agent: a detection report and an update
    // history are seeded; the agent-only endpoints (disk, prune) are answered at the network layer.
    {
      name: "phase-8",
      // E2E_PHASE8_ONLY=1 with --project=phase-8 skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE8_ONLY ? ["first-run"] : ["phase-6-clusters"],
      testMatch: /phase-8\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 8 (self-update): Settings → Updates. No release source and no agents: a release signed with a
    // key generated per run (scripts/selfupdate-fixture.mjs) is uploaded through the UI, a run history is seeded.
    {
      name: "phase-8-selfupdate",
      // E2E_PHASE8S_ONLY=1 with --project=phase-8-selfupdate skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE8S_ONLY ? ["first-run"] : ["phase-8"],
      testMatch: /phase-8-selfupdate\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 7: Backups. No agent, so nothing is ever stored: destinations, schedules and Kubeify's own
    // backup settings go through the real API; one stored backup is seeded to open the restore flow, and
    // populated states are reviewed on the gallery samples.
    {
      name: "phase-7",
      // E2E_PHASE7_ONLY=1 with --project=phase-7 skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE7_ONLY ? ["first-run"] : ["phase-8-selfupdate"],
      testMatch: /phase-7\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 9: notifications. Channels point at TEST-NET addresses or get no events; real deliveries are covered
    // by the Rust tests against mock receivers.
    {
      name: "phase-9",
      // E2E_PHASE9_ONLY=1 with --project=phase-9 skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE9_ONLY ? ["first-run"] : ["phase-7"],
      testMatch: /phase-9\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 }, storageState: ownerStatePath },
    },
    // Phase 9 (phones): every main screen at 375 px (the drawer at 360) with touch: no sideways scroll, 44 px
    // targets, axe in both themes, screenshots to docs/screenshots/phase-9/mobile/. Runs last.
    {
      name: "phase-9-mobile",
      // E2E_PHASE9M_ONLY=1 with --project=phase-9-mobile skips the earlier suites while iterating.
      dependencies: process.env.E2E_PHASE9M_ONLY ? ["first-run"] : ["phase-9"],
      testMatch: /phase-9-mobile\/.*\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"], storageState: ownerStatePath },
    },
  ],
  webServer: {
    // The suite also covers the design gallery, which only exists in builds made with KUBEIFY_GALLERY=1.
    command: process.env.E2E_SKIP_BUILD ? "node scripts/e2e-serve.mjs" : "KUBEIFY_GALLERY=1 pnpm build && node scripts/e2e-serve.mjs",
    // The proxy itself: kubeify-server (pages and API) starts in the global setup, after the build.
    url: `${baseURL}/__e2e/ready`,
    env: { PORT: String(port), NEXT_TELEMETRY_DISABLED: "1", KUBEIFY_GALLERY: "1" },
    reuseExistingServer: !process.env.CI,
    timeout: 240_000,
  },
})
