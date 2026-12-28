import { mkdirSync, readFileSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { sql, stateDir } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Settings → Updates (Phase 8, Kubeify's own self-update) against the real API. The suite has no release
// source and no agents: a release built from fixtures/selfupdate/manifest.template.json with the current
// migrations and signed with a key generated when the backend starts (scripts/selfupdate-fixture.mjs; the
// backend trusts it as its development key) is uploaded through the UI, and a finished run is seeded.
// The rolling update itself is covered by `crates/server/tests/self_update.rs` and on a server by
// `deploy/test/remote-selfupdate.sh`.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-8")}/`
mkdirSync(shots, { recursive: true })

// Written by the backend's start (scripts/e2e-backend.mjs), so read once the suite runs.
const fixtures = path.join(stateDir, "selfupdate")
const fixture = (name: string) => readFileSync(path.join(fixtures, name), "utf8")
// The fixture release is the next minor version after the server's (scripts/selfupdate-fixture.mjs).
const releaseVersion = () => JSON.parse(fixture("manifest.json")).version as string
const runId = randomUUID()

async function open(page: Page) {
  await page.goto("/settings/instance/updates")
  await settledPage(page)
}

test.beforeAll(() => {
  sql("DELETE FROM self_update_runs")
  sql("DELETE FROM self_update_releases")
})

test.afterAll(() => {
  sql("DELETE FROM self_update_runs")
  sql("DELETE FROM self_update_releases")
})

test("Updates shows the running release and that it is current", async ({ page }) => {
  await open(page)
  await expect(page.getByRole("heading", { name: "Updates", level: 1 })).toBeVisible()
  const current = page.getByRole("region", { name: "Running version" })
  await expect(current.getByText("Development build (accepts only updates signed with a development key)")).toBeVisible()
  await expect(page.getByText(/is the newest version on this channel/)).toBeVisible()
  await expect(page.getByText("Checking for new versions is turned off")).toBeVisible()
  await review(page, "updates", shots)
})

test("a tampered manifest is refused and the signed one becomes the available release", async ({ page }) => {
  const manifest = fixture("manifest.json")
  const signature = fixture("manifest.json.minisig")
  await open(page)
  await page.getByRole("button", { name: "Upload a version" }).click()
  const dialog = page.getByRole("dialog", { name: "Upload a version" })
  await dialog.getByRole("textbox", { name: "manifest.json", exact: true }).fill(manifest.replace("0e2e0e2e", "0e2e0e2f"))
  await dialog.getByRole("textbox", { name: "manifest.json.minisig" }).fill(signature)
  await dialog.getByRole("button", { name: "Verify and add" }).click()
  await expect(dialog.getByText(/signature is INVALID/)).toBeVisible()
  await dialog.getByRole("textbox", { name: "manifest.json", exact: true }).fill(manifest)
  await dialog.getByRole("button", { name: "Verify and add" }).click()
  await expect(dialog).toBeHidden()
  const available = page.getByRole("region", { name: "New version" })
  await expect(available.getByText(releaseVersion(), { exact: true })).toBeVisible()
  await expect(available.getByText("Verified (uploaded)")).toBeVisible()
  await review(page, "updates-available", shots)
})

test("the plan leads with the summary and keeps images and database changes in its details", async ({ page }) => {
  await open(page)
  await page.getByRole("button", { name: `Update to ${releaseVersion()}` }).click()
  const dialog = page.getByRole("dialog", { name: `Update to ${releaseVersion()}` })
  // The summary comes first; images and database changes are in the details.
  await expect(dialog.getByRole("term").filter({ hasText: "Backup of Kubeify" })).toBeVisible()
  await dialog.getByText("Update details", { exact: true }).click()
  // Every pending database change is a row labelled with when it runs (a release usually has several that run
  // before the update), so check the timing on the fixture's own rows.
  const migrations = dialog.getByRole("table", { name: "Database changes" })
  await expect(migrations.getByRole("row", { name: /add update probe/ }).getByText("Before the update, while the current version runs")).toBeVisible()
  await expect(migrations.getByRole("row", { name: /drop legacy column/ }).getByText("After every server is updated")).toBeVisible()
  await expect(dialog.getByText(/ghcr\.io\/elitaxis\/kubeify-server@sha256:a{12}/)).toBeVisible()
  // The suite has no control-plane host: the update can't start, and says why.
  await expect(dialog.getByText(/No main Kubeify server is connected/)).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Start update" })).toBeDisabled()
  await review(page, "update-plan", shots)
  await dialog.getByRole("button", { name: "Cancel" }).click()
})

test("settings are validated and saved", async ({ page }) => {
  await open(page)
  await page.getByRole("radio", { name: "Beta" }).click()
  await page.getByRole("switch", { name: "Update automatically in the window" }).click()
  await page.getByRole("checkbox", { name: "Sat" }).click()
  const tz = page.getByRole("textbox", { name: "Time zone" })
  await tz.fill("Mars/Olympus")
  await page.getByRole("button", { name: "Save update settings" }).click()
  await expect(page.getByText(/Enter a time zone such as UTC or Europe\/Berlin/)).toBeVisible()
  await tz.fill("Europe/Berlin")
  await page.getByRole("button", { name: "Save update settings" }).click()
  await expect(page.locator("[data-save-bar]").getByText("Saved", { exact: true })).toBeVisible()
  await page.reload()
  await settledPage(page)
  await expect(page.getByRole("textbox", { name: "Time zone" })).toHaveValue("Europe/Berlin")
  await expect(page.getByRole("checkbox", { name: "Sat" })).toBeChecked()
  // Back to the defaults for later runs.
  await page.getByRole("radio", { name: "Stable" }).click()
  await page.getByRole("switch", { name: "Update automatically in the window" }).click()
  await page.getByRole("checkbox", { name: "Sat" }).click()
  await page.getByRole("textbox", { name: "Time zone" }).fill("UTC")
  await page.getByRole("button", { name: "Save update settings" }).click()
  await expect(page.locator("[data-save-bar]").getByText("Saved", { exact: true })).toBeVisible()
})

test("a rolled-back update shows each step, its output and why", async ({ page }) => {
  const plan = JSON.stringify({}).replace(/'/g, "''")
  sql(
    `INSERT INTO self_update_runs (id, kind, from_version, to_version, state, trigger, plan, error, point_of_no_return_at, created_at, started_at, finished_at)
     VALUES ('${runId}', 'update', '0.1.0', '0.2.0', 'rolled_back', 'manual', '${plan}'::jsonb,
             'health check timed out: 0 of 1 control-plane instances run the new release; rolled back to 0.1.0',
             now() - interval '9 minutes', now() - interval '10 minutes', now() - interval '10 minutes', now() - interval '4 minutes')`,
  )
  const step = (seq: number, key: string, title: string, state: string, detail: string, log: string) =>
    sql(
      `INSERT INTO self_update_steps (run_id, seq, key, title, state, detail, log, started_at, finished_at)
       VALUES ('${runId}', ${seq}, '${key}', '${title}', '${state}', '${detail}', $l$${log}$l$, now() - interval '10 minutes', now() - interval '4 minutes')`,
    )
  step(0, "preflight", "Preflight", "succeeded", "signature and compatibility OK (0.1.0 → 0.2.0); recent self-backup found", "")
  step(
    1,
    `control_plane:${randomUUID()}`,
    "Control plane: cp-1",
    "rolled_back",
    "health check timed out: 0 of 1 control-plane instances run the new release; rolled back to 0.1.0",
    [
      "==> Downloading the kubeify 0.2.0 binary",
      "kubeify 0.2.0: SHA-256 matches the signed manifest",
      "==> Pulling 0.2.0 images and applying expand migrations (Kubeify 0.1.0 keeps serving)",
      "expand migrations applied",
      "==> Replacing the control plane with 0.2.0 (readiness-gated)",
      "container kubeify-server is not healthy: not ready after 300s",
      "==> Rolling back to 0.1.0: the new release did not become healthy",
      "kubeify-server is ready",
    ].join("\n"),
  )
  step(2, "contract", "Contract migrations", "skipped", "", "")
  step(3, "agents", "Agents", "skipped", "", "")

  await open(page)
  const history = page.getByRole("region", { name: "History" })
  await history.getByRole("button", { name: /Update 0\.1\.0 → 0\.2\.0/ }).click()
  const panel = page.getByRole("dialog", { name: /Update 0\.1\.0 → 0\.2\.0/ })
  await expect(panel.getByText(/health check timed out/).first()).toBeVisible()
  await expect(panel.getByText("container kubeify-server is not healthy: not ready after 300s")).toBeVisible()
  await review(page, "update-run", shots)
})
