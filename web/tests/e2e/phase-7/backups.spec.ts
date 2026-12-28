import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Backups (Phase 7) against the real API. The suite has no agent, so no backup is ever written:
// destinations, schedules, validation and Kubeify's own backup settings go through the real API, one
// stored backup is seeded in the database to open the restore flow, and the populated overview, detail
// and self-backup history are reviewed on the gallery samples. The Rust tests in crates/server/tests
// cover backups and restores end to end with an agent, MinIO and SFTP.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-7")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-p7-host")
const backupId = randomUUID()
let orgId = ""
let databaseId = ""
let databaseSlug = ""
let localDestinationId = ""

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, agent_version, os_id, os_version, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '0.1.0', 'debian', '13', '{"docker": {"state": "running", "version": "29.0.0"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  orgId = org.id
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("vault"), environments: ["production"] })
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${created.project.id}`)
  const production = detail.environments.find((env) => env.slug === "production")!.id
  databaseSlug = unique("ledger-db")
  const database = await owner.send<{ id: string; slug: string }>("POST", `/environments/${production}/databases`, { engine: "postgres", name: databaseSlug, placement: { server_id: serverId }, deploy: false })
  databaseId = database.id
  databaseSlug = database.slug
  await owner.dispose()
})

test.afterAll(() => {
  sql(`DELETE FROM backups WHERE id = '${backupId}'`)
})

test("Backups starts with one action: add a destination", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const { items } = await owner.get<{ items: unknown[] }>(`/orgs/${orgId}/backup-destinations`)
  await owner.dispose()
  test.skip(items.length > 0, "the org already has destinations")
  await open(page, "/backups")
  const empty = page.getByRole("region", { name: "No destinations yet" })
  await expect(empty).toBeVisible()
  await expect(empty.getByRole("button", { name: "Add destination" })).toBeEnabled()
  await expect(page.getByRole("tab", { name: "Kubeify", exact: true })).toBeVisible()
  await review(page, "backups-empty", shots)

  // A resource's backups ask for the same first step, and offer nothing that would fail without it.
  await open(page, `/backups/resources/${databaseId}`)
  const first = page.getByRole("region", { name: "Add a destination first" })
  await expect(first.getByRole("link", { name: "Add destination" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Back up now" })).toHaveCount(0)
  await expect(page.getByRole("table", { name: "Schedules" })).toHaveCount(0)
  await review(page, "resource-backups-empty", shots)
})

test("an S3 destination is validated, created with a write-only secret, edited and deleted by name", async ({ page }) => {
  await open(page, "/backups/destinations?new=1")
  const dialog = page.getByRole("dialog", { name: "Add destination" })
  await expect(dialog).toBeVisible()
  await review(page, "destination-form-s3", shots)

  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText("Enter a name.")).toBeVisible()
  await expect(dialog.getByText("3–63 lowercase letters, digits, dots and dashes.")).toBeVisible()
  await expect(dialog.getByText("Enter the secret access key.")).toBeVisible()

  const name = unique("offsite")
  await dialog.getByLabel("Name", { exact: true }).fill(name)
  await dialog.getByLabel("Endpoint").fill("ftp://s3.example.com/bucket")
  await dialog.getByLabel("Region").fill("us east")
  await dialog.getByLabel("Bucket").fill("larchwood-backups")
  await dialog.getByLabel("Access key ID").fill("AKIAEXAMPLE")
  await dialog.getByLabel("Secret access key").fill("s3cr3t-value")
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText(/Use the storage address only/)).toBeVisible()

  // The server's own checks land on the same fields.
  await dialog.getByLabel("Endpoint").fill("https://s3.eu-central-1.amazonaws.com")
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText(/Letters, digits and '-'/)).toBeVisible()
  await dialog.getByLabel("Region").fill("eu-central-1")
  await dialog.getByText("More options").click()
  await dialog.getByRole("switch", { name: "Path-style requests" }).click()
  await dialog.getByRole("button", { name: "Add destination" }).click()

  const test = page.getByRole("dialog", { name: `Added ${name}` })
  await expect(test).toBeVisible()
  await expect(test.getByRole("button", { name: "Test connection" })).toBeVisible()
  await test.getByRole("button", { name: "Cancel" }).click()

  const table = page.getByRole("table", { name: "Destinations" })
  const row = table.getByRole("row", { name: new RegExp(name) })
  await expect(row).toContainText("larchwood-backups on s3.eu-central-1.amazonaws.com")
  await expect(row).toContainText("Not tested")

  // The secret is write-only: the form says it's set and offers to replace it.
  await row.getByRole("button", { name: new RegExp(`^${name}`) }).click()
  const edit = page.getByRole("dialog", { name: `Edit ${name}` })
  await expect(edit.getByText("Set", { exact: true })).toBeVisible()
  await expect(edit.getByRole("button", { name: "Replace secret access key" })).toBeVisible()
  await expect(edit.getByRole("textbox", { name: "Secret access key" })).toHaveCount(0)
  await expect(edit.getByRole("switch", { name: "Path-style requests" })).toBeChecked()
  await edit.getByLabel("Prefix").fill("kubeify/")
  await edit.getByRole("button", { name: "Save destination" }).click()
  await page.getByRole("dialog", { name: `Saved ${name}` }).getByRole("button", { name: "Cancel" }).click()
  await expect(row).toContainText("larchwood-backups/kubeify/ on s3.eu-central-1.amazonaws.com")
  await settledPage(page)
  await review(page, "destinations", shots)

  await row.getByRole("button", { name: `Actions for ${name}` }).click()
  await page.getByRole("menuitem", { name: "Delete…" }).click()
  const confirm = page.getByRole("alertdialog")
  await expect(confirm).toContainText("No schedule writes here.")
  await expect(confirm.getByRole("button", { name: "Delete destination" })).toBeDisabled()
  await confirm.getByRole("textbox").fill(name)
  await confirm.getByRole("button", { name: "Delete destination" }).click()
  await expect(table.getByRole("row", { name: new RegExp(name) })).toHaveCount(0)
})

test("SFTP asks for a password or a key; local disk needs a server and an absolute path", async ({ page }) => {
  await open(page, "/backups/destinations?new=1")
  const dialog = page.getByRole("dialog", { name: "Add destination" })
  await dialog.getByRole("radio", { name: "SFTP" }).click()
  await dialog.getByLabel("Name", { exact: true }).fill(unique("nas"))
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText("Enter the password, or use a private key.")).toBeVisible()
  await expect(dialog.getByText(/pin the server’s host key/)).toBeVisible()
  await dialog.getByRole("radio", { name: "Private key" }).click()
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText("Paste an unencrypted OpenSSH private key.")).toBeVisible()
  await review(page, "destination-form-sftp", shots)

  await dialog.getByRole("radio", { name: "Local disk" }).click()
  const name = unique("disk")
  await dialog.getByLabel("Name", { exact: true }).fill(name)
  await dialog.getByLabel("Directory").fill("backups")
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText("Choose the server whose disk holds the backups.")).toBeVisible()
  await expect(dialog.getByText("Use an absolute path, like /srv/backups.")).toBeVisible()
  await dialog.getByRole("combobox", { name: "Server" }).click()
  await page.getByRole("option", { name: serverName }).click()
  await dialog.getByLabel("Directory").fill("/etc")
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await expect(dialog.getByText(/system/i)).toBeVisible()
  await dialog.getByLabel("Directory").fill("/srv/kubeify-backups")
  await dialog.getByRole("button", { name: "Add destination" }).click()
  await page.getByRole("dialog", { name: `Added ${name}` }).getByRole("button", { name: "Cancel" }).click()
  const row = page.getByRole("table", { name: "Destinations" }).getByRole("row", { name: new RegExp(name) })
  await expect(row).toContainText(`/srv/kubeify-backups on ${serverName}`)

  const owner = await Api.as(ownerStatePath, baseURL)
  const { items } = await owner.get<{ items: { id: string; name: string }[] }>(`/orgs/${orgId}/backup-destinations`)
  localDestinationId = items.find((item) => item.name === name)!.id
  await owner.dispose()
})

test("a schedule checks cron, time zone, destinations and retention before saving", async ({ page }) => {
  await open(page, `/backups/resources/${databaseId}?new=1`)
  const dialog = page.getByRole("dialog", { name: `New schedule for ${databaseSlug}` })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText("Every day at 03:00, UTC")).toBeVisible()

  await dialog.getByLabel("Name", { exact: true }).fill("")
  await dialog.getByLabel("Schedule", { exact: true }).fill("61 3 * * *")
  for (const label of ["Most recent", "Daily", "Weekly", "Monthly"]) {
    const field = dialog.getByRole("group", { name: "How many to keep" }).getByLabel(label, { exact: true })
    await field.fill("0")
    await field.blur()
  }
  const local = dialog.getByRole("checkbox", { name: new RegExp("disk-") })
  if (await local.isChecked()) await local.click()
  await dialog.getByRole("button", { name: "Create schedule" }).click()
  await expect(dialog.getByText("Enter a name.")).toBeVisible()
  await expect(dialog.getByText("Minutes go from 0 to 59.")).toBeVisible()
  await expect(dialog.getByText("Choose at least one destination.")).toBeVisible()
  await expect(dialog.getByText("Keep at least one backup.")).toBeVisible()
  await review(page, "schedule-form-errors", shots)

  await dialog.getByLabel("Name", { exact: true }).fill("nightly")
  await dialog.getByLabel("Schedule", { exact: true }).fill("30 2 * * 1-5")
  await expect(dialog.getByText("Weekdays at 02:30, UTC")).toBeVisible()
  const time = dialog.getByRole("combobox", { name: "Time zone" })
  await time.fill("Europe/Ber")
  await page.getByRole("option", { name: "Europe/Berlin" }).click()
  const keep = dialog.getByRole("group", { name: "How many to keep" }).getByLabel("Most recent", { exact: true })
  await keep.fill("14")
  await keep.blur()
  await dialog.getByRole("checkbox", { name: new RegExp("disk-") }).click()
  await dialog.getByText("More options").click()
  await dialog.getByRole("switch", { name: "Test every backup" }).click()
  await review(page, "schedule-form", shots)
  await dialog.getByRole("button", { name: "Create schedule" }).click()
  await expect(dialog).toHaveCount(0)

  const schedules = page.getByRole("table", { name: "Schedules" })
  const row = schedules.getByRole("row", { name: /nightly/ })
  await expect(row).toContainText("Weekdays at 02:30")
  await expect(row).toContainText("Europe/Berlin")
  await expect(row).toContainText("The latest 14")
  await expect(row).toContainText("Database export")
  await settledPage(page)
  await review(page, "resource-backups", shots)
})

test("restoring over live data needs the target's name typed; the safety backup is on", async ({ page }) => {
  const resource = sql(`SELECT org_id || '|' || project_id || '|' || environment_id FROM resources WHERE id = '${databaseId}'`).split("|")
  sql(
    `INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name, server_id, trigger, source_kind, engine, status, dir, started_at, finished_at, plaintext_size, stored_size, created_at)
     VALUES ('${backupId}', '${resource[0]}', '${resource[1]}', '${resource[2]}', '${databaseId}', '${databaseSlug}', '${serverId}', 'manual', 'database', 'postgres', 'succeeded', 'workloads/${databaseId}/${backupId}', now() - interval '3 hours', now() - interval '3 hours' + interval '41 seconds', 312000000, 48200000, now() - interval '3 hours')`,
  )
  sql(`INSERT INTO backup_copies (backup_id, destination_id, status, stored_bytes) VALUES ('${backupId}', '${localDestinationId}', 'stored', 48200000)`)

  await open(page, `/backups/resources/${databaseId}`)
  const history = page.getByRole("table", { name: `Backups of ${databaseSlug}` })
  await expect(history.getByRole("row", { name: /3 hours ago/ })).toContainText("Stored in 1 of 1")
  await history.getByRole("link", { name: /3 hours ago/ }).click()
  await expect(page).toHaveURL(new RegExp(`/backups/${backupId}$`))
  await settledPage(page)
  await expect(page.getByRole("heading", { name: `Backup of ${databaseSlug}` })).toBeVisible()
  await expect(page.getByRole("table", { name: "Copies" })).toContainText("Stored")
  await review(page, "backup-detail", shots)

  await page.getByRole("button", { name: "Restore…" }).click()
  const dialog = page.getByRole("dialog", { name: `Restore ${databaseSlug}` })
  const submit = dialog.getByRole("button", { name: /Restore/ }).last()
  await expect(submit).toBeDisabled()
  await dialog.getByRole("radio", { name: "Replace this resource’s data" }).click()
  await expect(dialog.getByText(/current data is replaced/)).toBeVisible()
  await expect(dialog.getByText(/checked that the backup is intact/)).toBeVisible()
  await expect(dialog.getByRole("checkbox", { name: "Back up the current data first" })).toBeChecked()
  await expect(dialog.getByRole("button", { name: "Restore and replace data" })).toBeDisabled()
  await dialog.getByLabel(`Type ${databaseSlug} to confirm`).fill("ledger")
  await expect(dialog.getByRole("button", { name: "Restore and replace data" })).toBeDisabled()
  await dialog.getByLabel(`Type ${databaseSlug} to confirm`).fill(databaseSlug)
  await expect(dialog.getByRole("button", { name: "Restore and replace data" })).toBeEnabled()
  await review(page, "restore-dialog", shots)

  await dialog.getByRole("radio", { name: "Restore into a new database" }).click()
  await expect(dialog.getByText("Nothing existing is overwritten.")).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Restore into new resource" })).toBeDisabled()
  await dialog.getByRole("button", { name: "Cancel" }).click()
  await expect(dialog).toHaveCount(0)
})

test("the overview shows health by resource; the resource's Settings link to its backups", async ({ page }) => {
  await open(page, "/backups")
  await expect(page.getByRole("group", { name: "Backup health" })).toContainText(/resources? backed up/)
  await expect(page.getByRole("table", { name: "Backups by resource" }).getByRole("row", { name: new RegExp(databaseSlug) })).toContainText("Last backup 3 hours ago")
  await review(page, "backups-overview", shots)

  // Not settledPage: the Settings tab's file browser waits on an agent this suite doesn't have.
  await page.goto(`/resources/${databaseId}/settings`)
  const section = page.getByRole("region", { name: "Backup schedules" })
  await expect(section).toContainText("1 schedule, 1 running on a schedule.")
  await section.getByRole("link", { name: `Manage backups of ${databaseSlug}` }).click()
  await expect(page).toHaveURL(new RegExp(`/backups/resources/${databaseId}$`))
})

test("Kubeify itself: problems first, the recovery key command, and a validated schedule", async ({ page }) => {
  await open(page, "/backups/kubeify")
  await expect(page.getByText("No recovery key is set.", { exact: true })).toBeVisible()
  await expect(page.getByText(/^Precondition failed/)).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Back up now" })).toBeDisabled()
  const key = page.getByRole("region", { name: "Recovery key" })
  await expect(key.getByText("sudo kubeify backup recovery-key export")).toBeVisible()
  await expect(key.getByRole("button", { name: "Copy command" })).toBeVisible()

  const schedule = page.getByRole("region", { name: "Schedule" })
  await schedule.getByLabel("Schedule", { exact: true }).fill("0 25 * * *")
  await expect(schedule.getByText("Hours go from 0 to 23.")).toBeVisible()
  await schedule.getByLabel("Schedule", { exact: true }).fill("15 4 * * *")
  await expect(schedule.getByText("Every day at 04:15, UTC")).toBeVisible()
  await schedule.getByRole("button", { name: "Save schedule" }).click()
  await expect(schedule.getByText("Saved", { exact: true })).toBeVisible()
  await settledPage(page)
  await review(page, "kubeify-itself", shots)

  await key.getByRole("button", { name: "Use a key generated elsewhere" }).click()
  const dialog = page.getByRole("dialog", { name: "Use a key generated elsewhere" })
  await dialog.getByLabel("Public key").fill("KUBEIFY-RECOVERY-1-abc")
  await dialog.getByRole("button", { name: "Set recovery key" }).click()
  await expect(dialog.getByText(/That’s the private key/)).toBeVisible()
  await dialog.getByLabel("Public key").fill("kubeify-rk1-not-a-key")
  await dialog.getByRole("button", { name: "Set recovery key" }).click()
  await expect(dialog.getByRole("alert").or(dialog.locator("[data-slot=field-error]"))).not.toHaveCount(0)
  await dialog.getByRole("button", { name: "Cancel" }).click()
})

test("populated states on the samples: overview, backup, resource schedules, Kubeify itself", async ({ page }) => {
  for (const [route, name] of [
    ["/_gallery/screens/backups-sample", "sample-backups-overview"],
    ["/_gallery/screens/backup-sample", "sample-backup-detail"],
    ["/_gallery/screens/resource-backups-sample", "sample-resource-backups"],
    ["/_gallery/screens/self-backup-sample", "sample-kubeify-itself"],
  ] as const) {
    await open(page, route)
    await expect(page.getByText("Sample data").first()).toBeVisible()
    await review(page, name, shots)
  }
})
