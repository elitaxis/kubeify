import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Notifications (Phase 9) against the real API: Settings → Notifications (channels, what goes where, the
// delivery log), a project's notifications and the account's own settings. Nothing here reaches a real
// service: the webhook points at TEST-NET-1 (192.0.2.0/24, never routed), the Slack channel gets no events
// and every channel is deleted afterwards. Real deliveries to mock Slack, Discord, Telegram, webhook and
// SMTP receivers are covered by `crates/server/tests/notifications.rs`.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-9")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const sinkName = unique("Audit sink")
const sinkUrl = "http://192.0.2.10:8080/kubeify"
const projectName = unique("notify")
let orgId = ""
let projectId = ""

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

async function owner() {
  return Api.as(ownerStatePath, baseURL)
}

test.beforeAll(async () => {
  const api = await owner()
  const org = await defaultOrg(api)
  orgId = org.id
  // Channels left by an earlier run of this suite.
  const existing = await api.get<{ channels: { id: string }[] }>(`/orgs/${orgId}/notification-channels`)
  for (const c of existing.channels) await api.send("DELETE", `/notification-channels/${c.id}`)
  const created = await api.send<{ project: { id: string } }>("POST", `/orgs/${orgId}/projects`, { name: projectName, environments: ["production"] })
  projectId = created.project.id
  await api.dispose()
})

test.afterAll(async () => {
  const api = await owner()
  const existing = await api.get<{ channels: { id: string }[] }>(`/orgs/${orgId}/notification-channels`)
  for (const c of existing.channels) await api.send("DELETE", `/notification-channels/${c.id}`)
  await api.dispose()
})

test("an empty organization explains channels with one action", async ({ page }) => {
  await open(page, "/settings/notifications")
  await expect(page.getByRole("region", { name: "No channels yet" })).toBeVisible()
  await expect(page.getByRole("link", { name: "Notifications" }).first()).toHaveAttribute("aria-current", "page")
  await review(page, "notifications-empty", shots)
})

test("a webhook channel is added and its signing secret is shown once", async ({ page }) => {
  await open(page, "/settings/notifications")
  await page.getByRole("button", { name: "Add channel" }).click()
  const dialog = page.getByRole("dialog", { name: "Add channel" })
  await dialog.getByRole("combobox", { name: "Type" }).click()
  await page.getByRole("option", { name: "Webhook" }).click()
  await dialog.getByLabel("Name").fill(sinkName)
  await dialog.getByLabel("URL").fill("http://169.254.169.254/latest/meta-data")
  await dialog.getByRole("button", { name: "Add channel" }).click()
  // Cloud metadata and other internal addresses are refused before anything is stored.
  await expect(dialog.getByText(/169\.254\.169\.254 is a link-local/)).toBeVisible()
  await dialog.getByLabel("URL").fill(sinkUrl)
  await review(page, "notifications-add-channel", shots)
  await dialog.getByRole("button", { name: "Add channel" }).click()
  await expect(dialog.getByText("Copy this signing secret now")).toBeVisible()
  await expect(dialog.getByRole("code").or(dialog.locator("code"))).toContainText("whsec_")
  await review(page, "notifications-signing-secret", shots)
  await dialog.getByRole("button", { name: "Done" }).click()
  const table = page.getByRole("table", { name: "Notification channels" })
  const row = table.getByRole("row").filter({ hasText: sinkName })
  await expect(row).toContainText("192.0.2.10")
  await expect(row).toContainText("On")
  // The URL is a credential: never shown again.
  await expect(page.getByText(sinkUrl)).toHaveCount(0)
})

test("more channels, and what goes where", async ({ page }) => {
  const api = await owner()
  await api.send("POST", `/orgs/${orgId}/notification-channels`, { kind: "email", name: "Ops list", settings: { address: "ops@example.com" } })
  await api.send("POST", `/orgs/${orgId}/notification-channels`, {
    kind: "slack",
    name: "Slack deploys",
    settings: { webhook_url: "https://hooks.slack.com/services/T0000000/B0000000/XXXXXXXXXXXXXXXXXXXXXXXX" },
  })
  await api.send("POST", `/orgs/${orgId}/notification-channels`, { kind: "telegram", name: "On-call", settings: { bot_token: "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", chat_id: "-1001234567890" } })
  await api.dispose()

  await open(page, "/settings/notifications")
  const channels = page.getByRole("table", { name: "Notification channels" })
  await expect(channels.getByRole("row")).toHaveCount(5)
  await expect(channels.getByRole("row").filter({ hasText: "Slack deploys" })).toContainText("hooks.slack.com")
  await expect(channels.getByRole("row").filter({ hasText: "On-call" })).toContainText("Chat -1001234567890")
  await expect(page.getByText("AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw")).toHaveCount(0)

  await page.getByRole("button", { name: `Choose events for ${sinkName}` }).click()
  const dialog = page.getByRole("dialog", { name: `Events for ${sinkName}` })
  await dialog.getByRole("checkbox", { name: "Deploys" }).click()
  await dialog.getByRole("checkbox", { name: "Backups and restores" }).click()
  await dialog.getByRole("checkbox", { name: "Deploy started" }).click()
  await expect(dialog.getByRole("checkbox", { name: "Deploys" })).toHaveAttribute("aria-checked", "mixed")
  // The event list scrolls under the dialog's sticky footer at this height: check it scrolled to its end, where
  // the footer covers nothing (axe counts a box half under it as too small).
  await dialog.evaluate((node) => node.scrollTo({ top: node.scrollHeight }))
  await review(page, "notifications-rule-dialog", shots)
  await dialog.getByRole("button", { name: "Save" }).click()
  const rules = page.getByRole("table", { name: "Events by channel" })
  await expect(rules.getByRole("row").filter({ hasText: sinkName })).toContainText("Deploy succeeded, deploy failed, backups and restores")
  await review(page, "notifications-channels", shots)
})

test("a test send reports what the receiver said", async ({ page }) => {
  test.setTimeout(60_000)
  await open(page, "/settings/notifications")
  await page.getByRole("button", { name: `Actions for ${sinkName}` }).click()
  await page.getByRole("menuitem", { name: "Send test" }).click()
  // TEST-NET-1 never answers: the connection fails and the toast says so.
  await expect(page.getByText(`${sinkName} didn’t accept the test`, { exact: true })).toBeVisible({ timeout: 30_000 })
  await expect(page.getByText(/cannot connect to 192\.0\.2\.10|did not answer in time/).first()).toBeVisible()
})

test("the delivery log shows sent, retried and failed messages", async ({ page }) => {
  const sink = sql(`SELECT id FROM notification_channels WHERE name = '${sinkName}'`)
  const event = (kind: string, severity: string, title: string, ago: string) => {
    const id = randomUUID()
    sql(
      `INSERT INTO notification_events (id, version, kind, severity, org_id, title, link, occurred_at, dispatched_at)
       VALUES ('${id}', 1, '${kind}', '${severity}', '${orgId}', '${title}', '/projects/${projectId}', now() - interval '${ago}', now() - interval '${ago}')`,
    )
    return id
  }
  const delivery = (eventId: string, status: string, attempts: number, error: string | null, ago: string) =>
    sql(
      `INSERT INTO notification_deliveries (id, event_id, org_id, channel_id, status, attempts, last_error, created_at, sent_at)
       VALUES ('${randomUUID()}', '${eventId}', '${orgId}', '${sink}', '${status}', ${attempts}, ${error ? `'${error}'` : "NULL"}, now() - interval '${ago}',
               ${status === "sent" ? `now() - interval '${ago}'` : "NULL"})`,
    )
  delivery(event("deploy.succeeded", "info", "shop-web: deploy #14 succeeded", "3 hours"), "sent", 1, null, "3 hours")
  delivery(event("deploy.failed", "error", "shop-api: deploy #9 failed", "2 hours"), "sent", 3, null, "2 hours")
  delivery(event("backup.failed", "error", "orders-db: backup failed", "40 minutes"), "failed", 1, "the receiver answered 404: no such hook", "40 minutes")
  delivery(event("disk.low", "warning", "web-1: disk almost full", "30 minutes"), "suppressed", 0, "held back: too many emails in a minute", "30 minutes")
  await open(page, "/settings/notifications")
  const log = page.getByRole("table", { name: "Sent messages" })
  await expect(log.getByRole("row").filter({ hasText: "deploy #9 failed" })).toContainText("Sent after 3 attempts")
  await expect(log.getByRole("row").filter({ hasText: "backup failed" })).toContainText("The receiver couldn’t find that address")
  await expect(log.getByRole("row").filter({ hasText: "disk almost full" })).toContainText("Not sent: too many emails in a minute")
  await page.getByRole("radio", { name: "Failed" }).click()
  await expect(log.getByRole("row")).toHaveCount(2)
  await page.getByRole("radio", { name: "All" }).click()
  await review(page, "notifications-delivery-log", shots)
})

test("a project mutes a channel for its own events", async ({ page }) => {
  await open(page, `/projects/${projectId}/settings`)
  await page.getByRole("link", { name: "Edit notifications" }).click()
  await settledPage(page)
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/notifications$`))
  const table = page.getByRole("table", { name: "Channels for this project" })
  const row = table.getByRole("row").filter({ hasText: sinkName })
  await expect(row).toContainText("Organization default")
  await page.getByRole("button", { name: `Change events for ${sinkName}` }).click()
  const dialog = page.getByRole("dialog", { name: `Events from this project to ${sinkName}` })
  await dialog.getByRole("radio", { name: "Choose for this project" }).click()
  await expect(dialog.getByRole("checkbox", { name: "Approval requested" })).toBeVisible()
  await expect(dialog.getByRole("checkbox", { name: "Servers" })).toHaveCount(0)
  await review(page, "project-notifications-dialog", shots)
  await dialog.getByRole("radio", { name: "Nothing from this project" }).click()
  await dialog.getByRole("button", { name: "Save" }).click()
  await expect(row).toContainText("Nothing from this project")
  await review(page, "project-notifications", shots)
})

test("personal email settings: defaults, choices and muted projects", async ({ page }) => {
  await open(page, "/account/notifications")
  await expect(page.getByText("You haven’t changed these yet")).toBeVisible()
  await expect(page.getByRole("checkbox", { name: "Approval requested" })).toHaveAttribute("aria-checked", "true")
  // Security alerts about one's own account are always on, so they aren't offered.
  await expect(page.getByRole("checkbox", { name: "New sign-in" })).toHaveCount(0)
  await expect(page.getByText(/always emailed to you/)).toBeVisible()
  await review(page, "account-notifications", shots)
  await page.getByRole("checkbox", { name: "Deploy failed" }).click()
  await page.getByRole("checkbox", { name: projectName }).click()
  await page.getByRole("button", { name: "Save notification settings" }).click()
  await expect(page.locator("[data-save-bar]").getByText("Saved", { exact: true })).toBeVisible()
  await page.reload()
  await settledPage(page)
  await expect(page.getByRole("checkbox", { name: "Deploy failed" })).toHaveAttribute("aria-checked", "true")
  await expect(page.getByRole("checkbox", { name: projectName })).toHaveAttribute("aria-checked", "true")
  await expect(page.getByText("You haven’t changed these yet")).toHaveCount(0)
})

test("a channel is deleted only after typing its name", async ({ page }) => {
  await open(page, "/settings/notifications")
  await page.getByRole("button", { name: "Actions for On-call" }).click()
  await page.getByRole("menuitem", { name: "Delete" }).click()
  const confirm = page.getByRole("alertdialog")
  const go = confirm.getByRole("button", { name: "Delete channel" })
  await expect(go).toBeDisabled()
  await confirm.getByRole("textbox").fill("On-call")
  await go.click()
  await expect(page.getByRole("table", { name: "Notification channels" }).getByRole("row").filter({ hasText: "On-call" })).toHaveCount(0)
})
