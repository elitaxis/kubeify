import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// A project's Activity feed (Phase 9) against the real API: the overview shows the latest events, the feed page
// filters by kind, environment and actor (kept in the URL), pages with a cursor, links each item to its object,
// and never shows reads of secrets. Events Kubeify records on its own (deploy results, backups, pod restarts,
// domains) are inserted into the audit log; the suite has no agents.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-9")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("ledger-host")
let orgId = ""
let projectId = ""
let production = ""
let staging = ""
let webId = ""

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

function event(action: string, env: string | null, target: [string, string, string], metadata: object, minutesAgo: number, actor: "system" | null = "system") {
  sql(
    `INSERT INTO audit_log (id, occurred_at, org_id, project_id, environment_id, actor_type, actor_label, action, target_type, target_id, target_label, metadata)
     VALUES ('${randomUUID()}', now() - interval '${minutesAgo} minutes', '${orgId}', '${projectId}', ${env ? `'${env}'` : "NULL"}, '${actor}', 'system', '${action}', '${target[0]}', '${target[1]}', '${target[2]}', '${JSON.stringify(metadata)}'::jsonb)`,
  )
}

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  orgId = (await defaultOrg(owner)).id
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${orgId}/projects`, { name: unique("ledger"), environments: ["production", "staging"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  production = detail.environments.find((env) => env.slug === "production")!.id
  staging = detail.environments.find((env) => env.slug === "staging")!.id
  const image = { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" } }
  webId = (await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, { kind: "app", name: "ledger-web", placement: { server_id: serverId }, spec: image })).id
  await owner.dispose()

  const web: [string, string, string] = ["resource", webId, "ledger-web"]
  // Older history: enough deploy results to need a second page.
  for (let n = 1; n <= 55; n += 1) event("deployment.succeeded", production, web, { number: n }, 600 + (55 - n) * 5)
  event("backup.failed", production, web, { backup_id: randomUUID(), trigger: "schedule" }, 30)
  event("restore.succeeded", production, web, { backup_id: randomUUID() }, 25)
  event("domain.create", production, ["domain", randomUUID(), "ledger.example.com"], { resource_id: webId }, 20)
  event("pod.restart", staging, web, { pod: "ledger-web-1" }, 15)
  event("deployment.failed", production, web, { number: 56, error_code: "health_check_failed", kept_previous: true }, 10)
  // Reads of secrets are never activity.
  event("variable.reveal", production, web, { variable: "DATABASE_URL" }, 5)
  event("secret.read", production, web, {}, 5)
})

test("the approvals and activity panel shows the latest events and links to the whole feed", async ({ page }) => {
  await open(page, `/projects/${projectId}?panel=activity`)
  const feed = page.locator("[data-canvas-panel]").getByRole("region", { name: "Recent" })
  await expect(feed.locator("[data-activity] li")).toHaveCount(8)
  await expect(feed.getByText("couldn’t deploy")).toBeVisible()
  await feed.getByRole("link", { name: "View all" }).click()
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/activity$`))
  await expect(page.getByRole("heading", { level: 1, name: "Activity" })).toBeVisible()
})

test("the feed: sentences, links to the object, no secret reads, older pages", async ({ page }) => {
  await open(page, `/projects/${projectId}/activity`)
  const items = page.locator("[data-activity] li")
  await expect(items).toHaveCount(50)
  await expect(page.getByText("revealed")).toHaveCount(0)
  await expect(page.getByText("DATABASE_URL")).toHaveCount(0)
  // Each item names its object and links to where it lives.
  const failed = items.filter({ hasText: "couldn’t deploy" })
  await expect(failed).toContainText("Kubeify couldn’t deploy ledger-web (#56) in production")
  await expect(failed).toContainText("Health check failed, the previous version kept running")
  await expect(failed.getByRole("link", { name: "ledger-web" })).toHaveAttribute("href", `/resources/${webId}/deployments`)
  await expect(items.filter({ hasText: "added the domain" }).getByRole("link", { name: "ledger.example.com" })).toHaveAttribute("href", `/resources/${webId}/domains`)
  await expect(items.filter({ hasText: "restarted a copy of" })).toContainText("in staging")
  await review(page, "activity", shots)

  await page.getByRole("button", { name: "Show older" }).click()
  // 55 older deploy results, 5 recent events, and the project, its environments and the app being created.
  await expect.poll(() => items.count()).toBeGreaterThanOrEqual(63)
  await expect(page.getByRole("button", { name: "Show older" })).toHaveCount(0)
  await expect(page.getByText("That’s everything.")).toBeVisible()
})

test("filters narrow the feed and stay in the address", async ({ page }) => {
  await open(page, `/projects/${projectId}/activity`)
  const items = page.locator("[data-activity] li")

  await page.getByRole("combobox", { name: "Kind" }).click()
  await page.getByRole("option", { name: "Backups" }).click()
  await expect(page).toHaveURL(/kind=backups/)
  await expect(items).toHaveCount(2)
  await expect(items.first()).toContainText("restored ledger-web")
  await expect(items.nth(1)).toContainText("couldn’t back up ledger-web")
  await review(page, "activity-filtered", shots)

  await page.getByRole("button", { name: "Clear filters" }).click()
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/activity$`))

  // Environment and actor, straight from a shared link.
  await open(page, `/projects/${projectId}/activity?environment=staging&actor=system`)
  await expect(page.getByRole("combobox", { name: "Environment" })).toContainText("staging")
  await expect(page.getByRole("combobox", { name: "Who" })).toContainText("Kubeify")
  await expect(items).toHaveCount(1)
  await expect(items.first()).toContainText("Kubeify restarted a copy of ledger-web")

  // People only: the owner created the project, its environments and the app.
  await open(page, `/projects/${projectId}/activity?actor=me`)
  await expect(items.filter({ hasText: "created ledger-web" })).toHaveCount(1)
  await expect(items.filter({ hasText: "Kubeify" })).toHaveCount(0)

  await open(page, `/projects/${projectId}/activity?environment=nowhere`)
  await expect(page.getByText("There’s no environment “nowhere” in this project.")).toBeVisible()
})
