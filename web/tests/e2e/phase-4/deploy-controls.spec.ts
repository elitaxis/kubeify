import { randomUUID } from "node:crypto"
import { expect, test, type Locator, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, ownerStatePath, roleId, sql, unique } from "../support/backend"
import { phaseFourShots, review, settledPage } from "../support/ui"

// GitHub settings, deploy controls and approvals against the real API. No agent and no github.com: the GitHub
// app, its installation, repositories and deliveries are written straight into the suite's database, and
// deploys stay queued (or fail) honestly.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-p4-host")
const appRef = randomUUID()
const installationRef = randomUUID()
const githubAppId = 400000 + Math.floor(Math.random() * 90000)
let orgId = ""
let projectId = ""
let production = ""
let staging = ""
let webId = ""
let workerId = ""
let approverState = ""

async function open(page: Page, path: string) {
  await page.goto(path)
  await settledPage(page)
}

test.beforeAll(async ({}, testInfo) => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  orgId = org.id
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("ledger"), environments: ["production", "staging"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  production = detail.environments.find((env) => env.slug === "production")!.id
  staging = detail.environments.find((env) => env.slug === "staging")!.id
  const image = { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" } }
  webId = (await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, { kind: "app", name: "web", placement: { server_id: serverId }, spec: image })).id
  workerId = (await owner.send<{ id: string }>("POST", `/environments/${staging}/resources`, { kind: "app", name: "worker", placement: { server_id: serverId }, spec: image })).id

  // Approvals need someone else: a maintainer holds deploy:approve.
  approverState = testInfo.outputPath("approver-state.json")
  await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "approver", approverState, baseURL)
  await owner.dispose()

  // A connected GitHub App with one installation, two cached repositories and a few deliveries.
  sql(
    `INSERT INTO github_apps (id, org_id, state, name, web_url, api_url, owner_login, app_id, slug, html_url, credentials) VALUES ('${appRef}', '${orgId}', 'active', 'Kubeify (larchwood)', 'https://github.com', 'https://api.github.com', 'acme', ${githubAppId}, 'kubeify-larchwood-${githubAppId}', 'https://github.com/apps/kubeify-larchwood', '\\x00'::bytea)`,
  )
  sql(
    `INSERT INTO github_installations (id, app_ref, org_id, installation_id, account_login, account_type, repository_selection, repositories_synced_at) VALUES ('${installationRef}', '${appRef}', '${orgId}', ${githubAppId + 1}, 'acme', 'Organization', 'selected', now())`,
  )
  sql(
    `INSERT INTO github_repositories (installation_ref, repository_id, full_name, private, default_branch, clone_url, html_url) VALUES ('${installationRef}', 9001, 'acme/api', true, 'main', 'https://github.com/acme/api.git', 'https://github.com/acme/api'), ('${installationRef}', 9002, 'acme/site', false, 'trunk', 'https://github.com/acme/site.git', 'https://github.com/acme/site')`,
  )
  sql(
    `INSERT INTO github_deliveries (id, app_ref, org_id, delivery_id, event, action, repository, payload, state, result, attempts, received_at, processed_at) VALUES
      ('${randomUUID()}', '${appRef}', '${orgId}', '${randomUUID()}', 'push', NULL, 'acme/api', '{"ref": "refs/heads/main", "after": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"}'::jsonb, 'processed', 'no resource deploys acme/api@main', 1, now() - interval '5 minutes', now() - interval '5 minutes'),
      ('${randomUUID()}', '${appRef}', '${orgId}', '${randomUUID()}', 'installation', 'created', NULL, '{"action": "created"}'::jsonb, 'processed', 'installation recorded', 1, now() - interval '1 hour', now() - interval '1 hour'),
      ('${randomUUID()}', '${appRef}', '${orgId}', '${randomUUID()}', 'ping', NULL, NULL, '{"zen": "Keep it logically awesome."}'::jsonb, 'ignored', 'ping', 1, now() - interval '2 hours', now() - interval '2 hours')`,
  )
})

test("GitHub settings: the app, its installation, repositories and deliveries", async ({ page }) => {
  await open(page, "/settings/integrations/github")
  const apps = page.getByRole("table", { name: "GitHub apps" })
  await expect(apps.getByRole("row", { name: /Kubeify \(larchwood\)/ })).toContainText("Connected")
  await expect(page.getByText("public web address with an HTTPS certificate GitHub trusts")).toBeVisible()
  await review(page, "github-apps", phaseFourShots)

  await apps.getByRole("link", { name: /Kubeify \(larchwood\)/ }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Kubeify (larchwood)" })).toBeVisible()
  await settledPage(page)
  const installations = page.getByRole("table", { name: "Installations" })
  await expect(installations.getByRole("row", { name: /acme/ })).toContainText("2 chosen repositories")
  await expect(page.getByRole("button", { name: /Copy Webhook URL/i }).or(page.getByText(`/api/v1/github/webhooks/${appRef}`)).first()).toBeVisible()
  const deliveries = page.getByRole("table", { name: "Recent deliveries" })
  await expect(deliveries.getByRole("row")).toHaveCount(4)
  await review(page, "github-app", phaseFourShots)

  await installations.getByRole("button", { name: /acme/ }).click()
  const repos = page.getByRole("dialog", { name: "Repositories of acme" })
  await expect(repos.getByRole("table").getByText("acme/api")).toBeVisible()
  await expect(repos.getByRole("table").getByText("acme/site")).toBeVisible()
  await page.keyboard.press("Escape")
  await expect(repos).toBeHidden()

  await deliveries.getByRole("button", { name: /^Connection test/ }).click()
  const delivery = page.getByRole("dialog", { name: "Connection test" })
  await expect(delivery.getByLabel("Contents")).toContainText("Keep it logically awesome.")
  await review(page, "github-delivery", phaseFourShots)
  await delivery.getByRole("button", { name: "Process again" }).click()
  await expect(page.getByText("Processing it again")).toBeVisible()
  await page.keyboard.press("Escape")

  // Credentials are write-only: the dialogs never show the stored values.
  await page.getByRole("button", { name: "Replace webhook secret…" }).click()
  const secret = page.getByRole("dialog", { name: "Replace the webhook secret" })
  await expect(secret.getByLabel("New webhook secret")).toHaveValue("")
  await expect(secret.getByRole("button", { name: "Replace webhook secret" })).toBeDisabled()
  await secret.getByRole("button", { name: "Cancel" }).click()
})

test("a webhook URL GitHub still has from an old public URL is flagged, and admins can update it", async ({ page }) => {
  const old = `https://kubeify.example:8443/api/v1/github/webhooks/${appRef}`
  sql(
    `INSERT INTO github_app_webhook_sync (app_id, expected_url, github_url, outcome, message) VALUES ('${appRef}', 'https://localhost/api/v1/github/webhooks/${appRef}', '${old}', 'failed', 'Kubeify couldn''t change the app''s webhook URL on GitHub: GitHub answered 500: Server Error')`,
  )
  try {
    await open(page, "/settings/integrations/github")
    const apps = page.getByRole("table", { name: "GitHub apps" })
    await expect(apps.getByRole("row", { name: /Kubeify \(larchwood\)/ })).toContainText("Check webhook URL")
    await apps.getByRole("link", { name: /Kubeify \(larchwood\)/ }).click()
    await settledPage(page)
    const webhook = page.getByRole("region", { name: "Webhook" })
    await expect(webhook.getByText("GitHub may still deliver to an old webhook URL")).toBeVisible()
    await expect(webhook).toContainText("GitHub answered 500")
    await review(page, "github-app-webhook-warning", phaseFourShots)
    // The update itself goes to GitHub: answered here, so the suite never reaches github.com.
    let posted = 0
    await page.route(`**/api/v1/github/apps/${appRef}/webhook/sync`, async (route) => {
      posted += 1
      const app = await (await page.request.get(`/api/v1/github/apps/${appRef}`)).json()
      await route.fulfill({ json: { ...app, webhook_sync: { ...app.webhook_sync, outcome: "updated", message: null, github_url: old } } })
    })
    await webhook.getByRole("button", { name: "Update webhook URL" }).click()
    await expect(page.getByText("GitHub delivers to Kubeify’s webhook URL")).toBeVisible()
    await expect(webhook.getByText("GitHub may still deliver to an old webhook URL")).toHaveCount(0)
    expect(posted).toBe(1)
  } finally {
    sql(`DELETE FROM github_app_webhook_sync WHERE app_id = '${appRef}'`)
  }
})

test("Connect GitHub posts the manifest to GitHub; a stale callback link says to start again", async ({ page }) => {
  let posted = ""
  await page.route("https://github.com/**", async (route) => {
    posted = route.request().postData() ?? ""
    await route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>GitHub (stub)</title><p>stub</p>" })
  })
  await open(page, "/settings/integrations/github")
  await page.getByRole("button", { name: "Connect GitHub" }).first().click()
  const dialog = page.getByRole("dialog", { name: "Connect GitHub" })
  await dialog.getByLabel("GitHub organization").fill("acme")
  await review(page, "github-connect", phaseFourShots)
  await dialog.getByRole("button", { name: "Continue on GitHub" }).click()
  await expect(page).toHaveTitle("GitHub (stub)")
  expect(decodeURIComponent(posted.replace(/\+/g, " "))).toContain('"hook_attributes"')

  await open(page, "/settings/integrations/github/callback?code=stale&state=not-a-real-state")
  await expect(page.getByText("This link has expired. Start again.")).toBeVisible()
  await review(page, "github-callback-expired", phaseFourShots)

  // The pending app from the started flow is listed honestly.
  await open(page, "/settings/integrations/github")
  await expect(page.getByRole("table", { name: "GitHub apps" }).getByText("Waiting for GitHub").first()).toBeVisible()
})

test("a new resource can build from a GitHub repository", async ({ page }) => {
  await open(page, `/projects/${projectId}/new?environment=staging`)
  await page.getByRole("radio", { name: "GitHub" }).click()
  await page.getByRole("combobox", { name: "GitHub account" }).click()
  await page.getByRole("option", { name: "acme" }).click()
  const repo = page.getByRole("combobox", { name: "Repository" })
  await repo.fill("acme/a")
  await page.getByRole("option", { name: /acme\/api/ }).click()
  await expect(page.getByLabel("Branch")).toHaveValue("main")
  await expect(page.getByRole("switch", { name: "Deploy on every push" })).toBeChecked()
  await page.getByLabel("Name", { exact: true }).fill("storefront")
  await page.getByRole("combobox", { name: "Server" }).click()
  await page.getByRole("option", { name: serverName }).click()
  await review(page, "new-resource-github", phaseFourShots)
  await page.setViewportSize({ width: 390, height: 844 })
  // The form fits a phone: nothing scrolls sideways.
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.getByRole("button", { name: "Create app" }).click()
  await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
  await settledPage(page)
  await expect(page.locator("main")).toContainText("github.com/acme/api#main")
})

test("deploy controls: protection, deploy freezes, allowed sources and limits, with validation", async ({ page }) => {
  await open(page, `/projects/${projectId}/environments/${production}`)
  await expect(page.getByRole("heading", { level: 1, name: "production settings" })).toBeVisible()

  const protection = page.getByRole("form", { name: "Protection" })
  await protection.getByRole("switch", { name: "Require approval to deploy" }).click()
  await protection.getByRole("combobox", { name: "Who can approve" }).click()
  await page.getByRole("option", { name: "Maintainer or above" }).click()
  await protection.getByRole("button", { name: "Save protection" }).click()
  await expect(protection.getByText("Saved", { exact: true })).toBeVisible()

  // A one-off window that ends before it starts is refused with the reason next to the field.
  await page.getByRole("button", { name: "Add deploy freeze" }).click()
  let dialog = page.getByRole("dialog", { name: "Add deploy freeze" })
  await dialog.getByLabel("Name").fill("Bad window")
  await dialog.getByRole("radio", { name: "One-off" }).click()
  await dialog.getByLabel("Starts").fill("2031-05-02T10:00")
  await dialog.getByLabel("Ends").fill("2031-05-01T10:00")
  await dialog.getByRole("button", { name: "Add deploy freeze" }).click()
  await expect(dialog.getByText(/end|after/i).first()).toBeVisible()
  await expect(dialog).toBeVisible()
  await dialog.getByRole("button", { name: "Cancel" }).click()

  await page.getByRole("button", { name: "Add deploy freeze" }).click()
  dialog = page.getByRole("dialog", { name: "Add deploy freeze" })
  await dialog.getByLabel("Name").fill("Weekend freeze")
  await dialog.getByLabel("Reason").fill("Nobody is on call")
  await dialog.getByRole("button", { name: "Saturday" }).click()
  await review(page, "freeze-window-editor", phaseFourShots)
  await dialog.getByRole("button", { name: "Add deploy freeze" }).click()
  await expect(dialog).toBeHidden()
  const windows = page.getByRole("table", { name: "Deploy freezes" })
  await expect(windows.getByRole("row", { name: /Weekend freeze/ })).toContainText(/Fri, Sat at 18:00/)

  const sources = page.getByRole("form", { name: "Allowed sources" })
  await sources.getByRole("switch", { name: "Only listed images" }).click()
  await sources.locator('[contenteditable="true"]').last().fill("mirror.gcr.io/library/* ")
  await sources.getByRole("button", { name: "Save allowed sources" }).click()
  await expect(sources.getByText("Saved", { exact: true })).toBeVisible()

  const quota = page.getByRole("form", { name: "Limits of this environment" })
  await quota.getByLabel("Resources", { exact: true }).fill("5")
  // Limits are typed in cores and MB: nothing is snapped to a step when the field is left.
  const cpu = quota.getByLabel("CPU", { exact: true })
  await cpu.fill("0.25")
  await cpu.blur()
  await expect(cpu).toHaveValue("0.25")
  await cpu.focus()
  await cpu.blur()
  await expect(cpu).toHaveValue("0.25")
  const memory = quota.getByLabel("Memory", { exact: true })
  await memory.fill("1100")
  await memory.blur()
  await expect(memory).toHaveValue("1100")
  // The buttons move by half a core and 256 MB from the current value, and stop at the minimum.
  const up = (field: Locator) => field.locator("xpath=../button[@aria-label='Increase']")
  const down = (field: Locator) => field.locator("xpath=../button[@aria-label='Decrease']")
  await up(cpu).click()
  await expect(cpu).toHaveValue("0.75")
  await down(cpu).click()
  await down(cpu).click()
  await expect(cpu).toHaveValue("0")
  await expect(down(cpu)).toBeDisabled()
  await up(cpu).click()
  await expect(cpu).toHaveValue("0.5")
  await cpu.fill("0.25")
  await cpu.blur()
  await up(memory).click()
  await expect(memory).toHaveValue("1356")
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("1100")
  await quota.getByRole("button", { name: "Save limits" }).click()
  await expect(quota.getByText("Saved", { exact: true })).toBeVisible()
  await expect(quota.getByRole("meter", { name: "Resources in use" })).toBeVisible()
  await review(page, "deploy-controls", phaseFourShots)

  // Saved state survives a reload.
  await page.reload()
  await settledPage(page)
  await expect(page.getByRole("form", { name: "Limits of this environment" }).getByLabel("CPU", { exact: true })).toHaveValue("0.25")
  await expect(page.getByRole("form", { name: "Limits of this environment" }).getByLabel("Memory", { exact: true })).toHaveValue("1100")
  await expect(page.getByRole("form", { name: "Limits of this environment" })).toContainText("0 of 0.25 cores")
  await expect(page.getByRole("form", { name: "Limits of this environment" })).toContainText("0 of 1100 MB")
  // Leave no CPU or memory limit behind: later deploys in this environment would be refused by it.
  const limits = page.getByRole("form", { name: "Limits of this environment" })
  await limits.getByLabel("CPU", { exact: true }).fill("")
  await limits.getByLabel("Memory", { exact: true }).fill("")
  await limits.getByRole("button", { name: "Save limits" }).click()
  await expect(limits.getByText("Saved", { exact: true })).toBeVisible()
  await expect(limits.getByLabel("CPU", { exact: true })).toHaveValue("")
  // One refused field has a place in the form and the other doesn't: both are said.
  await page.route("**/quota", async (route) => {
    if (route.request().method() !== "PUT") return route.continue()
    await route.fulfill({
      status: 422,
      contentType: "application/problem+json",
      json: {
        type: "about:blank", title: "Invalid input", status: 422, code: "invalid_input", detail: "invalid input",
        errors: [{ field: "/max_resources", message: "use at most 8" }, { field: "/something_else", message: "set a plan first" }],
      },
    })
  })
  await limits.getByLabel("Resources", { exact: true }).fill("9")
  await limits.getByRole("button", { name: "Save limits" }).click()
  await expect(limits.getByText("Use at most 8.")).toBeVisible()
  await expect(limits.getByText("Couldn’t save. Set a plan first.")).toBeVisible()
  await page.unroute("**/quota")
  // Removing every limit also gives up an unsaved edit: nothing is left in the fields to save again.
  await limits.getByRole("button", { name: "Remove all limits" }).click()
  await expect(limits.getByLabel("Resources", { exact: true })).toHaveValue("")
  await expect(limits.getByRole("button", { name: "Save limits" })).toHaveCount(0)
  await expect(page.getByRole("form", { name: "Protection" }).getByRole("switch", { name: "Require approval to deploy" })).toBeChecked()
  await expect(page.getByRole("form", { name: "Allowed sources" })).toContainText("mirror.gcr.io/library/*")

  await windows.getByRole("button", { name: "Actions for Weekend freeze" }).click()
  await page.getByRole("menuitem", { name: "Turn off" }).click()
  await expect(windows.getByRole("row", { name: /Weekend freeze/ })).toContainText("Off")
  await windows.getByRole("button", { name: "Actions for Weekend freeze" }).click()
  await page.getByRole("menuitem", { name: "Delete…" }).click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Delete deploy freeze" }).click()
  await expect(windows.getByRole("row", { name: /Weekend freeze/ })).toHaveCount(0)

  await page.getByRole("tab", { name: "Previews" }).click()
  await expect(page.getByRole("switch", { name: "Preview pull requests", exact: true })).toBeVisible()
  await page.getByRole("switch", { name: "Preview pull requests", exact: true }).click()
  await page.getByRole("button", { name: "Save previews" }).click()
  await expect(page.locator("[data-save-bar]").getByText("Saved", { exact: true })).toBeVisible()
  await expect(page.getByRole("switch", { name: "Preview pull requests", exact: true })).toBeChecked()
  await review(page, "environment-previews", phaseFourShots)
})

test("runtime policy: the project is stricter than the org, and a deploy that breaks it names the rule", async ({ page }) => {
  await open(page, "/settings/runtime-policy")
  await expect(page.getByRole("switch", { name: "Block full control of the server (privileged)" })).toBeVisible()
  await review(page, "org-runtime-policy", phaseFourShots)

  await open(page, `/projects/${projectId}/policy`)
  const policy = page.getByRole("form", { name: "Project safety rules" })
  await policy.getByRole("switch", { name: "Require exact image versions (digest)" }).click()
  await expect(policy).toContainText("Stricter here than in the organization")
  await policy.getByRole("button", { name: "Save safety rules" }).click()
  await expect(policy.getByText("Saved. They apply from the next deploy.")).toBeVisible()
  await review(page, "project-policy", phaseFourShots)

  await open(page, `/resources/${workerId}`)
  await page.getByRole("button", { name: "Deploy", exact: true }).click()
  const dialog = page.getByRole("dialog", { name: "Deploy worker" })
  await dialog.getByRole("button", { name: "Deploy" }).click()
  await expect(dialog.getByText("Blocked by a safety rule: Require exact image versions (digest)")).toBeVisible()
  await review(page, "deploy-policy-violation", phaseFourShots)
  await dialog.getByRole("button", { name: "Cancel" }).click()

  const owner = await Api.as(ownerStatePath, baseURL)
  await owner.send("PUT", `/projects/${projectId}/runtime-policy`, { require_pinned_digest: null })
  await owner.dispose()
})

test("a freeze refuses the deploy, says until when, and offers the override to those allowed", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const now = Date.now()
  const window = await owner.send<{ id: string }>("POST", `/environments/${staging}/freeze-windows`, {
    name: "Release freeze",
    reason: "Quarter close",
    schedule: { kind: "one_off", starts_at: new Date(now - 3_600_000).toISOString(), ends_at: new Date(now + 7_200_000).toISOString() },
  })
  try {
    await open(page, `/projects/${projectId}?environment=staging`)
    await page.getByRole("button", { name: /^Environment: staging/ }).click()
    await expect(page.getByRole("menuitemradio", { name: /staging/ })).toContainText("Deploy freeze until")
    await page.keyboard.press("Escape")

    await open(page, `/resources/${workerId}`)
    await page.getByRole("button", { name: "Deploy", exact: true }).click()
    const dialog = page.getByRole("dialog", { name: "Deploy worker" })
    await dialog.getByRole("button", { name: "Deploy" }).click()
    await expect(dialog.getByText(/Deploys to staging are frozen until/)).toBeVisible()
    await expect(dialog).toContainText("Release freeze: Quarter close")
    await dialog.getByRole("checkbox", { name: "Override the freeze" }).click()
    await expect(dialog.getByRole("button", { name: "Deploy anyway" })).toBeDisabled()
    await dialog.getByLabel("Reason").fill("Hotfix for the checkout outage")
    await expect(dialog.getByRole("button", { name: "Deploy anyway" })).toBeEnabled()
    await review(page, "deploy-frozen", phaseFourShots)
    await dialog.getByRole("button", { name: "Cancel" }).click()
  } finally {
    await owner.send("DELETE", `/freeze-windows/${window.id}`)
    await owner.dispose()
  }
})

test("a deploy into a protected environment waits for a second person, who approves it", async ({ page, browser }) => {
  await open(page, `/resources/${webId}`)
  await page.getByRole("button", { name: "Deploy", exact: true }).click()
  const dialog = page.getByRole("dialog", { name: "Deploy web" })
  await expect(dialog.getByText("production is protected")).toBeVisible()
  await dialog.getByLabel("Note for approvers").fill("First release of web")
  await dialog.getByRole("button", { name: "Deploy" }).click()
  await expect(dialog.getByText("Waiting for approval")).toBeVisible()
  await review(page, "deploy-awaiting-approval", phaseFourShots)
  await dialog.getByRole("link", { name: "Open the request" }).click()

  await expect(page).toHaveURL(/\/projects\/approvals\/[0-9a-f-]+$/)
  await settledPage(page)
  const requestUrl = page.url()
  await expect(page.getByRole("heading", { level: 1, name: "Request #1" })).toBeVisible()
  // The requester can't approve their own deploy; the card says why instead.
  await expect(page.getByText("You requested this deploy, so someone else has to approve it.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Approve" })).toHaveCount(0)
  await expect(page.getByText("“First release of web”").first()).toBeVisible()
  await review(page, "request-requester", phaseFourShots)

  // The resource shows it as waiting.
  await open(page, `/resources/${webId}`)
  await expect(page.getByRole("region", { name: "Waiting for approval" })).toBeVisible()

  const context = await browser.newContext({ storageState: approverState, viewport: { width: 1280, height: 800 } })
  const approver = await context.newPage()
  try {
    await open(approver, "/projects/approvals")
    // The top bar says what waits for this person and leads to the inbox (A).
    await expect(approver.getByRole("banner").getByRole("link", { name: /1 waiting for approval/ })).toHaveAttribute("aria-keyshortcuts", "A")
    const card = approver.getByRole("article", { name: "Deploy web to production" })
    await expect(card).toContainText("0 of 1 approval")
    await review(approver, "approvals-inbox", phaseFourShots)

    // Phones: one column, Approve and Reject full width at the bottom of the card.
    await approver.setViewportSize({ width: 390, height: 844 })
    const approve = card.getByRole("button", { name: "Approve" })
    const box = await approve.boundingBox()
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(44)
    await approver.screenshot({ path: `${phaseFourShots}approval-card-mobile-light-390.png`, fullPage: true, animations: "disabled" })
    await approver.setViewportSize({ width: 1280, height: 800 })

    await approve.click()
    await expect(approver.getByText(/Approved\. /)).toBeVisible()
    await open(approver, requestUrl.replace(baseURL, ""))
    await expect(approver.locator("main")).toContainText(/Approved and started|Approved, waiting/)
    await approver.getByRole("link", { name: "Open the deploy" }).click()
    await expect(approver).toHaveURL(/\/deployments\/[0-9a-f-]+$/)
    await expect(approver.locator("main")).toContainText(/Waiting|Starting|Failed/)
  } finally {
    await context.close()
  }

  await open(page, `/projects/${projectId}?panel=activity`)
  await expect(page.locator("[data-canvas-panel]").getByRole("region", { name: "Recent" })).toContainText(/approved/)
})
