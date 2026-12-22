import { randomUUID } from "node:crypto"
import { expect, test, type Browser, type Locator, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { phaseThreeShots, review, settledPage } from "../support/ui"

// Resources, deploys, variables and operations against the real API. There is no agent in this suite, so
// the pool gets one agentless server row to place resources on: deploys stay queued or fail honestly.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-host")
let projectId = ""
let appId = ""
let gitAppId = ""
let viewerState = ""

async function signedIn(page: Page, path: string) {
  await page.goto(path)
  await settledPage(page)
}

test.beforeAll(async ({}, testInfo) => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string }; environments: { id: string }[] }>("POST", `/orgs/${org.id}/projects`, { name: unique("shop"), environments: ["production", "staging"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  const staging = detail.environments.find((env) => env.slug === "staging")!.id

  // The Git app lives in staging, so production starts empty.
  const git = await owner.send<{ id: string }>("POST", `/environments/${staging}/resources`, {
    kind: "app",
    name: "billing",
    placement: { server_id: serverId },
    spec: { source: { type: "dockerfile", repository: { type: "git", url: "git@git.example.com:acme/billing.git", ref: "main" } } },
  })
  gitAppId = git.id

  const { items: roles } = await owner.get<{ items: { id: string; key: string }[] }>(`/orgs/${org.id}/roles`)
  const email = `${unique("viewer3")}@larchwood.example`
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${org.id}/invites`, { email, role_id: roles.find((role) => role.key === "viewer")!.id, send_email: false })
  await owner.dispose()
  const viewer = await Api.as(undefined, baseURL)
  const password = "quiet meadow pebble lantern"
  await viewer.send("POST", "/auth/signup", { email, password, display_name: "Vic Viewer", invite_token: invite.token }, 202)
  await viewer.send("POST", "/auth/login", { email, password })
  viewerState = testInfo.outputPath("viewer-state.json")
  await viewer.context.storageState({ path: viewerState })
  await viewer.dispose()
})

test("an empty environment offers New resource; creating an image app lands on its page", async ({ page }) => {
  await signedIn(page, `/projects/${projectId}`)
  await expect(page.getByRole("button", { name: /^Environment: production/ })).toBeVisible()
  const empty = page.getByRole("region", { name: /Nothing in production yet/ })
  await expect(empty).toBeVisible()
  await review(page, "project-empty", phaseThreeShots)

  // New resource opens the add panel beside the canvas; the full form (its More options) has every setting.
  await empty.getByRole("button", { name: "New resource" }).click()
  await expect(page).toHaveURL(/[?&]new=/)
  await expect(page.locator("[data-canvas-panel]").getByRole("combobox", { name: /Search repositories/ })).toBeVisible()
  await signedIn(page, `/projects/${projectId}/new?environment=production`)
  await expect(page).toHaveURL(/\/new\?environment=production/)
  await settledPage(page)
  await review(page, "new-resource-app", phaseThreeShots)

  await page.getByLabel("Name", { exact: true }).fill("web")
  await page.getByLabel("Image").fill("mirror.gcr.io/library/nginx:1.27")
  await page.getByRole("combobox", { name: "Server" }).click()
  await page.getByRole("option", { name: serverName }).click()
  await page.getByText("Ports and health check", { exact: true }).click()
  await page.getByRole("button", { name: "Add port" }).click()
  await page.getByLabel("Port in the app").fill("80")
  await page.getByRole("button", { name: "Create app" }).click()

  await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
  appId = page.url().split("/").pop()!
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "web" })).toBeVisible()
  await expect(page.getByText("Not deployed yet").first()).toBeVisible()
  const tabs = page.getByRole("tablist", { name: "web" })
  for (const tab of ["Overview", "Deployments", "Logs", "Terminal", "Variables", "Domains", "Security", "Settings"]) await expect(tabs.getByRole("tab", { name: tab })).toBeVisible()
  await expect(page.getByRole("region", { name: "Networking" }).getByText("web:80")).toBeVisible()
  await review(page, "resource-overview-new", phaseThreeShots)

  // The project's canvas shows it as a tile; the tile opens it beside the canvas, the table view lists it.
  await signedIn(page, `/projects/${projectId}`)
  const tile = page.getByRole("group", { name: /production resources, canvas/ }).getByRole("button", { name: /^web\s*,/ })
  await expect(tile).toContainText("Not deployed yet")
  await tile.click()
  await expect(page.locator("[data-canvas-panel]").getByRole("heading", { level: 2, name: "web" })).toBeFocused()
  await expect(page.locator("[data-canvas-panel]").getByRole("region", { name: "Networking" }).getByText("web:80")).toBeVisible()
  await page.getByRole("radio", { name: "Table" }).click()
  await expect(page.getByRole("table", { name: "Resources in production" }).getByRole("button", { name: /web/ })).toBeVisible()
})

test("deploying shows the dry run first, then the deploy's honest state without an agent", async ({ page }) => {
  await signedIn(page, `/resources/${appId}`)
  await page.getByRole("button", { name: "Deploy", exact: true }).click()
  const dialog = page.getByRole("dialog", { name: "Deploy web" })
  await expect(dialog.getByText("Starts the first version")).toBeVisible()
  await dialog.getByRole("button", { name: "Deploy" }).click()

  await expect(page).toHaveURL(/\/deployments\/[0-9a-f-]+$/)
  await expect(page.getByRole("heading", { level: 1, name: "Deploy #1" })).toBeVisible()
  // No agent can pick it up: it waits in the queue, or fails saying the agent is unavailable.
  await expect(page.getByRole("list", { name: "Deploy #1 stages" }).or(page.getByRole("list", { name: /Deploy #1 stages/ })).first()).toBeVisible()
  await expect(page.locator("main")).toContainText(/Waiting|Starting|Failed/)
  await settledPage(page)
  await review(page, "deployment-pending", phaseThreeShots)

  await signedIn(page, `/resources/${appId}/deployments`)
  await expect(page.getByRole("table", { name: "Deployments of web" }).getByRole("link", { name: "#1" })).toBeVisible()
  await review(page, "resource-deployments", phaseThreeShots)
})

test("rollback is offered only for releases whose images are still kept", async ({ page }) => {
  // Three releases with keep_images = 1: #1 ran a managed-registry image (removed), #2 a pulled one (pullable again), #3 is current.
  const registry = "10.210.0.1:8447"
  const previous = sql(`SELECT coalesce(address, '') FROM managed_registry`)
  sql(`UPDATE managed_registry SET address = '${registry}'`)
  try {
    const owner = await Api.as(ownerStatePath, baseURL)
    const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
    const production = detail.environments.find((env) => env.slug === "production")!.id
    const keeper = await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
      kind: "app",
      name: "keeper",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" }, keep_images: 1 },
    })
    const digests = [`${registry}/x/keeper@sha256:${"a".repeat(64)}`, `mirror.gcr.io/library/nginx@sha256:${"b".repeat(64)}`, `${registry}/x/keeper@sha256:${"c".repeat(64)}`]
    for (const digest of digests) {
      const d = await owner.send<{ id: string }>("POST", `/resources/${keeper.id}/deploy`, {}, 202)
      sql(`UPDATE deployments SET state = 'succeeded', image_digest = '${digest}', finished_at = now() WHERE id = '${d.id}'`)
      sql(`UPDATE resources SET current_deployment_id = '${d.id}' WHERE id = '${keeper.id}'`)
    }
    await owner.dispose()

    await signedIn(page, `/resources/${keeper.id}/deployments`)
    const table = page.getByRole("table", { name: "Deployments of keeper" })
    await expect(table.getByRole("link", { name: "#3" })).toBeVisible()
    await expect(table.getByRole("button", { name: "Actions for deploy #2" })).toBeVisible()
    await expect(table.getByRole("button", { name: "Actions for deploy #1" })).toHaveCount(0)
    await expect(table.getByRole("button", { name: "Actions for deploy #3" })).toHaveCount(0)
  } finally {
    sql(previous ? `UPDATE managed_registry SET address = '${previous}'` : `UPDATE managed_registry SET address = NULL`)
  }
})

test("Settings → Updates: how deploys replace replicas, and opt-in image updates of a deployed tag", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  const production = detail.environments.find((env) => env.slug === "production")!.id
  const image = "mirror.gcr.io/library/nginx:1.27"
  const watcher = await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
    kind: "app",
    name: "watcher",
    placement: { server_id: serverId },
    spec: { source: { type: "image", image } },
  })
  // Not deployed yet: nothing to watch.
  const before = await owner.get<{ eligible: boolean; ineligible_reason: string | null }>(`/resources/${watcher.id}/image-updates`)
  expect(before.eligible).toBe(false)
  // A release of the tag (no agent here: its row is marked as served).
  const d = await owner.send<{ id: string }>("POST", `/resources/${watcher.id}/deploy`, {}, 202)
  sql(`UPDATE deployments SET state = 'succeeded', image_digest = 'mirror.gcr.io/library/nginx@sha256:${"d".repeat(64)}', finished_at = now() WHERE id = '${d.id}'`)
  sql(`UPDATE resources SET current_deployment_id = '${d.id}' WHERE id = '${watcher.id}'`)
  await owner.dispose()

  await signedIn(page, `/resources/${watcher.id}/settings`)
  const updates = page.getByRole("region", { name: "How updates happen" })
  await expect(updates.getByText("Rolling update: new copies pass the health check before the old ones stop.")).toBeVisible()
  await expect(updates.getByText(image, { exact: true })).toBeVisible()
  await expect(updates.getByText(`running sha256:${"d".repeat(12)}`)).toBeVisible()
  const toggle = updates.getByRole("switch", { name: "Deploy new versions of the image automatically" })
  await expect(toggle).not.toBeChecked()
  await toggle.click()
  await expect(page.getByText("Automatic image updates on")).toBeVisible()
  await expect(toggle).toBeChecked()
  await expect(updates.getByText("Next check")).toBeVisible()
  await review(page, "resource-settings-updates", phaseThreeShots)

  // A built app rolls the same way but has no tag to watch.
  await signedIn(page, `/resources/${gitAppId}/settings`)
  await expect(page.getByRole("region", { name: "How updates happen" })).toContainText("Rolling update")
  await expect(page.getByRole("region", { name: "How updates happen" }).getByRole("switch")).toHaveCount(0)
})

test("variables: add, mask a secret and reveal it, edit with a preview, import .env, delete", async ({ page }) => {
  await signedIn(page, `/resources/${appId}/environment`)
  const variables = page.getByRole("table", { name: "Variables of web", exact: true })

  await page.getByRole("button", { name: "Add variable" }).click()
  let dialog = page.getByRole("dialog", { name: "Add variable" })
  await dialog.getByLabel("Name").fill("LOG_LEVEL")
  await dialog.locator('[contenteditable="true"]').fill("info")
  await dialog.getByRole("button", { name: "Add variable" }).click()
  await expect(dialog).toBeHidden()
  await expect(variables.getByRole("row", { name: /LOG_LEVEL/ })).toContainText("info")

  await page.getByRole("button", { name: "Add variable" }).click()
  dialog = page.getByRole("dialog", { name: "Add variable" })
  await dialog.getByLabel("Name").fill("API_KEY")
  await dialog.getByRole("switch", { name: "Secret" }).click()
  await dialog.getByLabel("Value").fill("sk_live_e2e_42")
  await dialog.getByRole("button", { name: "Add variable" }).click()
  const secretRow = variables.getByRole("row", { name: /API_KEY/ })
  await expect(secretRow.getByLabel("API_KEY hidden")).toBeVisible()
  await expect(secretRow).not.toContainText("sk_live_e2e_42")
  await secretRow.getByRole("button", { name: "Reveal API_KEY" }).click()
  await expect(secretRow).toContainText("sk_live_e2e_42")

  await page.getByRole("button", { name: "Actions for LOG_LEVEL" }).click()
  await page.getByRole("menuitem", { name: "Edit…" }).click()
  dialog = page.getByRole("dialog", { name: "Edit LOG_LEVEL" })
  const editor = dialog.locator('[contenteditable="true"]')
  await editor.click()
  await editor.press("ControlOrMeta+a")
  await editor.pressSequentially("debug")
  await expect(dialog.getByRole("table", { name: "Variable changes" })).toContainText("debug")
  await dialog.getByRole("button", { name: "Save variable" }).click()
  await expect(variables.getByRole("row", { name: /LOG_LEVEL/ })).toContainText("debug")

  await page.getByRole("button", { name: "More variable actions" }).click()
  await page.getByRole("menuitem", { name: "Import .env…" }).click()
  dialog = page.getByRole("dialog", { name: "Import .env" })
  await dialog.getByLabel("Contents").fill("# shared\nexport REGION=ams\nWORKERS='4'\n")
  await dialog.getByRole("button", { name: "Import 2 variables" }).click()
  await expect(variables.getByRole("row", { name: /REGION/ })).toContainText("ams")
  await expect(variables.getByRole("row", { name: /WORKERS/ })).toContainText("4")
  await expect(page.getByRole("table", { name: "Effective variables of web" }).getByRole("row", { name: /REGION/ })).toBeVisible()
  await review(page, "resource-environment", phaseThreeShots)

  await page.getByRole("button", { name: "Actions for WORKERS" }).click()
  await page.getByRole("menuitem", { name: "Delete…" }).click()
  await page.getByRole("alertdialog", { name: "Delete WORKERS?" }).getByRole("button", { name: "Delete variable" }).click()
  await expect(variables.getByRole("row", { name: /WORKERS/ })).toHaveCount(0)
})

test("compose validation shows problems inline and the parsed services", async ({ page }) => {
  await signedIn(page, `/projects/${projectId}/new?environment=production`)
  await page.getByRole("radio", { name: "Compose" }).click()
  const editor = page.getByLabel("compose.yaml")
  await editor.fill("services:\n  web:\n    privileged: true\n")
  const problems = page.getByRole("list", { name: "Problems in the compose file" })
  await expect(problems).toBeVisible()
  await expect(problems).toContainText("web, image: The image is empty.")
  await expect(problems).toContainText("web, privileged: Full control of the server (privileged) is blocked by the safety rules.")
  await review(page, "new-resource-compose-errors", phaseThreeShots)

  await editor.fill('services:\n  web:\n    image: nginx:1.27\n    ports:\n      - "80"\n    depends_on: [cache]\n  cache:\n    image: valkey/valkey:8\n')
  const services = page.getByRole("table", { name: "Services in the compose file" })
  await expect(services.getByRole("row", { name: /^web nginx/ })).toBeVisible()
  await expect(services.getByRole("row", { name: /^cache valkey/ })).toContainText("valkey/valkey:8")
  await expect(problems).toHaveCount(0)
})

test("a deploy key is generated once and its public key shown to copy", async ({ page }) => {
  await signedIn(page, `/resources/${gitAppId}/settings`)
  const access = page.getByRole("region", { name: "Repository access" })
  await access.getByRole("button", { name: "Generate deploy key" }).click()
  await expect(access.getByText("Add this key to the repository’s deploy keys (read access)")).toBeVisible()
  await expect(access.locator("code").filter({ hasText: /^ssh-ed25519 / })).toBeVisible()
  await expect(access.getByRole("button", { name: "Check connection" })).toBeVisible()
  await review(page, "resource-settings-deploy-key", phaseThreeShots)

  // After a reload the one-time notice is gone; the key stays listed with its fingerprint.
  await signedIn(page, `/resources/${gitAppId}/settings`)
  await expect(access.getByText("Add this key to the repository’s deploy keys (read access)")).toHaveCount(0)
  await expect(access.getByText(/SHA256:/)).toBeVisible()
  await expect(access.getByRole("button", { name: "Generate deploy key" })).toHaveCount(0)
})

test("the scheduled job form checks the schedule before saving", async ({ page }) => {
  await signedIn(page, `/resources/${appId}/settings`)
  await page.getByRole("region", { name: "Scheduled jobs" }).getByRole("button", { name: "New job" }).click()
  const dialog = page.getByRole("dialog", { name: "New scheduled job" })
  await dialog.getByRole("button", { name: "Create job" }).click()
  await expect(dialog.getByText("Enter a name.")).toBeVisible()
  await expect(dialog.getByText("Enter the command to run.")).toBeVisible()

  await dialog.getByLabel("Name").fill("nightly-report")
  await dialog.getByLabel("Schedule").fill("0 25 * * *")
  await expect(dialog.getByText("Hours go from 0 to 23.")).toBeVisible()
  await dialog.getByLabel("Schedule").fill("0 2 * * *")
  await expect(dialog.getByText("Runs every day at 02:00")).toBeVisible()
  await dialog.getByLabel("Command").fill('sh -c "echo report"')
  await review(page, "cron-form", phaseThreeShots)
  await dialog.getByRole("button", { name: "Create job" }).click()
  const jobs = page.getByRole("table", { name: "Scheduled jobs" })
  await expect(jobs.getByRole("row", { name: /nightly-report/ })).toContainText("Every day at 02:00")
  await settledPage(page)
  await review(page, "resource-settings", phaseThreeShots)
})

test("a database is created from the catalogue and shows a masked connection", async ({ page }) => {
  await signedIn(page, `/projects/${projectId}/new?environment=production&kind=database`)
  await expect(page.getByRole("radiogroup").first()).toBeVisible()
  await page.getByRole("radio", { name: "PostgreSQL" }).click()
  await expect(page.getByRole("combobox", { name: "Version" })).toContainText("(default)")
  await review(page, "new-resource-database", phaseThreeShots)
  await page.getByLabel("Name", { exact: true }).fill("orders-db")
  await page.getByRole("combobox", { name: "Server" }).click()
  await page.getByRole("option", { name: serverName }).click()
  await page.getByRole("button", { name: "Create database" }).click()

  await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
  await settledPage(page)
  const connection = page.getByRole("region", { name: "Connection" })
  await expect(connection.getByLabel("password hidden")).toBeVisible()
  await expect(connection.getByText("${{ orders-db.DATABASE_URL }}")).toBeVisible()
  await expect(page.getByRole("switch", { name: "Reachable from the internet" })).not.toBeChecked()
  await review(page, "database-overview", phaseThreeShots)
})

test("the remaining tabs: logs, terminal and domains", async ({ page }) => {
  await signedIn(page, `/resources/${appId}/domains`)
  // No domains: the app is private (the default, decision n56), at the address other resources use. Without a
  // wildcard base it is published under your own name.
  const domains = page.getByRole("region", { name: "Domains" })
  await expect(domains.getByText(/^Private\. Only other apps in production can reach web/)).toBeVisible()
  await expect(domains.getByText("web:80", { exact: true })).toBeVisible()
  await expect(domains.getByText(/^Generated addresses aren’t set up yet/)).toBeVisible()
  await expect(domains.getByRole("button", { name: "Generate domain" })).toHaveCount(0)
  await expect(domains.getByRole("button", { name: "Add custom domain" })).toBeVisible()
  await review(page, "resource-domains", phaseThreeShots)

  await page.goto(`/resources/${appId}/logs`)
  await expect(page.getByRole("region", { name: "Logs of web" })).toBeVisible()
  await expect(page.getByRole("group", { name: "Log filters" })).toBeVisible()
  await settledPage(page)
  await review(page, "resource-logs-empty", phaseThreeShots)

  await signedIn(page, `/resources/${appId}/terminal`)
  await expect(page.getByRole("region", { name: /^Terminal:/ })).toBeVisible()
  await review(page, "resource-terminal", phaseThreeShots)
})

test("server Workloads and Terminal, and the new settings pages", async ({ page }) => {
  await signedIn(page, `/servers/${serverId}/workloads`)
  await expect(page.getByRole("region", { name: /Containers/ })).toBeVisible()
  await review(page, "server-workloads", phaseThreeShots)

  await signedIn(page, `/servers/${serverId}/terminal`)
  await expect(page.getByText(`Full administrator access to ${serverName}. Everything is recorded in the audit log.`)).toBeVisible()
  await review(page, "server-terminal", phaseThreeShots)

  for (const [path, heading, shot] of [
    ["/settings/registry", "Image registry and Git", "settings-registry-git"],
    ["/settings/terminal-sessions", "Security", "settings-terminal-sessions"],
    ["/settings/instance/registry", "Registry", "settings-instance-registry"],
    ["/settings/instance/operations", "Terminals and logs", "settings-instance-operations"],
  ] as const) {
    await signedIn(page, path)
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible()
    await review(page, shot, phaseThreeShots)
  }
})

// Limits are typed; the arrow keys nudge them. Only counts people step through (copies) have + and − buttons.
const stepper = (field: Locator, name: "Increase" | "Decrease") => field.locator(`xpath=../button[@aria-label='${name}']`)

test("a resource's CPU and memory limits keep what is typed, and step by useful amounts", async ({ page }) => {
  await signedIn(page, `/resources/${gitAppId}/settings`)
  const cpu = page.getByLabel("CPU", { exact: true })
  const memory = page.getByLabel("Memory", { exact: true })
  // Typed values are never snapped on blur.
  await cpu.fill("0.25")
  await cpu.blur()
  await expect(cpu).toHaveValue("0.25")
  await cpu.focus()
  await cpu.blur()
  await expect(cpu).toHaveValue("0.25")
  await cpu.fill("0.33")
  await cpu.blur()
  await expect(cpu).toHaveValue("0.33")
  await memory.fill("100")
  await memory.blur()
  await expect(memory).toHaveValue("100")
  // One press moves by 0.25 cores and 64 MB, from the current value.
  await cpu.fill("0.25")
  await cpu.blur()
  await expect(stepper(cpu, "Increase")).toHaveCount(0)
  await cpu.press("ArrowUp")
  await expect(cpu).toHaveValue("0.5")
  await cpu.press("ArrowDown")
  await expect(cpu).toHaveValue("0.25")
  await memory.press("ArrowUp")
  await expect(memory).toHaveValue("164")
  // No floating-point noise.
  await cpu.fill("0.1")
  await cpu.press("ArrowUp")
  await expect(cpu).toHaveValue("0.35")
  await memory.focus()
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("100")
  // Bounds: the lowest value is the minimum, and stepping down stops there.
  await memory.fill("20")
  await memory.blur()
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("16")
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("16")
  // Empty starts at the first useful value.
  await memory.fill("")
  await memory.blur()
  await memory.press("ArrowUp")
  await expect(memory).toHaveValue("64")
  // Copies are stepped: a button moves by one, holding it repeats, and it stops when it's let go.
  const copies = page.getByLabel("Copies", { exact: true })
  const before = Number(await copies.inputValue())
  await stepper(copies, "Increase").click()
  await expect(copies).toHaveValue(String(before + 1))
  await stepper(copies, "Decrease").click()
  await expect(copies).toHaveValue(String(before))
  const box = (await stepper(copies, "Increase").boundingBox())!
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2)
  await page.mouse.down()
  await page.waitForTimeout(1200)
  await page.mouse.up()
  const held = Number(await copies.inputValue())
  expect(held).toBeGreaterThanOrEqual(before + 4)
  await page.waitForTimeout(300)
  expect(Number(await copies.inputValue())).toBe(held)
  // At the lowest value there is nothing to step down to.
  await copies.fill("0")
  await copies.blur()
  await expect(stepper(copies, "Decrease")).toBeDisabled()
})

test("a build server's CPU and memory limits keep what is typed, and step by useful amounts", async ({ page }) => {
  await signedIn(page, `/servers/${serverId}/settings`)
  const cpu = page.getByLabel("CPU limit")
  const memory = page.getByLabel("Memory limit")
  for (const typed of ["0.25", "1.2"]) {
    await cpu.fill(typed)
    await cpu.blur()
    await expect(cpu).toHaveValue(typed)
    await cpu.focus()
    await cpu.blur()
    await expect(cpu).toHaveValue(typed)
  }
  await memory.fill("1000")
  await memory.blur()
  await expect(memory).toHaveValue("1000")
  await cpu.press("ArrowUp")
  await expect(cpu).toHaveValue("1.7")
  await memory.press("ArrowUp")
  await expect(memory).toHaveValue("1512")
  // Empty: the first press gives half a core (and 512 MB), then it goes down to the minimum and stops.
  await cpu.fill("")
  await cpu.blur()
  await cpu.press("ArrowUp")
  await expect(cpu).toHaveValue("0.5")
  await cpu.press("ArrowDown")
  await expect(cpu).toHaveValue("0.1")
  await cpu.press("ArrowDown")
  await expect(cpu).toHaveValue("0.1")
  await memory.fill("600")
  await memory.blur()
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("512")
  await memory.press("ArrowDown")
  await expect(memory).toHaveValue("512")
})

async function asViewer(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ storageState: viewerState, viewport: { width: 1280, height: 800 } })
  return context.newPage()
}

test("a Viewer sees resources but no deploy, write, reveal or terminal controls", async ({ browser }) => {
  const page = await asViewer(browser)
  await signedIn(page, `/projects/${projectId}`)
  await expect(page.getByRole("link", { name: "New resource" })).toHaveCount(0)
  await expect(page.getByRole("group", { name: /production resources, canvas/ }).getByRole("button", { name: /^web\s*,/ })).toBeVisible()

  await signedIn(page, `/resources/${appId}`)
  await expect(page.getByRole("heading", { level: 1, name: "web" })).toBeVisible()
  await expect(page.getByRole("button", { name: /^(Deploy|Redeploy|Deploy changes)$/ })).toHaveCount(0)
  await expect(page.getByRole("button", { name: "More actions for web" })).toHaveCount(0)

  await signedIn(page, `/resources/${appId}/environment`)
  await expect(page.getByRole("button", { name: "Add variable" })).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Actions for LOG_LEVEL" })).toHaveCount(0)
  const secret = page.getByRole("table", { name: "Variables of web", exact: true }).getByRole("row", { name: /API_KEY/ })
  await expect(secret.getByRole("button", { name: "Reveal API_KEY" })).toBeDisabled()
  await expect(secret).toContainText("Your role can’t reveal secrets.")
  await review(page, "viewer-environment", phaseThreeShots)

  await signedIn(page, `/resources/${appId}/terminal`)
  await expect(page.getByText("Your role can’t open terminals here.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Open terminal" })).toHaveCount(0)

  await signedIn(page, `/resources/${appId}/settings`)
  await expect(page.getByRole("button", { name: "Delete app" })).toHaveCount(0)
  await expect(page.getByRole("region", { name: "Scheduled jobs" }).getByRole("button", { name: "New job" })).toHaveCount(0)
  await page.context().close()
})

test("populated states from the gallery: release timeline, deploy log, logs and terminal", async ({ page }) => {
  await page.goto("/_gallery/screens/resource-sample")
  await settledPage(page)
  await expect(page.getByRole("list", { name: /Deploy #1482 stages/ })).toBeVisible()
  await expect(page.getByRole("table", { name: "Copies" }).getByRole("row")).toHaveCount(4)
  await review(page, "sample-resource-overview", phaseThreeShots)

  await page.getByRole("tab", { name: "Deployments" }).click()
  await review(page, "sample-resource-deployments", phaseThreeShots)
  await page.getByRole("tab", { name: "Logs" }).click()
  await expect(page.getByRole("region", { name: "Logs of api" })).toBeVisible()
  await review(page, "sample-resource-logs", phaseThreeShots)
  await page.getByRole("tab", { name: "Terminal" }).click()
  await expect(page.locator(".xterm")).toBeVisible()
  await review(page, "sample-resource-terminal", phaseThreeShots)

  await page.goto("/_gallery/screens/deployment-sample")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Deploy #1483" })).toBeVisible()
  await expect(page.getByRole("region", { name: "Log for deploy #1483" })).toBeVisible()
  await review(page, "sample-deployment", phaseThreeShots)
})
