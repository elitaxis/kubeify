import { readFile } from "node:fs/promises"
import { expect, test, type Page } from "@playwright/test"
import { unique } from "./support/backend"
import { review, settledPage } from "./support/ui"

// Create a project and environment, invite someone, define a role, then find all of it in the audit log.
test.describe.configure({ mode: "serial" })

const project = unique("orchard")
const environment = "qa"
const invitee = `${unique("lin")}@larchwood.example`
const role = `Release captain ${Date.now().toString(36)}`

function dialog(page: Page) {
  return page.getByRole("dialog")
}

test("create a project, then an environment in it", async ({ page }) => {
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: "New project" }).first().click()
  await dialog(page).getByLabel("Name", { exact: true }).fill(project)
  await dialog(page).getByLabel("Environments").fill("production, staging")
  await dialog(page).getByRole("button", { name: "Create project" }).click()

  await expect(page).toHaveURL(/\/projects\/[0-9a-f-]{36}$/)
  // The project page is its canvas, on the first environment; with no server in the pool yet, an empty one asks for
  // a server first (New resource stays in the canvas header).
  await expect(page.getByRole("heading", { level: 1, name: `${project}, production` })).toBeAttached()
  await expect(page.getByRole("region", { name: "Add a server first" })).toBeVisible()
  await expect(page.getByRole("button", { name: "New resource" })).toBeVisible()
  // Each environment's status lives in the environment switcher.
  await page.getByRole("button", { name: /^Environment: production/ }).click()
  await expect(page.getByRole("menuitemradio", { name: /staging/ })).toContainText("No resources")
  await page.keyboard.press("Escape")

  // The project is the crumb in the top bar; its menu lists the org's projects and leads to its settings.
  const switcher = page.getByRole("button", { name: `Project: ${project}. Switch project` })
  await switcher.click()
  await expect(page.getByRole("menuitem", { name: project })).toHaveAttribute("aria-current", "page")
  await page.getByRole("menuitem", { name: "Project settings" }).click()
  await expect(page).toHaveURL(/\/projects\/[0-9a-f-]{36}\/settings$/)
  await expect(page.getByRole("heading", { level: 1, name: "Project settings" })).toBeVisible()
  const table = page.getByRole("table", { name: "Environments", exact: true })
  await expect(table.getByRole("row")).toHaveCount(3)

  await page.getByRole("button", { name: "New environment" }).click()
  await dialog(page).getByLabel("Name", { exact: true }).fill(environment)
  await dialog(page).getByRole("button", { name: "Create environment" }).click()
  await expect(dialog(page)).toBeHidden()
  await expect(table.getByRole("rowheader", { name: environment, exact: true })).toBeVisible()

  // Protect it in its deploy controls, delete it with the type-the-name confirm, then restore it.
  await page.getByRole("button", { name: `Actions for ${environment}` }).click()
  await page.getByRole("menuitem", { name: "Deploy controls…" }).click()
  await expect(page.getByRole("heading", { level: 1, name: `${environment} settings` })).toBeVisible()
  await settledPage(page)
  await page.getByRole("switch", { name: "Require approval to deploy" }).click()
  await page.getByRole("button", { name: "Save protection" }).click()
  await expect(page.getByRole("form", { name: "Protection" }).getByText("Saved", { exact: true })).toBeVisible()
  await expect(page.getByRole("switch", { name: "Require approval to deploy" })).toBeChecked()
  await page.goBack()
  await settledPage(page)
  await expect(table.getByRole("row", { name: new RegExp(environment) }).getByText("Protected")).toBeVisible()

  await page.getByRole("button", { name: `Actions for ${environment}` }).click()
  await page.getByRole("menuitem", { name: "Delete" }).click()
  const confirm = page.getByRole("alertdialog")
  const remove = confirm.getByRole("button", { name: "Delete environment" })
  await expect(remove).toBeDisabled()
  await confirm.getByRole("textbox").fill(environment)
  await expect(remove).toBeEnabled()
  await remove.click()
  await expect(confirm).toBeHidden()
  await expect(table.getByRole("rowheader", { name: new RegExp(`^${environment}\\b`) })).toHaveCount(0)

  const deleted = page.getByRole("table", { name: "Recently deleted environments", exact: true })
  await expect(deleted.getByText(environment, { exact: true })).toBeVisible()
  await review(page, "project")
  await deleted.getByRole("button", { name: "Restore" }).click()
  // Restored as it was, protection included.
  await expect(table.getByRole("rowheader", { name: `${environment} Protected`, exact: true })).toBeVisible()
})

test("invite someone while mail isn't set up", async ({ page }) => {
  await page.goto("/settings/members")
  await settledPage(page)
  await page.getByRole("button", { name: "Invite member" }).click()
  await dialog(page).getByRole("textbox", { name: "Email" }).fill(invitee)
  await dialog(page).getByRole("radio", { name: "One project" }).click()
  await dialog(page).getByRole("combobox", { name: "Project" }).click()
  await page.getByRole("option", { name: project }).click()
  await expect(dialog(page)).toBeVisible()
  await review(page, "members-invite")
  await dialog(page).getByRole("button", { name: "Create invite" }).click()

  await expect(dialog(page).getByRole("heading", { name: "Invite sent" })).toBeVisible()
  await expect(dialog(page).getByText("Not emailed")).toBeVisible()
  await expect(dialog(page).getByText("Email isn’t set up in Kubeify, so the invite wasn’t emailed.")).toBeVisible()
  await expect(dialog(page).getByRole("button", { name: "Copy invite link" })).toBeVisible()
  await expect(dialog(page).locator("code")).toContainText("/invite#token=kbi_")
  await review(page, "members-invite-created")
  await dialog(page).getByRole("button", { name: "Done" }).click()

  const pending = page.getByRole("table", { name: "Pending invites", exact: true })
  await expect(pending.getByRole("row", { name: new RegExp(invitee) })).toContainText(project)
  await review(page, "members")
})

test("create a custom role from the permission checklist", async ({ page }) => {
  await page.goto("/settings/roles")
  await settledPage(page)
  await expect(page.getByRole("table", { name: "Roles", exact: true }).getByRole("rowheader", { name: /Viewer/ })).toBeVisible()
  await review(page, "roles")

  await page.getByRole("table", { name: "Roles", exact: true }).getByRole("link", { name: /Viewer/ }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Viewer" })).toBeVisible()
  await expect(page.getByText("Built-in roles can’t be changed.")).toBeVisible()
  await review(page, "role-builtin")

  await page.goto("/settings/roles/new")
  await settledPage(page)
  await page.getByLabel("Name", { exact: true }).fill(role)
  await page.getByLabel("Description").fill("Deploys and approves releases")
  await page.getByLabel("Deploy and redeploy").check()
  await page.getByLabel("Approve deploys to protected environments").check()
  await page.getByRole("group", { name: "Logs" }).getByLabel("Logs", { exact: true }).check()
  await review(page, "role-new")
  await page.getByRole("button", { name: "Create role" }).click()

  await expect(page).toHaveURL(/\/settings\/roles\/[0-9a-f-]{36}$/)
  await expect(page.getByRole("heading", { level: 1, name: role })).toBeVisible()
  await expect(page.getByLabel("Deploy and redeploy")).toBeChecked()
  await expect(page.getByLabel("Roll back to an earlier deploy")).not.toBeChecked()
  await page.goto("/settings/roles")
  await expect(page.getByRole("table", { name: "Roles", exact: true }).getByRole("row", { name: new RegExp(role) })).toContainText("Custom")
})

test("the audit log shows those actions in words, with what changed for each", async ({ page }) => {
  await page.goto("/settings/audit")
  await settledPage(page)
  const log = page.getByRole("table", { name: "Audit log", exact: true })
  for (const sentence of [
    `Created the project ${project}`,
    `Created the environment ${environment}`,
    `Deleted the environment ${environment}`,
    `Restored the environment ${environment}`,
    `Invited ${invitee}`,
    // Roles are labeled by their key in the log.
    `Created the role ${role.toLowerCase().replace(/\s+/g, "-")}`,
  ]) {
    await expect(log.getByRole("row").filter({ hasText: sentence }).first()).toBeVisible()
  }
  // No raw action names or target types in the list.
  await expect(log).not.toContainText("environment.create")

  // Pick a group of actions to narrow it down (the same prefix match as environment.*).
  await page.getByRole("combobox", { name: "Filter by what happened" }).click()
  await page.getByRole("option", { name: "Environments: everything" }).click()
  await expect(log.getByRole("row").filter({ hasText: "Created the project" })).toHaveCount(0)
  await expect(log.getByRole("row").filter({ hasText: "Changed the protection of" }).first()).toBeVisible()
  await review(page, "audit-log")

  await log.getByRole("row").filter({ hasText: "Changed the protection of" }).first().getByRole("button").click()
  const panel = page.getByRole("dialog")
  await expect(panel.getByRole("heading", { name: new RegExp(`Changed the protection of ${environment}`) })).toBeVisible()
  const diff = panel.getByRole("table", { name: /Changes to / })
  await expect(diff.getByRole("row", { name: /Protected/ })).toContainText("no")
  await expect(diff.getByRole("row", { name: /Protected/ })).toContainText("yes")
  // The raw action stays in the details, for people who need to quote it.
  await expect(panel.getByRole("region", { name: "Details" })).toContainText("environment.protection.update")
  await review(page, "audit-entry")
  await page.keyboard.press("Escape")
})

async function exportAudit(page: Page, format: "CSV" | "NDJSON"): Promise<{ url: string; name: string; text: string }> {
  await page.goto("/settings/audit")
  await settledPage(page)
  // The filter applies after a short debounce; export once the list has reloaded with it.
  const filtered = page.waitForResponse((response) => /\/audit\?.*action=environment/.test(response.url()))
  await page.getByRole("combobox", { name: "Filter by what happened" }).click()
  await page.getByRole("option", { name: "Environments: everything" }).click()
  await filtered
  await page.getByRole("button", { name: "Export" }).click()
  const download = page.waitForEvent("download", { timeout: 10_000 })
  await page.getByRole("menuitem", { name: format }).click()
  const file = await download
  // Browsers ask for a compressed response; the whole stream must arrive.
  expect(await file.failure()).toBeNull()
  return { url: file.url(), name: file.suggestedFilename(), text: await readFile(await file.path(), "utf8") }
}

test("exporting the filtered audit log downloads a CSV", async ({ page }) => {
  test.setTimeout(30_000)
  const { url, name, text } = await exportAudit(page, "CSV")
  expect(url).toMatch(/\/api\/v1\/orgs\/[0-9a-f-]+\/audit\/export\?.*action=environment.*format=csv/)
  expect(name).toMatch(/^kubeify-audit-.*\.csv$/)
  const [header, ...rows] = parseCsv(text)
  expect(header?.slice(0, 3)).toEqual(["id", "occurred_at", "org_id"])
  const action = header!.indexOf("action")
  expect(rows.length).toBeGreaterThanOrEqual(3)
  for (const row of rows) {
    expect(row).toHaveLength(header!.length)
    expect(row[action]).toMatch(/^environment\./)
  }
  expect(rows.some((row) => row[action] === "environment.protection.update")).toBe(true)
})

// RFC 4180: quoted cells may hold commas, quotes ("") and line breaks.
function parseCsv(text: string): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let cell = ""
  let quoted = false
  for (let i = 0; i < text.length; i++) {
    const char = text[i]!
    if (quoted) {
      if (char === '"' && text[i + 1] === '"') {
        cell += '"'
        i++
      } else if (char === '"') quoted = false
      else cell += char
    } else if (char === '"') quoted = true
    else if (char === ",") {
      row.push(cell)
      cell = ""
    } else if (char === "\r" && text[i + 1] === "\n") {
      row.push(cell)
      rows.push(row)
      row = []
      cell = ""
      i++
    } else cell += char
  }
  if (cell || row.length) rows.push([...row, cell])
  return rows
}

test("exporting the filtered audit log downloads NDJSON", async ({ page }) => {
  test.setTimeout(30_000)
  const { url, name, text } = await exportAudit(page, "NDJSON")
  expect(url).toMatch(/format=ndjson/)
  expect(name).toMatch(/^kubeify-audit-.*\.ndjson$/)
  const events = text
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line) as { action: string; target: { label: string } })
  expect(events.length).toBeGreaterThanOrEqual(3)
  for (const event of events) expect(event.action).toMatch(/^environment\./)
  expect(events.some((event) => event.action === "environment.protection.update")).toBe(true)
})
