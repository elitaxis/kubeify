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
  await dialog(page).getByLabel("Name").fill(project)
  await dialog(page).getByLabel("Environments").fill("production, staging")
  await dialog(page).getByRole("button", { name: "Create project" }).click()

  await expect(page).toHaveURL(/\/projects\/[0-9a-f-]{36}$/)
  await expect(page.getByRole("heading", { level: 1, name: project })).toBeVisible()
  const table = page.getByRole("table", { name: "Environments", exact: true })
  await expect(table.getByRole("row")).toHaveCount(3)
  await expect(table.getByText("No resources yet").first()).toBeVisible()

  // The project shows up nested under Projects in the sidebar.
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: project })).toHaveAttribute("aria-current", "true")

  await page.getByRole("button", { name: "New environment" }).click()
  await dialog(page).getByLabel("Name").fill(environment)
  await dialog(page).getByRole("button", { name: "Create environment" }).click()
  await expect(dialog(page)).toBeHidden()
  await expect(table.getByRole("rowheader", { name: environment, exact: true })).toBeVisible()

  // Mark it protected, delete it with the type-the-name confirm, then restore it.
  await page.getByRole("button", { name: `Actions for ${environment}` }).click()
  await page.getByRole("menuitem", { name: "Mark as protected" }).click()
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

  await expect(dialog(page).getByRole("heading", { name: "Invite created" })).toBeVisible()
  await expect(dialog(page).getByText("Not emailed")).toBeVisible()
  await expect(dialog(page).getByText("Mail isn’t set up on this instance, so the invite wasn’t emailed.")).toBeVisible()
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
  await page.getByLabel("deploy:create").check()
  await page.getByLabel("deploy:approve").check()
  await page.getByRole("group", { name: "Logs" }).getByLabel("Logs").check()
  await review(page, "role-new")
  await page.getByRole("button", { name: "Create role" }).click()

  await expect(page).toHaveURL(/\/settings\/roles\/[0-9a-f-]{36}$/)
  await expect(page.getByRole("heading", { level: 1, name: role })).toBeVisible()
  await expect(page.getByLabel("deploy:create")).toBeChecked()
  await expect(page.getByLabel("deploy:rollback")).not.toBeChecked()
  await page.goto("/settings/roles")
  await expect(page.getByRole("table", { name: "Roles", exact: true }).getByRole("row", { name: new RegExp(role) })).toContainText("Custom")
})

test("the audit log shows those actions, with a diff for each", async ({ page }) => {
  await page.goto("/settings/audit")
  await settledPage(page)
  const log = page.getByRole("table", { name: "Audit log", exact: true })
  for (const [action, target] of [
    ["project.create", project],
    ["environment.create", environment],
    ["environment.delete", environment],
    ["environment.restore", environment],
    ["invite.create", invitee],
    // Roles are labeled by their key in the log.
    ["role.create", role.toLowerCase().replace(/\s+/g, "-")],
  ] as const) {
    await expect(log.getByRole("row").filter({ hasText: action }).filter({ hasText: target }).first()).toBeVisible()
  }

  // Filters narrow it down; a trailing * matches a prefix.
  await page.getByRole("searchbox", { name: "Filter by action" }).fill("environment.*")
  await expect(log.getByRole("row").filter({ hasText: "project.create" })).toHaveCount(0)
  await expect(log.getByRole("row").filter({ hasText: "environment.update" }).first()).toBeVisible()
  await review(page, "audit-log")

  await log.getByRole("row").filter({ hasText: "environment.update" }).first().getByRole("button").click()
  const panel = page.getByRole("dialog")
  await expect(panel.getByRole("heading", { name: "environment.update" })).toBeVisible()
  const diff = panel.getByRole("list", { name: /Changes to environment/ })
  await expect(diff.getByText('"protected": false')).toBeVisible()
  await expect(diff.getByText('"protected": true')).toBeVisible()
  await review(page, "audit-entry")
  await page.keyboard.press("Escape")

})

test("exporting the filtered audit log downloads a CSV", async ({ page }) => {
  test.fail(true, "Backend bug: GET .../audit/export panics (futures unfold polled after completion) when the response is compressed, which browsers always request")
  test.setTimeout(20_000)
  await page.goto("/settings/audit")
  await settledPage(page)
  await page.getByRole("searchbox", { name: "Filter by action" }).fill("environment.*")
  await page.getByRole("button", { name: "Export" }).click()
  const download = page.waitForEvent("download", { timeout: 10_000 })
  await page.getByRole("menuitem", { name: "CSV" }).click()
  const file = await download
  expect(file.url()).toMatch(/\/api\/v1\/orgs\/[0-9a-f-]+\/audit\/export\?.*action=environment.*format=csv/)
  expect(file.suggestedFilename()).toMatch(/^kubeify-audit-.*\.csv$/)
})
