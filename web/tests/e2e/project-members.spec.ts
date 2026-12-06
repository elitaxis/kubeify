import { expect, test, type Browser, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, unique } from "./support/backend"
import { review, settledPage } from "./support/ui"

// An Admin of one project (no organization-wide role) manages that project's members from the project page.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const password = "amber orchard lantern ferry"
let projectId = ""
let projectName = ""
let adminState = ""
let adminEmail = ""
let memberEmail = ""

async function join(owner: Api, orgId: string, roleId: string, name: string, project: string): Promise<{ email: string; api: Api }> {
  const email = `${unique(name.split(" ")[0]!.toLowerCase())}@larchwood.example`
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${orgId}/invites`, { email, role_id: roleId, project_id: project, send_email: false })
  const api = await Api.as(undefined, baseURL)
  await api.send("POST", "/auth/signup", { email, password, display_name: name, invite_token: invite.token }, 202)
  await api.send("POST", "/auth/login", { email, password })
  return { email, api }
}

test.beforeAll(async ({}, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  projectName = unique("pier")
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: projectName, environments: ["production"] })
  projectId = created.project.id
  const { items: roles } = await owner.get<{ items: { id: string; key: string }[] }>(`/orgs/${org.id}/roles`)
  const role = (key: string) => roles.find((item) => item.key === key)!.id

  const admin = await join(owner, org.id, role("admin"), "Pia Projectadmin", projectId)
  adminEmail = admin.email
  adminState = testInfo.outputPath("project-admin-state.json")
  await admin.api.context.storageState({ path: adminState })
  await admin.api.dispose()
  const member = await join(owner, org.id, role("viewer"), "Milo Member", projectId)
  memberEmail = member.email
  await member.api.dispose()
  await owner.dispose()
})

async function asProjectAdmin(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ storageState: adminState, viewport: { width: 1280, height: 800 } })
  return context.newPage()
}

test("a project-scoped Admin manages the project's members in its settings", async ({ browser }) => {
  const page = await asProjectAdmin(browser)
  await page.goto(`/projects/${projectId}/settings`)
  await settledPage(page)
  const section = page.getByRole("region", { name: "Members" })
  await expect(section.getByRole("button", { name: "Invite to project" })).toBeVisible()
  const table = section.getByRole("table", { name: "Project members" })
  await expect(table.getByRole("row", { name: new RegExp(adminEmail) })).toBeVisible()
  await expect(table.getByRole("row", { name: new RegExp(memberEmail) })).toContainText("Viewer")
  // Organization-wide roles (the owner's) aren't listed here.
  await expect(table.getByRole("row")).toHaveCount(3)
  await review(page, "project-members")

  // Change the member's role at the project.
  await table.getByRole("button", { name: `Actions for ${memberEmail}` }).click()
  await expect(page.getByRole("menuitem")).toHaveText(["Change role", "Remove"])
  await page.getByRole("menuitem", { name: "Change role" }).click()
  const dialog = page.getByRole("dialog")
  await dialog.getByRole("combobox").click()
  await page.getByRole("option", { name: "Deployer" }).click()
  await dialog.getByRole("button", { name: "Change role" }).click()
  await expect(dialog).toBeHidden()
  await expect(table.getByRole("row", { name: new RegExp(memberEmail) })).toContainText("Deployer")

  // Their own row: they manage it, and can leave the project.
  await table.getByRole("button", { name: `Actions for ${adminEmail}` }).click()
  await expect(page.getByRole("menuitem", { name: "Leave project" })).toBeVisible()
  await page.keyboard.press("Escape")

  // Invites from here are pinned to this project.
  await section.getByRole("button", { name: "Invite to project" }).click()
  const invite = page.getByRole("dialog", { name: `Invite to ${projectName}` })
  await expect(invite.getByRole("radio", { name: "Whole organization" })).toHaveCount(0)
  await invite.getByRole("textbox", { name: "Email" }).fill(`${unique("nia")}@larchwood.example`)
  await invite.getByRole("switch", { name: "Email the invite" }).click()
  await invite.getByRole("button", { name: "Create invite" }).click()
  await expect(page.getByRole("dialog", { name: "Invite sent" })).toBeVisible()
  await page.getByRole("button", { name: "Done" }).click()

  // Org-wide settings stay out of reach. Members is open to every member (it's where they leave),
  // but without org-wide access it offers no org invites.
  await page.goto("/settings/org")
  await settledPage(page)
  const nav = page.getByRole("navigation", { name: "Settings" })
  await expect(nav.getByRole("link", { name: "Audit log" })).toHaveCount(0)
  await expect(nav.getByRole("link", { name: "Roles" })).toHaveCount(0)
  await nav.getByRole("link", { name: "Members" }).click()
  await settledPage(page)
  await expect(page.getByRole("button", { name: "Invite member" })).toHaveCount(0)
  await page.context().close()
})
