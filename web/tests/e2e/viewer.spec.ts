import { expect, test, type Browser, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, unique } from "./support/backend"
import { review, settledPage } from "./support/ui"

test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
let projectId = ""
let projectName = ""
let viewerState = ""
let viewerEmail = ""

// The owner invites a Viewer through the API; the Viewer signs up with the invite.
test.beforeAll(async ({}, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  projectName = unique("viewer-sees")
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: projectName, environments: ["production"] })
  projectId = created.project.id
  const { items: roles } = await owner.get<{ items: { id: string; key: string }[] }>(`/orgs/${org.id}/roles`)
  const viewerRole = roles.find((role) => role.key === "viewer")!
  const email = `${unique("viewer")}@larchwood.example`
  viewerEmail = email
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${org.id}/invites`, { email, role_id: viewerRole.id, send_email: false })
  await owner.dispose()

  const viewer = await Api.as(undefined, baseURL)
  const password = "quiet meadow pebble lantern"
  // Sign-up never signs in: with a valid invite the account is ready, so sign in next.
  const signup = await viewer.send<{ status: string }>("POST", "/auth/signup", { email, password, display_name: "Vic Viewer", invite_token: invite.token }, 202)
  expect(signup.status).toBe("sign_in")
  const login = await viewer.send<{ status: string }>("POST", "/auth/login", { email, password })
  expect(login.status).toBe("signed_in")
  viewerState = testInfo.outputPath("viewer-state.json")
  await viewer.context.storageState({ path: viewerState })
  await viewer.dispose()
})

async function asViewer(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ storageState: viewerState, viewport: { width: 1280, height: 800 } })
  return context.newPage()
}

test("a Viewer can see projects but not create or change them", async ({ browser }) => {
  const page = await asViewer(browser)
  await page.goto("/projects")
  await settledPage(page)
  await expect(page.getByRole("table", { name: "Projects", exact: true }).getByRole("link", { name: new RegExp(projectName) })).toBeVisible()
  await expect(page.getByRole("button", { name: "New project" })).toHaveCount(0)
  await expect(page.getByRole("radio", { name: "Recently deleted" })).toHaveCount(0)

  await page.goto(`/projects/${projectId}`)
  await settledPage(page)
  // The canvas: a Viewer can open the add panel, which says they can't add here and who can.
  await expect(page.getByRole("heading", { level: 1, name: projectName })).toBeAttached()
  await expect(page.getByRole("link", { name: "New resource" })).toHaveCount(0)
  await page.getByRole("button", { name: "New resource" }).first().click()
  await expect(page.locator("[data-canvas-panel]").getByText(/You can’t add resources to/)).toBeVisible()
  await expect(page.locator("[data-canvas-panel]").getByRole("option").first()).toHaveAttribute("aria-disabled", "true")
  await page.keyboard.press("Escape")
  await expect(page.locator("[data-canvas-panel]")).toHaveCount(0)

  await page.getByRole("link", { name: "Project settings" }).click()
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Project settings" })).toBeVisible()
  await expect(page.getByRole("button", { name: "New environment" })).toHaveCount(0)
  await expect(page.getByRole("button", { name: /^Actions for/ })).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Delete project" })).toHaveCount(0)
  // Fields stay visible but read-only, with the reason beside them.
  await expect(page.getByText("Ask a project maintainer or an organization admin to change these.")).toBeVisible()
  await expect(page.getByLabel("Name", { exact: true })).toBeDisabled()
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0)
  await review(page, "viewer-project")
  await page.context().close()
})

test("a Viewer's settings hide what needs more access", async ({ browser }) => {
  const page = await asViewer(browser)
  await page.goto("/settings/members")
  await settledPage(page)
  const nav = page.getByRole("navigation", { name: "Settings" })
  await expect(nav.getByRole("link", { name: "Members" })).toBeVisible()
  await expect(nav.getByRole("link", { name: "Audit log" })).toHaveCount(0)
  await expect(nav.getByRole("link", { name: "Sign-in providers" })).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Invite member" })).toHaveCount(0)
  // Only their own row has actions, and the only one is leaving.
  await expect(page.getByRole("button", { name: /^Actions for/ })).toHaveCount(1)
  await page.getByRole("button", { name: `Actions for ${viewerEmail}` }).click()
  await expect(page.getByRole("menuitem")).toHaveText(["Leave organization"])
  await page.keyboard.press("Escape")
  await expect(page.getByRole("table", { name: "Pending invites" })).toHaveCount(0)
  await review(page, "viewer-members")

  await page.goto("/settings/roles")
  await settledPage(page)
  await expect(page.getByRole("link", { name: "New role" })).toHaveCount(0)

  await page.goto("/settings/org")
  await settledPage(page)
  await expect(page.getByText("Only organization admins can change these.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Delete organization" })).toHaveCount(0)

  await page.goto("/settings/instance")
  await expect(page.getByText("Only Kubeify admins can see this.")).toBeVisible()

  // The palette only offers what the Viewer can open.
  await page.goto("/projects")
  await settledPage(page)
  await page.keyboard.press("Control+k")
  await page.keyboard.type("audit")
  await expect(page.getByRole("dialog", { name: "Search or jump to" }).getByText("Nothing matches.")).toBeVisible()
  await page.context().close()
})

// Members without member:manage can still leave (the server keeps the last-owner rule).
test("a Viewer can leave the organization", async ({ browser }) => {
  const page = await asViewer(browser)
  await page.goto("/settings/members")
  await settledPage(page)
  await page.getByRole("button", { name: `Actions for ${viewerEmail}` }).click()
  await page.getByRole("menuitem", { name: "Leave organization" }).click()
  const confirm = page.getByRole("alertdialog")
  await expect(confirm.getByText("Your Viewer role at the organization is taken away right away.")).toBeVisible()
  await confirm.getByRole("textbox").fill(viewerEmail)
  await confirm.getByRole("button", { name: "Leave organization" }).click()
  await expect(page.getByText("You left")).toBeVisible()
  const viewer = Api.forPage(page)
  await expect.poll(async () => (await viewer.get<{ items: unknown[] }>("/orgs")).items.length).toBe(0)
  await page.context().close()
})
