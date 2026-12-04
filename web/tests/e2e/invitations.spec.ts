import { expect, test } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, roleId, sql, unique } from "./support/backend"
import { review, settledPage } from "./support/ui"

// Phase 10 security review: adding an existing user only invites them. They accept (or decline) under
// Account → Invitations, and only with a verified email address. Every page carries a nonce-based CSP.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
let memberState = ""
let memberEmail = ""
let projectB = ""
let projectBName = ""

test.beforeAll(async ({}, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const projectA = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("invited-a"), environments: ["production"] })
  projectBName = unique("invited-b")
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: projectBName, environments: ["production"] })
  projectB = created.project.id
  const viewer = await roleId(owner, org.id, "viewer")
  memberEmail = `${unique("invitee")}@larchwood.example`
  const password = "copper lantern meadow quiet"
  // Joins project A with an invite link (the address is not verified by that).
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${org.id}/invites`, { email: memberEmail, role_id: viewer, project_id: projectA.project.id, send_email: false })
  const member = await Api.as(undefined, baseURL)
  await member.send("POST", "/auth/signup", { email: memberEmail, password, display_name: "Ina Invitee", invite_token: invite.token }, 202)
  const login = await member.send<{ status: string }>("POST", "/auth/login", { email: memberEmail, password })
  expect(login.status).toBe("signed_in")
  memberState = testInfo.outputPath("invitee-state.json")
  await member.context.storageState({ path: memberState })
  await member.dispose()
  // The owner "adds" them to project B: only an invite.
  const maintainer = await roleId(owner, org.id, "maintainer")
  await owner.send("POST", `/orgs/${org.id}/members`, { email: memberEmail, role_id: maintainer, project_id: projectB }, 202)
  await owner.dispose()
})

test("an invited person accepts from their account once their email is verified", async ({ browser }) => {
  const context = await browser.newContext({ storageState: memberState, viewport: { width: 1280, height: 800 } })
  const page = await context.newPage()
  await page.goto("/account")
  await settledPage(page)
  const section = page.getByRole("region", { name: "Invitations" })
  await expect(section).toBeVisible()
  await expect(section.getByText("Verify your email address to accept")).toBeVisible()
  await expect(section.getByRole("button", { name: /^Accept the invite/ })).toBeDisabled()
  // Nothing was granted yet.
  await page.goto(`/projects/${projectB}`)
  await expect(page.getByRole("heading", { level: 1, name: projectBName })).toHaveCount(0)

  sql(`UPDATE users SET email_verified_at = now() WHERE lower(email) = lower('${memberEmail}')`)
  await page.goto("/account")
  await review(page, "account-invitations")
  await page.getByRole("region", { name: "Invitations" }).getByRole("button", { name: /^Accept the invite/ }).click()
  await expect(page.getByText(/^You joined /)).toBeVisible()
  await expect(page.getByRole("region", { name: "Invitations" })).toHaveCount(0)
  await page.goto(`/projects/${projectB}`)
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: projectBName })).toBeVisible()
  await context.close()
})

test("pages carry a nonce-based Content-Security-Policy and run without violations", async ({ page }) => {
  await page.addInitScript(() => {
    const seen: string[] = []
    ;(window as unknown as { __csp: string[] }).__csp = seen
    document.addEventListener("securitypolicyviolation", (e) => seen.push(`${e.violatedDirective} ${e.blockedURI}`))
  })
  const consoleErrors: string[] = []
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) consoleErrors.push(msg.text())
  })
  for (const path of ["/projects", "/settings/members", "/account", "/servers"]) {
    const response = await page.goto(path)
    const csp = response?.headers()["content-security-policy"] ?? ""
    expect(csp, path).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/)
    expect(csp, path).not.toContain("unsafe-eval")
    expect(csp, path).toContain("frame-ancestors 'none'")
    await settledPage(page)
    expect(await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp), path).toEqual([])
  }
  // Job streams, logs and terminals use same-origin WebSockets.
  await page.evaluate(
    () =>
      new Promise<void>((resolve) => {
        const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/v1/jobs/00000000-0000-0000-0000-000000000000/events`)
        ws.onclose = () => resolve()
        setTimeout(resolve, 3000)
      }),
  )
  expect(await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp)).toEqual([])
  expect(consoleErrors).toEqual([])
})
