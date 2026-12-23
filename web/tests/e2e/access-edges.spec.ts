import { expect, test, type Browser, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, ownerStatePath, roleId, sql, unique } from "./support/backend"
import { settledPage } from "./support/ui"

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"

async function signedInAs(browser: Browser, statePath: string): Promise<Page> {
  const context = await browser.newContext({ storageState: statePath, viewport: { width: 1280, height: 800 } })
  return context.newPage()
}

function userWhere(email: string): string {
  return `(SELECT id FROM users WHERE email = '${email}')`
}

// Ten minutes after signing in, sensitive changes need proof again.
function ageSessions(email: string) {
  sql(`UPDATE sessions SET created_at = now() - interval '1 hour' WHERE user_id = ${userWhere(email)}`)
}

async function openCreateToken(page: Page, name: string) {
  await page.goto("/account/tokens")
  await settledPage(page)
  await page.getByRole("button", { name: /Create token/ }).first().click()
  const dialog = page.getByRole("dialog", { name: "Create API token" })
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill(name)
  await dialog.getByLabel("See the organization").check()
  await dialog.getByRole("button", { name: "Create token" }).click()
}

async function newMember(prefix: string, role: string, statePath: string) {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, role), prefix, statePath, baseURL)
  await owner.dispose()
  return { org, member }
}

test("a passkey-only account confirms a new API token with its passkey", async ({ browser }, testInfo) => {
  const { member } = await newMember("passkey-only", "viewer", testInfo.outputPath("state.json"))
  const page = await signedInAs(browser, member.statePath)
  const cdp = await page.context().newCDPSession(page)
  await cdp.send("WebAuthn.enable")
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })

  // Fresh sign-in: adding the passkey needs no proof.
  await page.goto("/account/security")
  await settledPage(page)
  await page.getByRole("button", { name: "Add passkey" }).click()
  await page.getByRole("dialog", { name: "Add a passkey" }).getByRole("button", { name: "Continue" }).click()
  await expect(page.getByRole("table", { name: "Passkeys", exact: true }).getByRole("row")).toHaveCount(2)

  // Passkey only, and the sign-in is no longer recent.
  sql(`DELETE FROM user_passwords WHERE user_id = ${userWhere(member.email)}`)
  ageSessions(member.email)

  const name = unique("passkey-token")
  await openCreateToken(page, name)
  const prompt = page.getByRole("dialog", { name: "Confirm it’s you" })
  await expect(prompt.getByText("Use your passkey to continue.")).toBeVisible()
  await expect(prompt.getByLabel("Password")).toHaveCount(0)
  await prompt.getByRole("button", { name: "Use passkey" }).click()
  await expect(page.getByRole("heading", { name: "Token created" })).toBeVisible()
  await page.context().close()
})

test("a passkey-only account sets a password after its sign-in is no longer recent", async ({ browser }, testInfo) => {
  const { member } = await newMember("passkey-password", "viewer", testInfo.outputPath("state.json"))
  const page = await signedInAs(browser, member.statePath)
  const cdp = await page.context().newCDPSession(page)
  await cdp.send("WebAuthn.enable")
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
  await page.goto("/account/security")
  await settledPage(page)
  await page.getByRole("button", { name: "Add passkey" }).click()
  await page.getByRole("dialog", { name: "Add a passkey" }).getByRole("button", { name: "Continue" }).click()
  await expect(page.getByRole("table", { name: "Passkeys", exact: true }).getByRole("row")).toHaveCount(2)

  sql(`DELETE FROM user_passwords WHERE user_id = ${userWhere(member.email)}`)
  ageSessions(member.email)
  await page.reload()
  await settledPage(page)

  const section = page.getByRole("region", { name: "Password" })
  await expect(section.getByLabel("Current password")).toHaveCount(0)
  await section.getByLabel("New password", { exact: true }).fill("a brand new passphrase 42")
  await section.getByLabel("Confirm new password").fill("a brand new passphrase 42")
  await section.getByRole("button", { name: "Set password" }).click()
  const prompt = page.getByRole("dialog", { name: "Confirm it’s you" })
  await expect(prompt.getByText("Use your passkey to continue.")).toBeVisible()
  await prompt.getByRole("button", { name: "Use passkey" }).click()
  await expect(page.getByText("Password changed", { exact: true })).toBeVisible()
  expect(sql(`SELECT count(*) FROM user_passwords WHERE user_id = ${userWhere(member.email)}`)).toBe("1")
  await expect(section.getByLabel("Current password")).toBeVisible()
  await page.context().close()
})

test("an account without a password, code or passkey signs in again instead", async ({ browser }, testInfo) => {
  const { member } = await newMember("sso-only", "viewer", testInfo.outputPath("state.json"))
  sql(`DELETE FROM user_passwords WHERE user_id = ${userWhere(member.email)}`)
  ageSessions(member.email)
  const page = await signedInAs(browser, member.statePath)
  await openCreateToken(page, unique("sso-token"))
  const prompt = page.getByRole("dialog", { name: "Confirm it’s you" })
  await expect(prompt.getByText(/sign in again to continue/)).toBeVisible()
  await expect(prompt.getByRole("textbox")).toHaveCount(0)
  await prompt.getByRole("button", { name: "Sign in again" }).click()
  await expect(page).toHaveURL(/\/login\?return_to=%2Faccount%2Ftokens$/)
  await page.context().close()
})

// The dashboard used to judge "the only organization" by the orgs the admin belongs to.
test("an instance admin in a single org can still delete it when others exist", async ({ browser }, testInfo) => {
  const { org, member } = await newMember("lone-admin", "viewer", testInfo.outputPath("state.json"))
  const admin = await Api.as(member.statePath, baseURL)
  const { items } = await admin.get<{ items: { id: string; user: { email: string } }[] }>(`/orgs/${org.id}/members`)
  await admin.send("DELETE", `/memberships/${items.find((row) => row.user.email === member.email)!.id}`)
  sql(`UPDATE users SET instance_admin = TRUE WHERE email = '${member.email}'`)
  const spare = await admin.send<{ id: string; name: string; slug: string }>("POST", "/orgs", { name: unique("Spare") })
  await admin.dispose()

  const page = await signedInAs(browser, member.statePath)
  await page.goto("/settings/org")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Organization" })).toBeVisible()
  await expect(page.getByText("This is the only organization.")).toHaveCount(0)
  await page.getByRole("button", { name: "Delete organization" }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill(spare.slug)
  await confirm.getByRole("button", { name: "Delete organization" }).click()
  await expect(page).toHaveURL(/\/overview$/)
  const owner = await Api.as(ownerStatePath, baseURL)
  const all = await owner.get<{ items: { id: string }[] }>("/instance/orgs")
  expect(all.items.some((item) => item.id === spare.id)).toBe(false)
  await owner.dispose()
  await page.context().close()
})

// Leaving lives on the Members page, so every member can reach it, with or without member:read.
test("a custom role without member:read can find Members and leave", async ({ browser }, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const role = await owner.send<{ id: string }>("POST", `/orgs/${org.id}/roles`, { name: unique("Readers"), permissions: ["org:read", "project:read"] })
  const member = await inviteMember(owner, org.id, role.id, "reader", testInfo.outputPath("state.json"), baseURL)
  await owner.dispose()

  const page = await signedInAs(browser, member.statePath)
  await page.goto("/settings/org")
  await settledPage(page)
  await page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Members" }).click()
  await expect(page).toHaveURL(/\/settings\/members$/)
  await settledPage(page)
  // Only their own row.
  await expect(page.getByRole("table", { name: "Members", exact: true }).getByRole("row")).toHaveCount(2)
  await page.getByRole("button", { name: `Actions for ${member.email}` }).click()
  await page.getByRole("menuitem", { name: "Leave organization" }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill(member.email)
  await confirm.getByRole("button", { name: "Leave organization" }).click()
  await expect(page.getByRole("region", { name: "Status messages" }).getByText("You left")).toBeVisible()
  await page.context().close()
})
