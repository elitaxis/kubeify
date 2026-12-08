import { expect, test } from "@playwright/test"
import { review, settledPage } from "./support/ui"
import { Api, sql } from "./support/backend"

// Every Phase 1 screen not already covered by a flow: axe in both themes and screenshots.
const signedIn = [
  { path: "/projects", heading: "Projects", shot: "projects" },
  { path: "/settings", heading: "Settings", shot: "settings-overview" },
  { path: "/account/preferences", heading: "Preferences", shot: "account-preferences" },
  { path: "/settings/org", heading: "Organization", shot: "settings-org" },
  { path: "/settings/roles/new", heading: "New role", shot: "role-new-empty" },
  { path: "/settings/instance/overview", heading: "Instance", shot: "instance-overview" },
  { path: "/settings/instance", heading: "Sign-in and registration", shot: "instance-access" },
  { path: "/settings/instance/providers", heading: "Sign-in providers", shot: "instance-providers" },
  { path: "/settings/instance/mail", heading: "Mail", shot: "instance-mail" },
  { path: "/settings/instance/keys", heading: "Encryption keys", shot: "instance-keys" },
  { path: "/settings/instance/audit", heading: "Instance audit log", shot: "instance-audit" },
] as const

for (const screen of signedIn) {
  test(`${screen.path} passes axe in both themes`, async ({ page }) => {
    await page.goto(screen.path)
    await expect(page.getByRole("heading", { level: 1, name: screen.heading })).toBeVisible()
    await review(page, screen.shot)
  })
}

test("adding an OIDC provider shows its fields and, once saved, the redirect URI", async ({ page }) => {
  await page.goto("/settings/instance/providers/new")
  await settledPage(page)
  await page.getByRole("combobox", { name: "Type" }).click()
  await page.getByRole("option", { name: "OpenID Connect" }).click()
  await expect(page.getByLabel("Issuer or discovery URL")).toBeVisible()
  await expect(page.getByRole("region", { name: "Group to role" })).toBeVisible()
  await page.getByRole("button", { name: "Add rule" }).click()
  await review(page, "instance-provider-new")

  const slug = `sso${Date.now().toString(36)}`
  await page.getByLabel("Name", { exact: true }).fill("Company SSO")
  await page.getByLabel("Slug").fill(slug)
  await page.getByLabel("Client ID").fill("kubeify-dashboard")
  await page.getByLabel("Client secret").fill("an-oidc-client-secret")
  await page.getByLabel("Issuer or discovery URL").fill("https://id.larchwood.example")
  await page.getByRole("region", { name: "Group to role" }).getByRole("textbox", { name: "Group", exact: true }).fill("platform-team")
  await page.getByRole("switch", { name: "Enabled" }).click()
  await page.getByRole("button", { name: "Add provider" }).click()

  await expect(page).toHaveURL(/\/settings\/instance\/providers\/[0-9a-f-]{36}$/)
  await expect(page.getByRole("heading", { level: 1, name: "Company SSO" })).toBeVisible()
  await expect(page.getByRole("region", { name: "Redirect URI" }).locator("code")).toHaveText(new RegExp(`/api/v1/auth/oauth/${slug}/callback$`))
  // The secret is write-only: it shows as set, with a way to replace it.
  await expect(page.getByRole("region", { name: "Credentials" }).getByText("Set", { exact: true })).toBeVisible()
  await expect(page.getByRole("button", { name: "Replace" })).toBeVisible()
  await review(page, "instance-provider")
})

test("a provider whose settings can't be read is listed with only a delete action", async ({ page }) => {
  const owner = Api.forPage(page)
  const slug = `broken${Date.now().toString(36)}`
  const created = await owner.send<{ id: string }>("POST", "/instance/auth/providers", {
    kind: "github",
    slug,
    name: "Broken GitHub",
    enabled: false,
    client_id: "broken-client",
    client_secret: "broken-secret",
    settings: {},
  })
  sql(`UPDATE auth_providers SET settings = '{"written_by_a_newer_release": true}' WHERE id = '${created.id}'`)

  await page.goto("/settings/instance/providers")
  await settledPage(page)
  const row = page.getByRole("row", { name: new RegExp(slug) })
  await expect(row.getByText("Settings unreadable — delete and recreate")).toBeVisible()
  await expect(row.getByRole("link")).toHaveCount(0)
  await row.getByRole("button", { name: "Delete" }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill(slug)
  await confirm.getByRole("button", { name: "Delete provider" }).click()
  await expect(confirm).toBeHidden()
  await expect(page.getByRole("row", { name: new RegExp(slug) })).toHaveCount(0)
})

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } })

  const signedOut = [
    { path: "/login", heading: "Sign in", shot: null },
    { path: "/signup", heading: "Sign-up is closed", shot: "signup-closed" },
    { path: "/forgot-password", heading: "Reset your password", shot: "forgot-password" },
    { path: "/reset-password#token=kbr_not-a-real-token", heading: "Choose a new password", shot: "reset-password" },
    { path: "/reset-password", heading: "Can’t reset the password", shot: "reset-password-invalid" },
    { path: "/verify-email#token=kbv_not-a-real-token", heading: "Can’t verify this email", shot: "verify-email-invalid" },
    { path: "/invite#token=kbi_not-a-real-token", heading: "You’re invited to Kubeify", shot: "invite-signed-out" },
    { path: "/login/mfa", heading: "Sign-in expired", shot: "mfa-expired" },
    { path: "/login?error=oauth_denied", heading: "Sign in", shot: "sign-in-oauth-error" },
  ] as const

  for (const screen of signedOut) {
    test(`${screen.path} passes axe in both themes`, async ({ page }) => {
      await page.goto(screen.path)
      await expect(page.getByRole("heading", { level: 1, name: screen.heading })).toBeVisible()
      if (screen.shot) await review(page, screen.shot)
      else await settledPage(page)
    })
  }

  test("signed-out visits go to sign-in, keeping the destination", async ({ page }) => {
    await page.goto("/settings/roles")
    await expect(page).toHaveURL(/\/login\?return_to=%2Fsettings%2Froles$/)
  })

  test("an OAuth error lands as a plain sentence", async ({ page }) => {
    await page.goto("/login?error=account_exists")
    await expect(page.getByRole("main").getByText(/An account with this email already exists\. Sign in to it another way/)).toBeVisible()
  })

  test("an invite link sends signed-out people to sign-up with the invite", async ({ page }) => {
    await page.goto("/invite#token=kbi_example")
    await expect(page).toHaveURL(/\/invite$/)
    await page.getByRole("link", { name: "Create account" }).click()
    await expect(page.getByRole("heading", { level: 1, name: "Create your account" })).toBeVisible()
    await expect(page.getByText("Use the email address the invite was sent to.")).toBeVisible()
  })
})
