import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, owner, ownerStatePath, roleId, totp, totpStep, unique } from "./support/backend"
import { review, settledPage } from "./support/ui"

// Creating a token needs a recent sign-in; past 10 minutes the dashboard asks for the password first.
async function createConfirmingIfAsked(page: Page, submit: () => Promise<void>) {
  await submit()
  const prompt = page.getByRole("dialog", { name: "Confirm it’s you" })
  const created = page.getByRole("heading", { name: "Token created" })
  await expect(prompt.or(created)).toBeVisible()
  if (await prompt.isVisible()) {
    await prompt.getByLabel("Password").fill(owner.password)
    await prompt.getByRole("button", { name: "Continue" }).click()
  }
}

test("create an API token: shown once, then listed and revocable", async ({ page }) => {
  const name = unique("ci-deploy")
  await page.goto("/account/tokens")
  await settledPage(page)
  await page.getByRole("button", { name: /Create token/ }).first().click()
  const dialog = page.getByRole("dialog")
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill(name)
  await dialog.getByRole("button", { name: "Create token" }).click()
  await expect(dialog.getByRole("alert")).toHaveText("Choose at least one permission.")
  await dialog.getByLabel("See projects and their environments").check()
  await dialog.getByLabel("Deploy and redeploy").check()
  // Only permissions the owner holds are offered (owner-only ones never are).
  await expect(dialog.getByLabel("Delete the organization")).toHaveCount(0)
  await review(page, "token-create")
  await createConfirmingIfAsked(page, () => dialog.getByRole("button", { name: "Create token" }).click())

  await expect(dialog.getByRole("heading", { name: "Token created" })).toBeVisible()
  await expect(dialog.getByText("Copy it now. You won’t see it again.")).toBeVisible()
  await expect(dialog.locator("code")).toHaveText(/^kbt_/)
  await review(page, "token-created")
  await dialog.getByRole("button", { name: "Done" }).click()

  const row = page.getByRole("table", { name: "API tokens", exact: true }).getByRole("row", { name: new RegExp(name) })
  await expect(row).toContainText("2 permissions")
  await review(page, "tokens")

  await row.getByRole("button", { name: `Revoke ${name}` }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill(name)
  await confirm.getByRole("button", { name: "Revoke token" }).click()
  await expect(row).toContainText("Revoked")
})

test("sessions mark this browser and can't sign it out from the row", async ({ page }) => {
  await page.goto("/account/sessions")
  await settledPage(page)
  const current = page.getByRole("table", { name: "Sessions", exact: true }).getByRole("row").filter({ hasText: "This browser" })
  await expect(current).toHaveCount(1)
  await expect(current.getByRole("button", { name: /^Sign out/ })).toHaveCount(0)
  await review(page, "sessions")
})

test("profile and security show the real account", async ({ page }) => {
  await page.goto("/account")
  await settledPage(page)
  await expect(page.getByLabel("Name")).toHaveValue(owner.name)
  await expect(page.getByRole("main").getByText(owner.email, { exact: true })).toBeVisible()
  await review(page, "account-profile")

  await page.goto("/account/security")
  await settledPage(page)
  const twoFactor = page.getByRole("region", { name: "Two-factor authentication" })
  await expect(twoFactor.getByText("On", { exact: true })).toBeVisible()
  await expect(twoFactor.getByText(/codes left/)).toBeVisible()
  await review(page, "account-security")
})

// A member without two-factor turns on an authenticator app: the recovery codes appear in the same step,
// and it closes only after they're confirmed saved.
test("turning on an authenticator app shows the recovery codes right away", async ({ browser }, testInfo) => {
  const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
  const api = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(api)
  const member = await inviteMember(api, org.id, await roleId(api, org.id, "viewer"), "totp-enroll", testInfo.outputPath("member-state.json"), baseURL)
  await api.dispose()

  const context = await browser.newContext({ storageState: member.statePath, viewport: { width: 1280, height: 800 } })
  const page = await context.newPage()
  await page.goto("/account/security")
  await settledPage(page)
  const twoFactor = page.getByRole("region", { name: "Two-factor authentication" })
  await expect(twoFactor.getByText("Off", { exact: true })).toBeVisible()
  await twoFactor.getByRole("button", { name: "Set up" }).click()

  await expect(twoFactor.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible()
  const secret = (await twoFactor.getByRole("button", { name: "Copy setup key" }).locator("xpath=preceding-sibling::code").textContent())?.trim() ?? ""
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/)
  await twoFactor.getByLabel("Code from the app").fill(totp(secret, totpStep()))

  const codes = twoFactor.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")
  await expect(codes).toHaveCount(10)
  await expect(twoFactor.getByText("On", { exact: true })).toBeVisible()
  // The codes stay up while the account reloads; nothing that would replace them is offered meanwhile.
  await expect(codes).toHaveCount(10)
  await expect(twoFactor.getByRole("button", { name: "Generate new codes" })).toHaveCount(0)
  await expect(twoFactor.getByRole("button", { name: "Cancel" })).toHaveCount(0)
  await review(page, "account-security-recovery-codes")

  const done = twoFactor.getByRole("button", { name: "Done" })
  await expect(done).toBeDisabled()
  await twoFactor.getByRole("checkbox", { name: "I’ve saved these codes somewhere safe" }).click()
  await done.click()
  await expect(codes).toHaveCount(0)
  await expect(twoFactor.getByText("10 codes left")).toBeVisible()
  await context.close()
})

test("the account menu and the palette reach account pages", async ({ page }) => {
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: `Account: ${owner.name}` }).click()
  await page.getByRole("menuitem", { name: "Security" }).click()
  await expect(page).toHaveURL(/\/account\/security$/)

  await page.keyboard.press("Control+k")
  await page.keyboard.type("api tokens")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/account\/tokens$/)
})
