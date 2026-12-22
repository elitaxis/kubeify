import { expect, test } from "@playwright/test"
import { backendState, freshTotp, owner, ownerStatePath, saveOwnerInfo, totp, totpStep } from "./support/backend"
import { review } from "./support/ui"

test.describe.configure({ mode: "serial" })

test("first run: setup, TOTP enrollment, sign out, sign in with TOTP", async ({ page }) => {
  test.setTimeout(240_000)
  const { setupToken } = backendState()

  // A fresh install sends every signed-out visit to setup.
  await page.goto("/projects")
  await expect(page).toHaveURL(/\/setup$/)
  await expect(page.getByRole("heading", { level: 1, name: "Create the owner account" })).toBeVisible()
  await review(page, "setup-owner")

  await page.getByLabel("Setup token").fill("kubeify_setup_WRONGWRONGWRONGWRONGWRONGWRONGWRONGWRONGWRONGWRONGWRONGWR")
  await page.getByLabel("Organization name").fill(owner.org)
  await page.getByLabel("Your name").fill(owner.name)
  await page.getByLabel("Email").fill(owner.email)
  await page.getByLabel("Password").fill(owner.password)
  await page.getByRole("button", { name: "Create owner account" }).click()
  await expect(page.locator("[data-slot=field-error]").filter({ hasText: "The setup token is incorrect." })).toBeVisible()

  await page.getByLabel("Setup token").fill(setupToken)
  await page.getByRole("button", { name: "Create owner account" }).click()

  // Step 2: the second factor is recommended, not forced.
  await expect(page.getByRole("heading", { level: 1, name: "Add a second sign-in step" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Skip for now" })).toBeVisible()
  await review(page, "setup-second-factor")

  await page.getByRole("button", { name: "Set up", exact: true }).click()
  await expect(page.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible()
  const secret = (await page.getByRole("button", { name: "Copy setup key" }).locator("xpath=preceding-sibling::code").textContent())?.trim() ?? ""
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/)
  await review(page, "setup-totp")

  const enrollStep = totpStep()
  await page.getByLabel("Code from the app").fill(totp(secret, enrollStep))
  await expect(page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")).toHaveCount(10)
  await expect(page.getByText("Save these now. You won’t see them again.")).toBeVisible()
  await review(page, "setup-recovery-codes")
  saveOwnerInfo({ totpSecret: secret, lastStep: enrollStep })

  // Leaving needs the explicit acknowledgement: nothing shows these codes again.
  const done = page.getByRole("button", { name: "Continue to Kubeify" })
  await expect(done).toBeDisabled()
  await page.getByRole("checkbox", { name: "I’ve saved these codes somewhere safe" }).click()
  await done.click()
  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible()
  // The single org shows by name, without a switcher.
  await expect(page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name: owner.org })).toBeVisible()
  await expect(page.getByRole("button", { name: /Switch organization/ })).toHaveCount(0)

  // Setup is closed for good.
  await page.goto("/setup")
  await expect(page.getByRole("heading", { level: 1, name: "Setup is already done" })).toBeVisible()
  await review(page, "setup-completed")

  // Sign out from the account menu (on the home page, so the sign-in page has nothing to return to).
  await page.goto("/overview")
  await page.getByRole("button", { name: `Account: ${owner.name}` }).click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByRole("heading", { level: 1, name: "Sign in" })).toBeVisible()
  await review(page, "sign-in")

  // A protected page remembers where you were going.
  await page.goto("/settings/members")
  await expect(page).toHaveURL(/\/login\?return_to=%2Fsettings%2Fmembers$/)

  await page.getByLabel("Email").fill(owner.email)
  await page.getByLabel("Password").fill("not the password at all")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("The email or password is incorrect.")

  await page.getByLabel("Password").fill(owner.password)
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page).toHaveURL(/\/login\/mfa/)
  await expect(page.getByRole("heading", { level: 1, name: "Confirm it’s you" })).toBeVisible()
  // The one-time handle never stays in the address bar.
  expect(new URL(page.url()).hash).toBe("")
  await review(page, "sign-in-totp")

  await page.getByLabel("Authentication code").fill("000000")
  await expect(page.getByRole("main").getByRole("alert")).toContainText("That code didn’t work")

  const { code, step } = await freshTotp(secret, enrollStep)
  await page.getByLabel("Authentication code").fill(code)
  await expect(page).toHaveURL(/\/settings\/members$/)
  await expect(page.getByRole("heading", { level: 1, name: "Members" })).toBeVisible()
  saveOwnerInfo({ totpSecret: secret, lastStep: step })

  // The other tests run as this signed-in owner.
  await page.context().storageState({ path: ownerStatePath })
})
