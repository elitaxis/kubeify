import { expect, test, type Page } from "@playwright/test"
import { owner, unique } from "./support/backend"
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
  await dialog.getByLabel("Name").fill(name)
  await dialog.getByRole("button", { name: "Create token" }).click()
  await expect(dialog.getByRole("alert")).toHaveText("Pick at least one scope.")
  await dialog.getByLabel("project:read").check()
  await dialog.getByLabel("deploy:create").check()
  // Only permissions the owner holds are offered (owner-only ones never are).
  await expect(dialog.getByLabel("org:delete")).toHaveCount(0)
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

test("the account menu and the palette reach account pages", async ({ page }) => {
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: new RegExp(`^${owner.name}`) }).click()
  await page.getByRole("menuitem", { name: "Security" }).click()
  await expect(page).toHaveURL(/\/account\/security$/)

  await page.keyboard.press("Control+k")
  await page.keyboard.type("api tokens")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/account\/tokens$/)
})
