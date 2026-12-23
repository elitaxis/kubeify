import { expect, test, type Page } from "@playwright/test"
import { settledPage } from "./support/ui"

const palette = async (page: Page, words: string) => {
  await page.keyboard.press("ControlOrMeta+k")
  await page.getByRole("combobox", { name: /search/i }).last().fill(words)
}

for (const [url, opener] of [
  ["/projects", "New project"],
  ["/account/tokens", "Create token"],
  ["/servers", "Add server"],
  ["/settings/members", "Invite member"],
] as const) {
  test(`Escape gives the focus back to ${opener}`, async ({ page }) => {
    await page.goto(url)
    await settledPage(page)
    const button = page.getByRole("button", { name: opener, exact: true }).first()
    await button.focus()
    await page.keyboard.press("Enter")
    await expect(page.getByRole("dialog")).toBeVisible()
    await page.keyboard.press("Escape")
    await expect(page.getByRole("dialog")).toHaveCount(0)
    await expect(button).toBeFocused()
  })
}

test("New project says what is wrong with its environments", async ({ page }) => {
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: "New project", exact: true }).first().click()
  const dialog = page.getByRole("dialog", { name: "New project" })
  await dialog.getByLabel("Name", { exact: true }).fill(`Twice ${Date.now()}`)
  await dialog.getByLabel("Environments").fill("production, production")
  await dialog.getByRole("button", { name: "Create project" }).click()
  await expect(dialog.getByLabel("Environments")).toHaveAttribute("aria-invalid", "true")
})

test("search finds the tabs of Kubeify’s settings, and offers no sidebar on a phone", async ({ page }) => {
  await page.goto("/overview")
  await settledPage(page)
  await palette(page, "trivy")
  await page.getByRole("option", { name: /Security updates/ }).click()
  await expect(page).toHaveURL(/\/settings\/instance\/security-updates$/)
  await palette(page, "sidebar")
  await expect(page.getByRole("option", { name: /sidebar/i })).toHaveCount(1)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.reload()
  await settledPage(page)
  await palette(page, "sidebar")
  await expect(page.getByRole("option", { name: /sidebar/i })).toHaveCount(0)
})

test("a certificate that isn’t there offers the way back, not a retry", async ({ page }) => {
  await page.goto("/settings/certificates/0193b3f2-0000-7000-8000-00000000c0de")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Certificate not found" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0)
  await expect(page.getByRole("link", { name: "Go to Certificates" })).toBeVisible()
})

test("what a dialog has no field for is said above its buttons", async ({ page }) => {
  await page.route("**/api/v1/orgs/*/projects", async (route) => {
    if (route.request().method() !== "POST") return route.continue()
    await route.fulfill({
      status: 422,
      contentType: "application/problem+json",
      json: { type: "about:blank", title: "Invalid input", status: 422, code: "invalid_input", detail: "invalid input", errors: [{ field: "/something_else", message: "this plan allows 3 projects" }] },
    })
  })
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: "New project", exact: true }).first().click()
  const dialog = page.getByRole("dialog", { name: "New project" })
  await dialog.getByLabel("Name", { exact: true }).fill("Fourth")
  await dialog.getByRole("button", { name: "Create project" }).click()
  await expect(dialog.getByRole("alert")).toHaveText("This plan allows 3 projects.")
})

test("a dialog says the refused field it has no place for, beside the one it shows", async ({ page }) => {
  await page.route("**/api/v1/orgs/*/projects", async (route) => {
    if (route.request().method() !== "POST") return route.continue()
    await route.fulfill({
      status: 422,
      contentType: "application/problem+json",
      json: {
        type: "about:blank", title: "Invalid input", status: 422, code: "invalid_input", detail: "invalid input",
        errors: [{ field: "/name", message: "this name is taken" }, { field: "/something_else", message: "this plan allows 3 projects" }],
      },
    })
  })
  await page.goto("/projects")
  await settledPage(page)
  await page.getByRole("button", { name: "New project", exact: true }).first().click()
  const dialog = page.getByRole("dialog", { name: "New project" })
  await dialog.getByLabel("Name", { exact: true }).fill("Fourth")
  await dialog.getByRole("button", { name: "Create project" }).click()
  await expect(dialog.getByLabel("Name", { exact: true })).toHaveAttribute("aria-invalid", "true")
  await expect(dialog.getByText("This plan allows 3 projects.")).toBeVisible()
})

test("a folded section stays open while its last value is deleted", async ({ page }) => {
  await page.goto("/settings/instance/providers/new")
  await settledPage(page)
  await page.getByRole("combobox", { name: "Type" }).click()
  await page.getByRole("option", { name: /OpenID|OIDC/ }).click()
  await page.getByText("Advanced", { exact: true }).click()
  const scopes = page.getByLabel("Permissions to request (scopes)")
  await scopes.fill("openid")
  await scopes.fill("")
  await expect(scopes).toBeVisible()
  await expect(scopes).toBeFocused()
})
