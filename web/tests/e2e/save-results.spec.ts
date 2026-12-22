import { expect, test, type Page, type Route } from "@playwright/test"
import { settledPage } from "./support/ui"

// A save's result belongs to the save: it stands on its own form's row, however many run beside it, and becomes a toast
// once that row is gone. Both forms here save to one endpoint; it is answered by hand, so nothing on the server changes.
const SETTINGS = "**/api/v1/instance/settings"

type Settings = Record<string, unknown>

async function holdSaves(page: Page) {
  const held: { route: Route; body: Settings }[] = []
  let stored: Settings = {}
  await page.route(SETTINGS, async (route) => {
    if (route.request().method() === "PATCH") {
      held.push({ route, body: route.request().postDataJSON() as Settings })
      return
    }
    const response = await route.fetch()
    stored = { ...((await response.json()) as Settings), ...stored }
    await route.fulfill({ response, json: stored })
  })
  const take = async (field: string) => {
    await expect.poll(() => held.some((save) => field in save.body)).toBe(true)
    return held.splice(
      held.findIndex((save) => field in save.body),
      1,
    )[0]!
  }
  return {
    async succeed(field: string) {
      const { route, body } = await take(field)
      stored = { ...stored, ...body }
      await route.fulfill({ json: stored })
    },
    async fail(field: string, problem: Record<string, unknown> = {}) {
      const { route } = await take(field)
      await route.fulfill({
        status: 409,
        contentType: "application/problem+json",
        json: { type: "about:blank", title: "Conflict", status: 409, code: "conflict", detail: "someone else changed this", ...problem },
      })
    },
    waiting: (field: string) => expect.poll(() => held.some((save) => field in save.body)).toBe(true),
  }
}

const signUp = (page: Page) => page.getByRole("region", { name: "Sign-up", exact: true })
const keep = (page: Page) => page.getByRole("region", { name: "How long to keep", exact: true })
const toasts = (page: Page) => page.locator('[data-slot="toast"]')
const save = (region: ReturnType<typeof keep>) => region.getByRole("button", { name: "Save", exact: true })

async function changeRetention(page: Page) {
  await keep(page).getByRole("textbox").first().fill("23")
  await save(keep(page)).click()
}

// Whichever choice isn't the current one.
async function changeSignUp(page: Page) {
  await signUp(page).getByRole("radio", { checked: false }).first().click()
  await save(signUp(page)).click()
}


test("two saves at once each keep their own result", async ({ page }) => {
  const saves = await holdSaves(page)
  await page.goto("/settings/instance")
  await settledPage(page)

  // The slow one was submitted first and fails last.
  await changeRetention(page)
  await saves.waiting("audit_retention_days")
  await changeSignUp(page)
  await saves.succeed("registration_mode")
  await expect(signUp(page).getByText("Saved", { exact: true })).toBeVisible()
  await expect(keep(page).getByText("Saved", { exact: true })).toHaveCount(0)
  await saves.fail("audit_retention_days")
  await expect(keep(page).getByRole("alert")).toHaveText("Couldn’t save. Someone else changed this.")
  await expect(signUp(page).getByRole("alert")).toHaveCount(0)
  await expect(signUp(page).getByText("Saved", { exact: true })).toBeVisible()

  // The other way round: the one submitted last fails first.
  await save(keep(page)).click()
  await saves.waiting("audit_retention_days")
  await expect(keep(page).getByRole("alert")).toHaveCount(0)
  await changeSignUp(page)
  await saves.fail("registration_mode")
  await expect(signUp(page).getByRole("alert")).toHaveText("Couldn’t save. Someone else changed this.")
  await saves.succeed("audit_retention_days")
  await expect(keep(page).getByText("Saved", { exact: true })).toBeVisible()
  await expect(signUp(page).getByRole("alert")).toBeVisible()
  await expect(toasts(page)).toHaveCount(0)
})

test("a save that answers after its page is left says so in a toast, with its name", async ({ page }) => {
  const saves = await holdSaves(page)
  await page.goto("/settings/instance")
  await settledPage(page)

  await changeRetention(page)
  await saves.waiting("audit_retention_days")
  await changeSignUp(page)
  await saves.waiting("registration_mode")
  await page.getByRole("link", { name: "Encryption keys", exact: true }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Encryption keys" })).toBeVisible()
  await saves.fail("audit_retention_days")
  const failed = toasts(page).filter({ hasText: "Couldn’t save “How long to keep”" })
  await expect(failed).toBeVisible()
  await expect(failed).toContainText("Sign-in and sign-up: Someone else changed this.")
  await saves.succeed("registration_mode")
  await expect(toasts(page).filter({ hasText: "Saved “Sign-up”" })).toBeVisible()

  // Back on the page, neither is said a second time.
  await page.getByRole("link", { name: "Sign-in and sign-up", exact: true }).click()
  await settledPage(page)
  await expect(keep(page)).toBeVisible()
  await expect(keep(page).getByRole("alert")).toHaveCount(0)
  await expect(signUp(page).getByText("Saved", { exact: true })).toHaveCount(0)
})

test("an error for a field the form doesn’t have is said on its row", async ({ page }) => {
  const saves = await holdSaves(page)
  await page.goto("/settings/instance")
  await settledPage(page)
  await changeSignUp(page)
  await saves.fail("registration_mode", { status: 422, code: "invalid_input", detail: "invalid input", errors: [{ field: "/public_url", message: "set the public address first" }] })
  await expect(signUp(page).getByRole("alert")).toHaveText("Couldn’t save. Set the public address first.")
  await expect(toasts(page)).toHaveCount(0)
})
