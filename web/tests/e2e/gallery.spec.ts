import { expect, test } from "@playwright/test"
import { galleryPages, hydrated, settled } from "./helpers"

test.beforeEach(async ({ page }) => {
  await page.goto("/_gallery")
  await hydrated(page)
})

test("the gallery says its data is sample data", async ({ page }) => {
  await expect(page.getByText("Sample data for design review. Nothing on this page is live.").first()).toBeVisible()
  await expect(page.getByRole("heading", { level: 1, name: "Design Kit" })).toBeVisible()
})

test("every screen mock is linked and renders its heading", async ({ page }) => {
  for (const mock of galleryPages.slice(1)) {
    await page.goto(mock.path)
    await settled(page)
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1)
    await expect(page.getByText("Static mock").first()).toBeVisible()
  }
})

test("tables sort from their headers", async ({ page }) => {
  const table = page.getByRole("table", { name: "Resources in production" })
  const firstCell = table.locator("tbody tr").first().locator("th")
  await expect(firstCell).toHaveText("api")
  await table.getByRole("button", { name: /Name/ }).click()
  await expect(table.getByRole("columnheader", { name: /Name/ })).toHaveAttribute("aria-sort", "descending")
  await expect(firstCell).toHaveText("worker")
})

test("long tables render only the rows in view", async ({ page }) => {
  const table = page.getByRole("table", { name: "Deploy history" })
  await table.scrollIntoViewIfNeeded()
  await expect(table).toHaveAttribute("aria-rowcount", "241")
  const rows = table.locator("tbody tr:not([aria-hidden])")
  await expect.poll(() => rows.count()).toBeGreaterThan(5)
  expect(await rows.count()).toBeLessThan(60)
})

test("the log viewer finds lines and stops following while you read", async ({ page }) => {
  const search = page.getByRole("searchbox", { name: /Search Build log/ })
  await search.fill("readiness probe failed")
  await expect(page.getByText(/^1 of \d+$/)).toBeVisible()
  await search.press("Enter")
  await expect(page.getByText(/^2 of \d+$/)).toBeVisible()
  await expect(page.getByRole("button", { name: "Follow" })).toHaveAttribute("aria-pressed", "false")
  await page.getByRole("button", { name: "Follow" }).click()
  await expect(page.getByRole("button", { name: "Follow" })).toHaveAttribute("aria-pressed", "true")
})

test("destructive confirm stays disarmed until the name is typed", async ({ page }) => {
  await page.getByRole("button", { name: "Delete Database" }).click()
  const dialog = page.getByRole("alertdialog", { name: /Delete Database postgres/ })
  await expect(dialog).toBeVisible()
  const confirm = dialog.getByRole("button", { name: "Delete Database" })
  await expect(confirm).toBeDisabled()
  const input = dialog.getByRole("textbox", { name: /Type the database name/ })
  await input.fill("postgre")
  await expect(confirm).toBeDisabled()
  await input.fill("postgres")
  await expect(confirm).toBeEnabled()
  await confirm.click()
  await expect(dialog).toBeHidden()
  await expect(page.getByText("postgres deleted", { exact: true })).toBeVisible()
})

test("a secret reveals through its callback and respects permission", async ({ page }) => {
  await page.getByRole("button", { name: "Reveal STRIPE_KEY" }).click()
  await expect(page.locator("code", { hasText: "sk_test_51Hb…sample" })).toBeVisible()
  await page.getByRole("button", { name: "Hide" }).click()
  await expect(page.locator("code", { hasText: "sk_test_51Hb…sample" })).toBeHidden()
  const denied = page.getByRole("button", { name: "Reveal DB_PASSWORD" })
  await expect(denied).toHaveAttribute("aria-disabled", "true")
  await expect(denied).toHaveAccessibleDescription("Revealing needs the Admin role.")
})

test("status never relies on color alone", async ({ page }) => {
  const shapes = await page.locator('svg[data-tone]').evaluateAll((nodes) =>
    [...new Set(nodes.map((node) => `${node.getAttribute("data-tone")}:${node.innerHTML.replace(/class="[^"]*"/g, "")}`))],
  )
  const tones = new Map<string, Set<string>>()
  for (const entry of shapes) {
    const [tone, shape] = [entry.slice(0, entry.indexOf(":")), entry.slice(entry.indexOf(":") + 1)]
    tones.set(tone, (tones.get(tone) ?? new Set()).add(shape))
  }
  const firstShape = [...tones.values()].map((set) => [...set][0])
  expect(new Set(firstShape).size).toBe(tones.size)
})
