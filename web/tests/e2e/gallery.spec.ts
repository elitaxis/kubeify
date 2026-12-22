import { expect, test } from "@playwright/test"
import { galleryPages, hydrated, settled } from "./helpers"

test.beforeEach(async ({ page }) => {
  await page.goto("/_gallery")
  await hydrated(page)
})

test("the gallery says its data is sample data", async ({ page }) => {
  await expect(page.getByText("Sample data for design review. Nothing on this page is live.").first()).toBeVisible()
  await expect(page.getByRole("heading", { level: 1, name: "Design kit" })).toBeVisible()
})

test("the gallery keeps the example project trail out of the app header", async ({ page }) => {
  const header = page.getByRole("banner")
  await expect(header.getByText("Design kit", { exact: true })).toBeVisible()
  await expect(header).not.toContainText("larchwood")
  await expect(page.getByRole("main").getByRole("navigation", { name: "Breadcrumb" })).toContainText("larchwood")
})

test("every screen mock is linked and renders its heading", async ({ page }) => {
  for (const mock of galleryPages.slice(1)) {
    await page.goto(mock.path)
    await settled(page)
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1)
    await expect(page.getByText(/^Sample data/).first()).toBeVisible()
  }
})

test("tables sort from their headers", async ({ page }) => {
  const table = page.getByRole("table", { name: "Resources in production" })
  const firstCell = table.locator("tbody tr").first().locator("th")
  await expect(firstCell).toHaveText(/^api/)
  await table.getByRole("button", { name: /Name/ }).click()
  await expect(table.getByRole("columnheader", { name: /Name/ })).toHaveAttribute("aria-sort", "descending")
  await expect(firstCell).toHaveText(/^worker/)
})

test("narrow tables keep identifiers intact while the other columns scroll", async ({ page }) => {
  const table = page.getByRole("table", { name: "Resources, narrow" })
  await table.scrollIntoViewIfNeeded()
  for (const value of ["postgres", "ghcr.io/larchwood/api:4.12.1"]) {
    const cell = table.getByText(value, { exact: true })
    expect(await cell.evaluate((element) => {
      const range = document.createRange()
      range.selectNodeContents(element)
      return range.getClientRects().length
    })).toBe(1)
  }
  const column = table.getByRole("columnheader").first()
  const left = await column.evaluate((element) => element.getBoundingClientRect().left)
  const scroll = await table.evaluate((element) => {
    const frame = element.parentElement!
    frame.scrollLeft = 80
    return frame.scrollLeft
  })
  expect(scroll).toBeGreaterThan(0)
  expect(await column.evaluate((element) => element.getBoundingClientRect().left)).toBeCloseTo(left)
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
  const search = page.getByRole("searchbox", { name: /Search Runtime log/ })
  await search.fill("readiness probe failed")
  await expect(page.getByText(/^1 of \d+$/)).toBeVisible()
  await search.press("Enter")
  await expect(page.getByText(/^2 of \d+$/)).toBeVisible()
  const follow = page.getByRole("switch", { name: "Follow" })
  await expect(follow).not.toBeChecked()
  await follow.click()
  await expect(follow).toBeChecked()
})

test("a short task dialog fits its form and centers vertically", async ({ page }) => {
  await page.locator('[aria-labelledby="overlays-title"]').getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add a domain" })
  await expect(dialog).toBeVisible()
  await expect.poll(() => dialog.evaluate((element) => {
    const { top, bottom, height } = element.getBoundingClientRect()
    return height < innerHeight / 2 && Math.abs(top - (innerHeight - bottom)) < 2
  })).toBe(true)
})

test("a password manager's inline menu settles inside a dialog instead of fighting the toast layer", async ({ page }) => {
  await page.locator('[aria-labelledby="overlays-title"]').getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add a domain" })
  await dialog.getByRole("textbox", { name: "Domain" }).focus()
  // Stand-in for Bitwarden's inline menu (autofill-inline-menu-content.service.ts and the toggle listeners in
  // collect-autofill-content.service.ts): a manual popover appended inside the modal that holds the focused field,
  // re-shown 100 ms after any other popover or dialog opens. Bitwarden turns itself off with a "this page is
  // interfering" alert on the seventh re-show within 5 s; the toast region used to answer each one with its own.
  const result = await page.evaluate(async () => {
    const container = document.activeElement?.closest<HTMLElement>('[role="dialog"][aria-modal="true"]')
    const menu = document.createElement("div")
    menu.setAttribute("popover", "manual")
    ;(container ?? document.body).append(menu)
    menu.showPopover()
    let raises = 0
    const raise = () => {
      const others = [...document.querySelectorAll(":modal, :popover-open")].filter((element) => element !== menu)
      if (!others.length || !menu.isConnected) return
      menu.hidePopover()
      menu.showPopover()
      raises++
    }
    for (const element of document.querySelectorAll("[popover], dialog")) {
      if (element === menu) continue
      element.addEventListener("toggle", (event) => {
        if ((event as ToggleEvent).newState === "open") setTimeout(raise, 100)
      })
    }
    raise()
    await new Promise((resolve) => setTimeout(resolve, 2000))
    menu.remove()
    return { inDialog: Boolean(container), raises }
  })
  expect(result.inDialog).toBe(true)
  expect(result.raises).toBeLessThanOrEqual(2)
})

test("destructive confirm stays disarmed until the name is typed", async ({ page }) => {
  await page.getByRole("button", { name: "Delete database" }).click()
  const dialog = page.getByRole("alertdialog", { name: /Delete database postgres/ })
  await expect(dialog).toBeVisible()
  const confirm = dialog.getByRole("button", { name: "Delete database" })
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

test("a save says how it went on its own row, and a new change takes it back", async ({ page }) => {
  const form = page.getByRole("form", { name: "Sample settings" })
  const name = form.getByLabel("Name")
  await expect(form.getByRole("button", { name: "Save" })).toHaveCount(0)
  await name.fill("api two")
  await form.getByRole("button", { name: "Save" }).click()
  await expect(form.getByText("Saved. It applies with the next deploy.")).toBeVisible()
  await expect(form.getByRole("button", { name: "Save" })).toHaveCount(0)
  await name.fill("fail")
  await expect(form.getByText("Saved", { exact: true })).toHaveCount(0)
  await form.getByRole("button", { name: "Save" }).click()
  await expect(form.getByRole("alert")).toHaveText("Couldn’t save. Another app has this name.")
  await expect(form.getByRole("button", { name: "Save" })).toBeEnabled()
  await form.getByRole("button", { name: "Discard" }).click()
  await expect(form.getByRole("alert")).toHaveCount(0)
  await expect(page.locator('[data-slot="toast"]')).toHaveCount(0)
})

test("the same toast twice is one, a slow one turns into its result, and Dismiss moves nothing", async ({ page }) => {
  const toasts = page.locator('[data-slot="toast"]')
  await page.getByRole("button", { name: "Show success" }).click()
  await page.getByRole("button", { name: "Show success" }).click()
  await expect(toasts).toHaveCount(1)
  const title = toasts.getByText("Deploy queued")
  // Once it has slid in.
  await toasts.evaluate((element) => Promise.all(element.getAnimations().map((animation) => animation.finished)))
  const before = await title.boundingBox()
  const dismiss = toasts.getByRole("button", { name: "Dismiss" })
  await expect(dismiss).toHaveCSS("opacity", "0")
  await toasts.hover()
  await expect(dismiss).toHaveCSS("opacity", "1")
  expect(await title.boundingBox()).toEqual(before)
  await dismiss.click()
  await expect(toasts).toHaveCount(0)
  await page.getByRole("button", { name: "Show loading" }).click()
  await expect(toasts).toContainText("Testing the connection…")
  await expect(toasts).toContainText("The connection works")
  await expect(toasts).toHaveCount(1)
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

test("every status dot sits beside words that say the same thing", async ({ page }) => {
  for (const path of ["/_gallery", "/_gallery/screens/project", "/_gallery/screens/servers"]) {
    await page.goto(path)
    await hydrated(page)
    const unlabeled = await page.locator("[data-status-dot]").evaluateAll((dots) =>
      dots.filter((dot) => !(dot.parentElement?.textContent ?? "").trim()).map((dot) => dot.parentElement?.outerHTML),
    )
    expect(unlabeled, path).toEqual([])
  }
})
