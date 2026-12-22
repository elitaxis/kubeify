import { expect, test } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"

test.beforeEach(async ({ page }) => {
  await page.goto("/projects")
  await hydrated(page)
})

test("Ctrl+K opens the palette with the search focused", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await expect(palette(page)).toBeVisible()
  await expect(page.getByRole("combobox", { name: "Search or jump to" })).toBeFocused()
})

test("the trigger shows its shortcut", async ({ page }) => {
  const trigger = page.getByRole("button", { name: /^Search/ })
  await expect(trigger).toHaveAttribute("aria-keyshortcuts", /Control\+K|Meta\+K/i)
  await expect(trigger.locator("kbd")).toHaveText(/Ctrl\+K|⌘K/)
})

test("typing and Enter navigates, then the palette closes", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("serv")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/servers$/)
  await expect(palette(page)).toBeHidden()
  await expect(page.getByRole("heading", { level: 1, name: "Servers" })).toBeVisible()
})

test("arrow keys move the highlight", async ({ page }) => {
  await page.keyboard.press("Control+k")
  const options = palette(page).getByRole("option")
  await expect(options.first()).toHaveAttribute("data-highlighted", "")
  await page.keyboard.press("ArrowDown")
  await page.keyboard.press("ArrowDown")
  await page.keyboard.press("ArrowDown")
  await page.keyboard.press("ArrowDown")
  await expect(options.filter({ hasText: "Backups" })).toHaveAttribute("data-highlighted", "")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/backups$/)
})

test("keywords find sections by other names", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("nodes")
  // Fuzzy matches may follow; the keyword hit comes first.
  // Go to's commands show their G chord.
  await expect(palette(page).getByRole("option").first()).toHaveText(/^Servers\s*GS$/)
})

test("no matches says so", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("zzzzqqq")
  await expect(palette(page).getByText("Nothing matches.")).toBeVisible()
})

test("the theme page switches the theme from the keyboard", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("theme")
  await page.keyboard.press("Enter")
  await expect(palette(page).getByRole("option", { name: /Use dark theme/ })).toBeVisible()
  await page.keyboard.type("dark")
  await page.keyboard.press("Enter")
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "dark")
  await expect(palette(page)).toBeHidden()
})

test("Escape goes back a page, clears the search, then closes and returns focus to the trigger", async ({ page }) => {
  const trigger = page.getByRole("button", { name: /^Search/ })
  await trigger.click()
  await page.keyboard.type("theme")
  await page.keyboard.press("Enter")
  await expect(palette(page).getByRole("option", { name: /Use light theme/ })).toBeVisible()
  const search = page.getByRole("combobox", { name: "Search or jump to" })
  await page.keyboard.press("Escape")
  await expect(palette(page).getByRole("option", { name: "Change theme…" })).toBeVisible()
  await expect(search).toHaveValue("theme")
  await page.keyboard.press("Escape")
  await expect(search).toHaveValue("")
  await expect(palette(page).getByRole("option", { name: "Projects" })).toBeVisible()
  await page.keyboard.press("Escape")
  await expect(palette(page)).toBeHidden()
  await expect(trigger).toBeFocused()
})

test("reopening while the palette is still fading out starts with an empty search", async ({ page }) => {
  // A long exit transition stands in for a slow machine, where a heavy page rendered by the command keeps
  // the palette mounted for a while after it closes.
  await page.addStyleTag({ content: ":root { --duration-base: 3s !important; }" })
  await page.keyboard.press("Control+k")
  await page.keyboard.type("serv")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/servers$/)
  await page.keyboard.press("Control+k")
  const search = page.getByRole("combobox", { name: "Search or jump to" })
  await expect(search).toBeFocused()
  await expect(search).toHaveValue("")
  await page.keyboard.type("backups")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/backups$/)
})

test("before anything is typed it shows Go to and Recent; settings pages wait for a search", async ({ page }) => {
  await page.keyboard.press("Control+k")
  const dialog = palette(page)
  await expect(dialog.getByRole("option", { name: "Projects" })).toBeVisible()
  await expect(dialog.getByRole("option", { name: "Audit log" })).toHaveCount(0)
  await expect(dialog.getByText("Settings", { exact: true })).toHaveCount(1) // Go to's Settings, not a group
  await page.keyboard.type("audit")
  await expect(dialog.getByRole("option").first()).toHaveText(/^Audit log/)
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/settings\/audit$/)

  // What was opened comes back under Recent, first.
  await page.keyboard.press("Control+k")
  await expect(dialog.getByRole("group", { name: "Recent" }).getByRole("option")).toHaveText([/^Audit log/])
  await page.keyboard.press("Escape")
})

test.describe("resources", () => {
  test("every resource is found from anywhere, ranked by its name, and opens on its canvas", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/projects")
    await hydrated(page)
    await page.keyboard.press("Control+k")
    // Typed before the resources have loaded: "wor" first matches only a keyword ("network"); once the
    // resources arrive, the name match takes the highlight.
    await page.keyboard.type("wor")
    const first = palette(page).getByRole("option").first()
    await expect(first).toContainText("worker")
    await expect(first).toContainText("larchwood · production")
    await expect(first).toHaveAttribute("data-highlighted", "")
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(new RegExp(`/projects/${sampleIds.project}\\?environment=production&resource=worker$`))
  })

  test("on its own canvas the page's command opens it in place, without a second row", async ({ page }) => {
    await installSampleApi(page)
    await page.goto(`/projects/${sampleIds.project}?environment=production`)
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await page.keyboard.press("Control+k")
    await page.keyboard.type("worker")
    await expect(palette(page).getByRole("option", { name: /^worker\s*larchwood · production/ })).toHaveCount(1)
  })
})
