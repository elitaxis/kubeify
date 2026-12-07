import { expect, test } from "@playwright/test"
import { hydrated, palette } from "./helpers"

test.beforeEach(async ({ page }) => {
  await page.goto("/projects")
  await hydrated(page)
})

test("Ctrl+K opens the palette with the search focused", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await expect(palette(page)).toBeVisible()
  await expect(page.getByRole("combobox", { name: "Search commands" })).toBeFocused()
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
  await expect(options.filter({ hasText: "Backups" })).toHaveAttribute("data-highlighted", "")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/backups$/)
})

test("keywords find sections by other names", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("nodes")
  // Fuzzy matches may follow; the keyword hit comes first.
  await expect(palette(page).getByRole("option").first()).toHaveText("Servers")
})

test("no matches says so", async ({ page }) => {
  await page.keyboard.press("Control+k")
  await page.keyboard.type("zzzzqqq")
  await expect(palette(page).getByText("No matching commands.")).toBeVisible()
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
  const search = page.getByRole("combobox", { name: "Search commands" })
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
  const search = page.getByRole("combobox", { name: "Search commands" })
  await expect(search).toBeFocused()
  await expect(search).toHaveValue("")
  await page.keyboard.type("backups")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/backups$/)
})
