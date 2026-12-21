import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"

test.describe("phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true })

  test("the sidebar becomes a tab bar with the same destinations", async ({ page }) => {
    await page.goto("/projects")
    await hydrated(page)
    await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeHidden()
    const tabs = page.getByRole("navigation", { name: "Main" })
    await expect(tabs.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Builds", "Backups", "AI chat", "Settings"])
    await expect(tabs).toBeInViewport()
    await tabs.getByRole("link", { name: "Backups" }).click()
    await expect(page).toHaveURL(/\/backups$/)
    await expect(tabs.getByRole("link", { name: "Backups" })).toHaveAttribute("aria-current", "page")
  })

  test("the phone bar has search and the account; Escape closes the account menu and returns focus", async ({ page }) => {
    await page.goto("/servers")
    await hydrated(page)
    const banner = page.getByRole("banner")
    await expect(banner.getByRole("button", { name: /^Search/ })).toBeVisible()
    const account = banner.getByRole("button", { name: /^Account:/ })
    await account.focus()
    await page.keyboard.press("Enter")
    await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeVisible()
    await page.keyboard.press("Escape")
    await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeHidden()
    await expect(account).toBeFocused()
  })

  test("the attention total leads the four overview links on phones", async ({ page }) => {
    await page.goto("/_gallery/screens/overview")
    await hydrated(page)
    const totals = page.getByRole("group", { name: "At a glance" })
    const links = totals.getByRole("link")
    await expect(links).toHaveCount(4)
    const attention = totals.getByText(/need attention/)
    const bottom = await attention.evaluate((label) => label.getBoundingClientRect().bottom)
    expect(await links.first().evaluate((link) => link.getBoundingClientRect().top)).toBeGreaterThan(bottom)
  })

  test("a toast leaves the bottom navigation clear and its action reachable", async ({ page }) => {
    await page.goto("/_gallery")
    await hydrated(page)
    await page.getByRole("button", { name: "Show error" }).click()
    const retry = page.getByRole("button", { name: "Try again" })
    await expect(retry).toBeInViewport({ ratio: 1 })
    const tabs = page.getByRole("navigation", { name: "Main" })
    const barTop = await tabs.evaluate((bar) => bar.getBoundingClientRect().top)
    await expect.poll(() => retry.evaluate((button) => button.getBoundingClientRect().bottom)).toBeLessThan(barTop)
    await page.getByRole("button", { name: "Dismiss", exact: true }).click()
    await expect(retry).toBeHidden()
  })

  test("schedule controls fit alongside the frequency on a narrow phone", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    await page.goto("/_gallery/screens/resource-backups-sample")
    await hydrated(page)
    const row = page.getByRole("row").filter({ has: page.getByRole("switch", { name: "nightly on schedule" }) })
    await expect(row.getByRole("rowheader").getByText("Every day at 03:00")).toBeVisible()
    await expect(row.getByRole("button", { name: "Actions for nightly" })).toBeInViewport({ ratio: 1 })
  })

  test("nothing scrolls sideways", async ({ page }) => {
    for (const path of [
      "/overview",
      "/projects",
      "/servers",
      "/backups",
      "/chat",
      "/settings",
      "/_gallery",
      "/_gallery/screens/setup",
      "/_gallery/screens/overview",
      "/_gallery/screens/sign-in",
      "/_gallery/screens/projects",
      "/_gallery/screens/project",
      "/_gallery/screens/app",
      "/_gallery/screens/deploy-log",
      "/_gallery/screens/servers",
      "/_gallery/screens/server",
    ]) {
      await page.goto(path)
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      expect(overflow, path).toBeLessThanOrEqual(0)
    }
  })
})

test.describe("small laptop", () => {
  test.use({ viewport: { width: 1024, height: 768 } })

  test("keeps the rail and no tab bar", async ({ page }) => {
    await page.goto("/settings")
    await expect(page.getByRole("complementary", { name: "Sidebar" }).getByRole("navigation", { name: "Main" })).toBeVisible()
    await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(1)
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)
  })
})
