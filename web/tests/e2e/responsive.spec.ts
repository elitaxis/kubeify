import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"

test.describe("phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true })

  test("the sidebar becomes a tab bar with the same five destinations", async ({ page }) => {
    await page.goto("/projects")
    await hydrated(page)
    await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeHidden()
    const tabs = page.getByRole("navigation", { name: "Main" })
    await expect(tabs.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Backups", "Settings"])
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

  test("nothing scrolls sideways", async ({ page }) => {
    for (const path of [
      "/overview",
      "/projects",
      "/servers",
      "/backups",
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
