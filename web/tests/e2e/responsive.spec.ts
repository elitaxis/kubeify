import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"

test.describe("phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true })

  test("the sidebar collapses into a menu that navigates and closes", async ({ page }) => {
    await page.goto("/projects")
    await hydrated(page)
    await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden()

    const open = page.getByRole("button", { name: "Open navigation" })
    await open.click()
    const drawer = page.getByRole("dialog", { name: "Navigation" })
    await expect(drawer).toBeVisible()
    // Top-level links only: projects other tests create are nested under Projects.
    await expect(drawer.getByRole("navigation", { name: "Main" }).locator(":scope > ul > li > a")).toHaveText([
      "Projects",
      "Servers",
      "Backups",
      "Settings",
    ])

    await drawer.getByRole("link", { name: "Backups" }).click()
    await expect(page).toHaveURL(/\/backups$/)
    await expect(drawer).toBeHidden()
  })

  test("Escape closes the menu and returns focus", async ({ page }) => {
    await page.goto("/servers")
    await hydrated(page)
    const open = page.getByRole("button", { name: "Open navigation" })
    await open.focus()
    await page.keyboard.press("Enter")
    await expect(page.getByRole("dialog", { name: "Navigation" })).toBeVisible()
    await page.keyboard.press("Escape")
    await expect(page.getByRole("dialog", { name: "Navigation" })).toBeHidden()
    await expect(open).toBeFocused()
  })

  test("nothing scrolls sideways", async ({ page }) => {
    for (const path of [
      "/projects",
      "/servers",
      "/backups",
      "/settings",
      "/_gallery",
      "/_gallery/screens/setup",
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

  test("keeps the sidebar and hides the menu button", async ({ page }) => {
    await page.goto("/settings")
    await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible()
    await expect(page.getByRole("button", { name: "Open navigation" })).toBeHidden()
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)
  })
})
