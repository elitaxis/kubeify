import { expect, test } from "@playwright/test"
import { THEME_KEY, hydrated, themeBackgrounds, themeColors, useSavedTheme } from "./helpers"

const bodyBackground = (page: import("@playwright/test").Page) =>
  page.evaluate(() => getComputedStyle(document.body).backgroundColor)

test("the Preferences switch changes and saves the theme", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" })
  await page.goto("/account/preferences")
  await hydrated(page)
  const theme = page.getByRole("radiogroup", { name: "Theme" })
  await expect(theme.getByRole("radio", { name: "System" })).toBeChecked()

  await theme.getByRole("radio", { name: "Dark" }).click()
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "dark")
  expect(await bodyBackground(page)).toBe(themeBackgrounds.dark)
  expect(await page.evaluate((key) => localStorage.getItem(key), THEME_KEY)).toBe("dark")

  await page.keyboard.press("ArrowLeft")
  await expect(theme.getByRole("radio", { name: "Light" })).toBeChecked()
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "light")

  await page.reload()
  await hydrated(page)
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "light")
  await expect(page.getByRole("radiogroup", { name: "Theme" }).getByRole("radio", { name: "Light" })).toBeChecked()
})

test("System follows the device setting", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" })
  await page.goto("/account/preferences")
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "system")
  expect(await bodyBackground(page)).toBe(themeBackgrounds.dark)
  await page.emulateMedia({ colorScheme: "light" })
  expect(await bodyBackground(page)).toBe(themeBackgrounds.light)
})

test.describe("no flash of the wrong theme", () => {
  for (const [saved, device] of [
    ["dark", "light"],
    ["light", "dark"],
  ] as const) {
    test(`a saved ${saved} theme applies before any app JavaScript runs (device: ${device})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: device })
      await useSavedTheme(page, saved)

      // Block every Next.js chunk: only the inline head script can set the theme now.
      await page.route("**/_next/static/chunks/**/*.js", (route) => route.abort())
      await page.goto("/servers", { waitUntil: "domcontentloaded" })

      await expect(page.locator("html")).toHaveAttribute("data-color-scheme", saved)
      expect(await bodyBackground(page)).toBe(themeBackgrounds[saved])
      expect(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme)).toBe(saved)
      const metas = await page.locator('meta[name="theme-color"]').evaluateAll((els) =>
        els.map((el) => el.getAttribute("content")),
      )
      expect(new Set(metas)).toEqual(new Set([themeColors[saved]]))
    })
  }

  test("the attribute is on <html> before <body> exists", async ({ page }) => {
    await useSavedTheme(page, "dark")
    await page.addInitScript(() => {
      const observer = new MutationObserver(() => {
        if (!document.body) return
        observer.disconnect()
        ;(window as unknown as { __schemeAtBody: string | null }).__schemeAtBody =
          document.documentElement.getAttribute("data-color-scheme")
      })
      observer.observe(document, { childList: true, subtree: true })
    })
    await page.goto("/projects")
    const scheme = await page.evaluate(() => (window as unknown as { __schemeAtBody: string | null }).__schemeAtBody)
    expect(scheme).toBe("dark")
  })
})
