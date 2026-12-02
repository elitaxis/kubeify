import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test } from "@playwright/test"
import { hydrated, palette, sections, useSavedTheme } from "./helpers"

const outDir = `${path.resolve(__dirname, "../../../docs/screenshots/phase-0")}/`
mkdirSync(outDir, { recursive: true })

test.describe.configure({ mode: "serial" })

for (const theme of ["light", "dark"] as const) {
  test(`capture every section in ${theme}`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await useSavedTheme(page, theme)
    for (const section of sections) {
      await page.goto(section.path)
      await hydrated(page)
      await page.evaluate(() => document.fonts.ready)
      await page.screenshot({ path: `${outDir}${section.path.slice(1)}-${theme}.png`, fullPage: true })
    }

    await page.goto("/projects")
    await hydrated(page)
    await page.keyboard.press("Control+k")
    await expect(palette(page)).toBeVisible()
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${outDir}command-palette-${theme}.png` })
  })

  test(`capture the phone layout in ${theme}`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await useSavedTheme(page, theme)
    await hydrated(page)
    await page.screenshot({ path: `${outDir}mobile-projects-${theme}.png`, fullPage: true })
    await page.getByRole("button", { name: "Open navigation" }).click()
    await expect(page.getByRole("dialog", { name: "Navigation" })).toBeVisible()
    await page.waitForTimeout(500)
    await page.screenshot({ path: `${outDir}mobile-navigation-${theme}.png` })
  })
}
