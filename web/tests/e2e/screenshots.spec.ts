import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test, type Page } from "@playwright/test"
import { galleryPages, hydrated, palette, sections, settled, useSavedTheme } from "./helpers"

const outDir = `${path.resolve(__dirname, "../../../docs/screenshots/ui")}/`
mkdirSync(outDir, { recursive: true })

test.describe.configure({ mode: "serial" })

const kitSections = ["foundations", "actions", "forms", "data", "feedback", "structure", "overlays", "operations"] as const

async function capture(page: Page, name: string, fullPage = true) {
  await settled(page)
  await page.waitForTimeout(250)
  await page.screenshot({ path: `${outDir}${name}.png`, fullPage, animations: "disabled" })
}

for (const theme of ["light", "dark"] as const) {
  test(`capture desktop in ${theme}`, async ({ page }) => {
    test.setTimeout(240_000)
    await page.setViewportSize({ width: 1440, height: 900 })
    await useSavedTheme(page, theme)
    for (const section of sections) {
      await page.goto(section.path)
      await hydrated(page)
      await capture(page, `${section.path.slice(1)}-${theme}-1440`)
    }
    for (const gallery of galleryPages) {
      await page.goto(gallery.path)
      await capture(page, `${gallery.slug}-${theme}-1440`)
    }
    await page.goto("/_gallery")
    await hydrated(page)
    for (const id of kitSections) {
      const section = page.locator(`section[aria-labelledby="${id}-title"]`)
      await section.scrollIntoViewIfNeeded()
      await page.waitForTimeout(150)
      await section.screenshot({ path: `${outDir}kit-${id}-${theme}-1440.png`, animations: "disabled" })
    }

    await page.goto("/_gallery/screens/project")
    await hydrated(page)
    await page.keyboard.press("Control+k")
    await expect(palette(page)).toBeVisible()
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${outDir}command-palette-${theme}-1440.png` })
    await page.keyboard.press("Escape")

    await page.goto("/_gallery")
    await hydrated(page)
    await page.getByRole("button", { name: "Delete database" }).click()
    await page.getByRole("alertdialog").getByRole("textbox").fill("postgres")
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${outDir}destructive-confirm-${theme}-1440.png` })
  })

  test(`capture phone in ${theme}`, async ({ page }) => {
    test.setTimeout(180_000)
    await page.setViewportSize({ width: 390, height: 844 })
    await useSavedTheme(page, theme)
    for (const section of sections) {
      await page.goto(section.path)
      await hydrated(page)
      await capture(page, `${section.path.slice(1)}-${theme}-390`)
    }
    for (const gallery of galleryPages) {
      await page.goto(gallery.path)
      await capture(page, `${gallery.slug}-${theme}-390`)
    }
    await page.goto("/_gallery/screens/project")
    await hydrated(page)
    await page.getByRole("banner").getByRole("button", { name: /^Account:/ }).click()
    await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeVisible()
    await page.waitForTimeout(500)
    await page.screenshot({ path: `${outDir}navigation-${theme}-390.png` })
  })
}
