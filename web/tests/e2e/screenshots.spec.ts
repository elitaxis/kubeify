import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test, type Page } from "@playwright/test"
import { galleryPages, hydrated, palette, sections, settled, useSavedTheme } from "./helpers"

const outDir = `${path.resolve(__dirname, "../../../docs/screenshots/redesign")}/`
mkdirSync(outDir, { recursive: true })

test.describe.configure({ mode: "serial" })

const kitSections = ["foundations", "actions", "forms", "data", "feedback", "navigation", "overlays", "operations"] as const

async function capture(page: Page, name: string, fullPage = true) {
  await settled(page)
  await page.waitForTimeout(250)
  await page.screenshot({ path: `${outDir}${name}.png`, fullPage, animations: "disabled" })
}

for (const theme of ["light", "dark"] as const) {
  test(`capture desktop in ${theme}`, async ({ page }) => {
    test.setTimeout(180_000)
    await page.setViewportSize({ width: 1440, height: 900 })
    await useSavedTheme(page, theme)
    for (const section of sections) {
      await page.goto(section.path)
      await hydrated(page)
      await capture(page, `${section.path.slice(1)}-${theme}`)
    }
    for (const gallery of galleryPages) {
      await page.goto(gallery.path)
      await capture(page, `${gallery.slug}-${theme}`)
    }
    await page.goto("/_gallery")
    await hydrated(page)
    // Element captures scroll the section under the sticky header; hide it so it doesn't cover the specimen.
    await page.addStyleTag({ content: "header:has(+ #main) { visibility: hidden !important; }" })
    for (const id of kitSections) {
      const section = page.locator(`section[aria-labelledby="${id}-title"]`)
      await section.scrollIntoViewIfNeeded()
      await page.waitForTimeout(150)
      await section.screenshot({ path: `${outDir}kit-${id}-${theme}.png`, animations: "disabled" })
    }

    await page.goto("/projects")
    await hydrated(page)
    await page.keyboard.press("Control+k")
    await expect(palette(page)).toBeVisible()
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${outDir}command-palette-${theme}.png` })
    await page.keyboard.press("Escape")

    await page.goto("/_gallery")
    await hydrated(page)
    await page.getByRole("button", { name: "Delete Database" }).click()
    await page.getByRole("alertdialog").getByRole("textbox").fill("postgres")
    await page.waitForTimeout(300)
    await page.screenshot({ path: `${outDir}destructive-confirm-${theme}.png` })
  })

  test(`capture phone in ${theme}`, async ({ page }) => {
    test.setTimeout(120_000)
    await page.setViewportSize({ width: 390, height: 844 })
    await useSavedTheme(page, theme)
    for (const section of sections) {
      await page.goto(section.path)
      await hydrated(page)
      await capture(page, `mobile-${section.path.slice(1)}-${theme}`)
    }
    for (const gallery of galleryPages.slice(1)) {
      await page.goto(gallery.path)
      await capture(page, `mobile-${gallery.slug}-${theme}`)
    }
    await page.goto("/projects")
    await hydrated(page)
    await page.getByRole("button", { name: "Open navigation" }).click()
    await expect(page.getByRole("dialog", { name: "Navigation" })).toBeVisible()
    await page.waitForTimeout(500)
    await page.screenshot({ path: `${outDir}mobile-navigation-${theme}.png` })
  })
}
