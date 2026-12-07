import AxeBuilder from "@axe-core/playwright"
import { expect, test, type Page } from "@playwright/test"
import { galleryPages, hydrated, palette, sections, settled, useSavedTheme } from "./helpers"

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]

async function expectNoViolations(page: Page) {
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze()
  const summary = results.violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    nodes: v.nodes.map((n) => n.target.join(" ")),
  }))
  expect(summary).toEqual([])
}

for (const theme of ["light", "dark"] as const) {
  test.describe(`${theme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await useSavedTheme(page, theme)
    })

    for (const section of sections) {
      test(`${section.label} has no axe violations`, async ({ page }) => {
        await page.goto(section.path)
        await hydrated(page)
        await expectNoViolations(page)
      })
    }

    for (const gallery of galleryPages) {
      test(`${gallery.label} has no axe violations`, async ({ page }) => {
        await page.goto(gallery.path)
        await settled(page)
        await page.waitForTimeout(200)
        await expectNoViolations(page)
      })
    }

    test("the type-the-name confirm dialog has no axe violations", async ({ page }) => {
      await page.goto("/_gallery")
      await hydrated(page)
      await page.getByRole("button", { name: "Delete database" }).click()
      await expect(page.getByRole("alertdialog")).toBeVisible()
      await page.waitForTimeout(300)
      await expectNoViolations(page)
    })

    test("the open command palette has no axe violations", async ({ page }) => {
      await hydrated(page)
      await page.keyboard.press("Control+k")
      await expect(palette(page)).toBeVisible()
      await page.waitForTimeout(300)
      await expectNoViolations(page)
    })

    test("the phone tab bar and account menu have no axe violations", async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto("/projects")
      await hydrated(page)
      await page.getByRole("banner").getByRole("button", { name: /^Account:/ }).click()
      await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeVisible()
      await page.waitForTimeout(400)
      await expectNoViolations(page)
    })
  })
}
