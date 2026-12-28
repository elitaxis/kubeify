import { mkdirSync } from "node:fs"
import path from "node:path"
import AxeBuilder from "@axe-core/playwright"
import { expect, type Page } from "@playwright/test"

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]
export const phaseOneShots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-1")}/`
export const phaseTwoShots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-2")}/`
export const phaseThreeShots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-3")}/`
mkdirSync(phaseOneShots, { recursive: true })
mkdirSync(phaseTwoShots, { recursive: true })
export const phaseFourShots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-4")}/`
mkdirSync(phaseThreeShots, { recursive: true })
mkdirSync(phaseFourShots, { recursive: true })

export async function settledPage(page: Page) {
  await page.waitForFunction(() => document.readyState === "complete" && document.documentElement.hasAttribute("data-hydrated"))
  await page.evaluate(() => document.fonts.ready)
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  await expect(page.locator('[role="status"][aria-label^="Loading"], [role="status"][aria-label$="…"]')).toHaveCount(0)
}

// axe measures targets where the page happens to be scrolled, so content passing under the shell's sticky
// top bar or the phone tab bar reads as "partially obscured" (target-size). Run it with the chrome in the
// page flow instead: the bars' own targets are still checked, at their real size, and nothing hides under them.
export async function axeWithStaticChrome(page: Page) {
  // From the top, where the static bars sit at the start of the page as they do on first paint.
  await page.evaluate(() => window.scrollTo(0, 0))
  const style = await page.addStyleTag({ content: "[data-shell-chrome] { position: static !important; }" })
  try {
    return await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze()
  } finally {
    await style.evaluate((node) => (node as Element).remove())
  }
}

async function violations(page: Page) {
  const results = await axeWithStaticChrome(page)
  return results.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.map((n) => n.target.join(" ")) }))
}

// The default theme follows the device, so emulating the color scheme switches it in place.
export async function expectAccessibleInBothThemes(page: Page) {
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme })
    await page.waitForTimeout(250)
    expect(await violations(page), `${page.url()} in ${colorScheme}`).toEqual([])
  }
  await page.emulateMedia({ colorScheme: "light" })
}

// Light and dark at 1440 and 390 wide, into docs/screenshots/phase-1/ (or `dir`).
export async function shoot(page: Page, name: string, dir = phaseOneShots) {
  const original = page.viewportSize()
  await page.evaluate(() => (document.activeElement instanceof HTMLElement && !document.activeElement.closest("dialog") ? document.activeElement.blur() : undefined))
  // The rail and top bar are sticky: a full-page capture draws them where the page is scrolled to.
  await page.evaluate(() => window.scrollTo(0, 0))
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 })
    for (const colorScheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme })
      await page.waitForTimeout(300)
      await page.screenshot({ path: `${dir}${name}-${colorScheme}-${width}.png`, fullPage: true, animations: "disabled" })
    }
  }
  await page.emulateMedia({ colorScheme: "light" })
  if (original) await page.setViewportSize(original)
}

// Both checks for a screen: axe in both themes, then the screenshots.
export async function review(page: Page, name: string, dir = phaseOneShots) {
  await settledPage(page)
  await expectAccessibleInBothThemes(page)
  await shoot(page, name, dir)
}
