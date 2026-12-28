import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test, type Page } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"

// The running app with the sample larchwood API (support/sample-api.ts), into docs/screenshots/railway/:
// dark and light at 1440×900, plus the canvas and the panel at 390 in dark.
const dir = `${path.resolve(import.meta.dirname, "../../../docs/screenshots/railway")}/`
mkdirSync(dir, { recursive: true })

const canvas = (query = "") => `/projects/${sampleIds.project}?environment=production${query}`

async function ready(page: Page) {
  await hydrated(page)
  await page.evaluate(() => document.fonts.ready)
  await page.waitForTimeout(700)
  await page.evaluate(() => (document.activeElement instanceof HTMLElement && !document.activeElement.closest("[role=dialog]") ? document.activeElement.blur() : undefined))
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: `${dir}${name}.png`, animations: "disabled" })
}

for (const theme of ["dark", "light"] as const) {
  test.describe(`${theme} at 1440`, () => {
    test.use({ viewport: { width: 1440, height: 900 }, colorScheme: theme })

    test("projects, servers, canvas, table, panel and palette", async ({ page }) => {
      await installSampleApi(page)
      await page.goto("/projects")
      await ready(page)
      await shot(page, `projects-${theme}`)

      await page.goto("/servers")
      await ready(page)
      await shot(page, `servers-${theme}`)

      await page.goto(canvas())
      await expect(page.locator("[data-node-id]").first()).toBeVisible()
      await ready(page)
      await shot(page, `canvas-${theme}`)

      await page.goto(canvas("&view=table"))
      await expect(page.getByRole("table", { name: "Resources in production" })).toBeVisible()
      await ready(page)
      await shot(page, `table-${theme}`)

      await page.goto(canvas("&resource=api"))
      await expect(page.locator("[data-canvas-panel]").getByRole("region", { name: "Running version" })).toBeVisible()
      await ready(page)
      await shot(page, `panel-overview-${theme}`)

      await page.goto(canvas())
      await expect(page.locator("[data-node-id]").first()).toBeVisible()
      await hydrated(page)
      await page.keyboard.press("Control+k")
      await page.keyboard.type("api")
      await expect(palette(page).getByRole("option").first()).toBeVisible()
      await page.waitForTimeout(400)
      await shot(page, `palette-${theme}`)
    })

    test("the panel on Deployments with a live log", async ({ page }) => {
      await installSampleApi(page, { apiDeploying: true })
      await page.goto(canvas("&resource=api&tab=deployments"))
      const log = page.locator("[data-canvas-panel]").getByRole("region", { name: "Log for deploy #1483" })
      await expect(log).toContainText("Linking api", { timeout: 20_000 })
      await ready(page)
      await shot(page, `panel-deployments-${theme}`)
    })
  })
}

test.describe("dark at 390", () => {
  test.use({ viewport: { width: 390, height: 844 }, colorScheme: "dark", hasTouch: true })

  test("the canvas as a list and the panel full screen", async ({ page }) => {
    await installSampleApi(page)
    await page.goto(canvas())
    await expect(page.locator("[data-phone-list-heading]")).toBeVisible()
    await ready(page)
    await shot(page, "canvas-390-dark")
    await page.goto(canvas("&resource=api"))
    await expect(page.locator("[data-canvas-panel]")).toHaveAttribute("role", "dialog")
    await ready(page)
    await shot(page, "panel-390-dark")
  })
})
