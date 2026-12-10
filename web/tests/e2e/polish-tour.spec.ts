import { mkdirSync } from "node:fs"
import { expect, test, type Page } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"

// A screenshot tour of the main screens for before/after design comparisons. Only runs with POLISH_TOUR_DIR set.
const dir = process.env.POLISH_TOUR_DIR
test.skip(!dir, "POLISH_TOUR_DIR not set")
if (dir) mkdirSync(dir, { recursive: true })

const canvas = (query = "") => `/projects/${sampleIds.project}?environment=production${query}`

async function ready(page: Page) {
  await hydrated(page)
  await page.evaluate(() => document.fonts.ready)
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0, { timeout: 15_000 }).catch(() => undefined)
  await page.waitForTimeout(800)
  await page.evaluate(() => (document.activeElement instanceof HTMLElement && !document.activeElement.closest("[role=dialog]") ? document.activeElement.blur() : undefined))
}

async function shot(page: Page, name: string, fullPage = false) {
  await page.screenshot({ path: `${dir}/${name}.png`, animations: "disabled", fullPage })
}

test.use({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" })

test("sample canvas screens", async ({ page }) => {
  test.setTimeout(180_000)
  await installSampleApi(page)
  const visit = async (url: string, name: string) => {
    await page.goto(url)
    await ready(page)
    await shot(page, name)
  }
  await visit("/projects", "01-projects")
  await visit("/servers", "02-servers")
  await page.goto(canvas())
  await expect(page.locator("[data-node-id]").first()).toBeVisible()
  await ready(page)
  await shot(page, "03-canvas")
  await visit(canvas("&view=table"), "04-canvas-table")
  for (const tab of ["overview", "deployments", "logs", "environment", "domains", "settings"]) {
    await page.goto(canvas(`&resource=api${tab === "overview" ? "" : `&tab=${tab}`}`))
    await expect(page.locator("[data-canvas-panel]")).toBeVisible()
    await ready(page)
    await shot(page, `05-panel-${tab}`)
  }
  // The panel widened by dragging its edge, and maximized in place (only where the panel can be resized).
  await page.goto(canvas("&resource=api&tab=deployments"))
  await expect(page.locator("[data-canvas-panel]")).toBeVisible()
  await ready(page)
  const handle = page.locator("[data-panel-resize-handle]")
  if (await handle.count()) {
    const box = (await handle.boundingBox())!
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2)
    await page.mouse.down()
    await page.mouse.move(box.x - 260, box.y + box.height / 2, { steps: 8 })
    await page.mouse.up()
    await page.waitForTimeout(400)
    await shot(page, "05x-panel-resized")
    await page.locator("[data-canvas-panel] [data-panel-maximize]").click()
    await page.waitForTimeout(400)
    await shot(page, "05y-panel-maximized")
    await page.locator("[data-canvas-panel] [data-panel-maximize]").click()
    await page.locator("[data-panel-resize-handle]").dblclick()
  }
  await page.goto(canvas())
  await expect(page.locator("[data-node-id]").first()).toBeVisible()
  await hydrated(page)
  await page.keyboard.press("Control+k")
  await page.keyboard.type("api")
  await expect(palette(page).getByRole("option").first()).toBeVisible()
  await page.waitForTimeout(400)
  await shot(page, "06-palette")
  await page.keyboard.press("Escape")
  await visit(`/resources/${sampleIds.res.api}`, "07-resource-full-page")
  await visit(`/projects/${sampleIds.project}/new?environment=production`, "08-new-resource")
})

test("real backend settings and account screens", async ({ page }) => {
  test.setTimeout(240_000)
  const screens: [string, string][] = [
    ["/settings", "10-settings"],
    ["/settings/org", "11-settings-org"],
    ["/settings/members", "12-settings-members"],
    ["/settings/roles", "13-settings-roles"],
    ["/settings/notifications", "14-settings-notifications"],
    ["/settings/certificates", "15-settings-certificates"],
    ["/settings/integrations/github", "16-settings-github"],
    ["/settings/instance/overview", "17-instance-overview"],
    ["/settings/instance", "18-instance-access"],
    ["/settings/instance/domains", "19-instance-domains-routing"],
    ["/settings/instance/network", "20-instance-network"],
    ["/settings/instance/updates", "21-instance-updates"],
    ["/account", "22-account"],
    ["/account/security", "23-account-security"],
    ["/backups", "24-backups"],
    ["/servers", "25-servers-real"],
    ["/projects", "26-projects-real"],
  ]
  for (const [url, name] of screens) {
    await page.goto(url)
    await ready(page)
    await shot(page, name, true)
  }
})

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } })
  test("login", async ({ page }) => {
    await page.goto("/login")
    await ready(page)
    await shot(page, "30-login")
  })
})
