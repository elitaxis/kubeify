import { expect, test, type Page } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"
import { expectAccessibleInBothThemes, settledPage } from "./support/ui"

// The project canvas, its panel, table view, environment switcher, shortcuts and the phone breakpoint, on the
// sample larchwood project (support/sample-api.ts): the agentless e2e backend can't produce running resources,
// pending approvals or a deploy in flight.

const canvasPath = (query = "") => `/projects/${sampleIds.project}?environment=production${query}`

async function openCanvas(page: Page, query = "", options: { apiDeploying?: boolean } = {}) {
  await installSampleApi(page, options)
  await page.goto(canvasPath(query))
  await hydrated(page)
  // The canvas mounts once the project and its resources are in.
  await expect(page.locator("[data-node-id]").first()).toBeAttached()
}

const tile = (page: Page, name: string) => page.getByRole("group", { name: /production resources, canvas/ }).getByRole("button", { name: new RegExp(`^${name}\\s*,`) })
const panel = (page: Page) => page.locator("[data-canvas-panel]")

async function activeDescription(page: Page) {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null
    if (!el || el === document.body) return "body"
    return `${el.tagName.toLowerCase()}|${el.getAttribute("aria-label") ?? el.textContent?.trim().slice(0, 40)}|${el.dataset.nodeId ?? el.dataset.rowKey ?? ""}`
  })
}

test.describe("canvas", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("tiles, edges from variable references, the approval strip and the header", async ({ page }) => {
    await openCanvas(page)
    for (const name of ["web", "api", "worker", "postgres", "nightly-report"]) await expect(tile(page, name)).toBeVisible()
    // web → api, api → postgres, worker → postgres, nightly-report → postgres; environment.REGION draws nothing.
    await expect(page.locator("[data-canvas-world] > svg path")).toHaveCount(4)
    await expect(tile(page, "api")).toContainText("Deploy waiting for approval")
    await expect(tile(page, "api")).toHaveAccessibleName(/^api\s*, App, .*Running, 3 of 3 healthy.*Deploy waiting for approval/)
    await expect(page.getByRole("radiogroup", { name: "View" })).toHaveAttribute("aria-keyshortcuts", "V")
    await expect(page.locator("[data-approvals-indicator]")).toHaveText(/1 waiting for approval/)
    await expect(page.locator("[data-approvals-indicator]")).toHaveAttribute("aria-keyshortcuts", "A")
    await settledPage(page)
    await expectAccessibleInBothThemes(page)
  })

  test("a tile opens the panel beside the canvas; Escape returns to the tile", async ({ page }) => {
    await openCanvas(page)
    await tile(page, "api").click()
    await expect(page).toHaveURL(/resource=api/)
    const heading = panel(page).getByRole("heading", { level: 2, name: "api" })
    await expect(heading).toBeFocused()
    await expect(panel(page)).not.toHaveAttribute("role", "dialog")
    await expect(panel(page).getByRole("tablist", { name: "api sections" }).getByRole("tab")).toHaveText(["Overview", "Deployments", "Logs", "Terminal", "Environment", "Domains", "Settings"])
    await expect(panel(page).getByRole("button", { name: "Redeploy" })).toHaveCount(1)
    await expect(panel(page).getByRole("button", { name: "Roll back to #1481" })).toBeVisible()
    // The canvas stays visible beside the panel, and the open tile is marked.
    await expect(tile(page, "web")).toBeInViewport()
    await expect(tile(page, "api")).toHaveAttribute("aria-expanded", "true")
    await expectAccessibleInBothThemes(page)

    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    await expect(tile(page, "api")).toBeFocused()
  })

  test("arrows move the selection spatially, Enter opens, and the panel follows", async ({ page }) => {
    await openCanvas(page)
    await tile(page, "web").focus()
    await page.keyboard.press("ArrowRight")
    await expect(tile(page, "api")).toBeFocused()
    await page.keyboard.press("ArrowDown")
    await expect(tile(page, "postgres")).toBeFocused()
    await page.keyboard.press("Enter")
    await expect(panel(page).getByRole("heading", { level: 2, name: "postgres" })).toBeFocused()
    await tile(page, "postgres").focus()
    await page.keyboard.press("ArrowUp")
    await expect(tile(page, "api")).toBeFocused()
    await expect(panel(page).getByRole("heading", { level: 2, name: "api" })).toBeVisible()
    await expect(page).toHaveURL(/resource=api/)
  })

  test("every tab has a URL in the panel, and the full page still exists", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=deployments")
    await expect(panel(page).getByRole("tab", { name: "Deployments" })).toHaveAttribute("aria-selected", "true")
    await panel(page).getByRole("tab", { name: "Logs" }).click()
    await expect(page).toHaveURL(/resource=api&tab=logs/)
    await expect(panel(page).getByRole("link", { name: "Open api as a page" })).toHaveAttribute("href", `/resources/${sampleIds.res.api}/logs`)
  })

  test("the live deploy: stage bar on the tile, deploy detail with its log, scoped to this environment", async ({ page }) => {
    await openCanvas(page, "", { apiDeploying: true })
    await expect(tile(page, "api")).toContainText(/#1483 Build/)
    await tile(page, "api").click()
    await panel(page).getByRole("tab", { name: "Deployments" }).click()
    const rows = panel(page).getByRole("table", { name: "Deployments of api" }).getByRole("row")
    await expect(rows).toHaveCount(4)
    await expect(panel(page).getByRole("heading", { level: 3, name: "Deploy #1483" })).toBeVisible()
    const log = panel(page).getByRole("region", { name: "Log for deploy #1483" })
    await expect(log).toContainText("Compiling api-core")
    // The log keeps streaming in.
    await expect(log).toContainText("Linking api", { timeout: 15_000 })
    for (const width of [900, 1200, 390]) {
      await page.setViewportSize({ width, height: 900 })
      // Build identity: the commit and the image.
      const head = panel(page).locator("[data-deploy-head]")
      await expect(head.getByText("e71d0c3")).toBeVisible()
      await expect(head.getByText("ghcr.io/larchwood/api:4.12.2")).toBeVisible()
    }
  })

  test("deployments list keeps the commit up to 1200px; the selected tab stays in view", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=deployments")
    for (const width of [1440, 1200, 1024]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(panel(page).getByRole("table", { name: "Deployments of api" }).getByText("9c1e4b2").first()).toBeVisible()
    }
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    for (const width of [1100, 390, 1440]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(panel(page).getByRole("tab", { name: "Settings" })).toBeInViewport({ ratio: 1 })
    }
  })

  test("Canvas / Table (V): the same resources, keyboard ↑/↓ and Enter, ending at the panel's edge", async ({ page }) => {
    await openCanvas(page)
    await page.locator("body").click({ position: { x: 600, y: 700 } })
    await page.keyboard.press("v")
    await expect(page).toHaveURL(/view=table/)
    const table = page.getByRole("table", { name: "Resources in production" })
    await expect(table.getByRole("columnheader")).toHaveText(["Name", "Type", "Status", "Depends on", "Deployed", "Open"])
    await expect(table.getByRole("row", { name: /web/ })).toContainText("api")
    await table.getByRole("button", { name: /^web/ }).focus()
    await page.keyboard.press("ArrowDown")
    await page.keyboard.press("Enter")
    await expect(panel(page).getByRole("heading", { level: 2, name: "worker" })).toBeFocused()
    for (const width of [1024, 1280, 1440, 1920]) {
      await page.setViewportSize({ width, height: 900 })
      await page.waitForTimeout(250)
      const edges = await page.evaluate(() => {
        const scroller = document.querySelector<HTMLElement>("[data-canvas-table]")!
        const side = document.querySelector("[data-canvas-panel]")!.getBoundingClientRect()
        return { right: Math.round(scroller.getBoundingClientRect().right), panel: Math.round(side.left), overflowX: getComputedStyle(scroller).overflowX }
      })
      expect(Math.abs(edges.right - edges.panel), `table edge at ${width}`).toBeLessThanOrEqual(1)
      expect(edges.overflowX).toBe("auto")
    }
    await page.keyboard.press("Escape")
    await page.keyboard.press("v")
    await expect(page).not.toHaveURL(/view=table/)
  })

  test("the environment switcher is a menu; switching is a route change and Escape returns focus", async ({ page }) => {
    await openCanvas(page)
    const button = page.getByRole("button", { name: /^Environment: production, protected/ })
    await button.focus()
    await page.keyboard.press("Enter")
    const menu = page.getByRole("menu")
    await expect(menu.getByRole("menuitemradio")).toHaveCount(3)
    await expect(menu.getByRole("menuitemradio", { name: /production/ })).toHaveAttribute("aria-checked", "true")
    await expect(menu.getByRole("menuitemradio", { name: /production/ })).toContainText("protected")
    await page.keyboard.press("End")
    await expect(menu.getByRole("menuitemradio", { name: /preview-482/ })).toBeFocused()
    await page.keyboard.press("Home")
    await expect(menu.getByRole("menuitemradio", { name: /production/ })).toBeFocused()
    await page.keyboard.press("Escape")
    await expect(menu).toBeHidden()
    await expect(button).toBeFocused()
    await page.keyboard.press("Enter")
    await page.keyboard.press("ArrowDown")
    await expect(page.getByRole("menuitemradio", { name: /staging/ })).toBeFocused()
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/environment=staging/)
    await expect(page.getByRole("button", { name: /^Environment: staging/ })).toBeFocused()
  })

  test("A opens approvals and activity with Approve there; G chords navigate; the palette runs canvas commands", async ({ page }) => {
    await openCanvas(page)
    await page.keyboard.press("a")
    const activity = page.locator("[data-canvas-panel]")
    await expect(activity.getByRole("heading", { level: 2, name: "Activity" })).toBeFocused()
    await expect(activity.getByRole("button", { name: "Approve" })).toBeVisible()
    await expect(page.getByRole("main").getByRole("button", { name: "Approve" })).toHaveCount(1)
    await page.keyboard.press("Escape")
    await expect(activity).toHaveCount(0)

    await page.keyboard.press("Control+k")
    await page.keyboard.type("redeploy api")
    await expect(palette(page).getByRole("option", { name: /Redeploy api/ })).toBeVisible()
    await page.keyboard.press("Enter")
    await expect(panel(page).getByRole("button", { name: "Redeploy" })).toBeFocused()

    await page.keyboard.press("Escape")
    await page.keyboard.press("Escape")
    await page.keyboard.press("g")
    await expect(page.getByRole("status").filter({ hasText: "then" })).toBeVisible()
    await page.keyboard.press("s")
    await expect(page).toHaveURL(/\/servers$/)
  })

  test("the rail's links carry their G chords; only shortcuts that work are shown", async ({ page }) => {
    await openCanvas(page)
    const rail = page.getByRole("navigation", { name: "Main" })
    await expect(rail.getByRole("link")).toHaveText(["Projects", "Servers", "Backups", "Settings"])
    await rail.getByRole("link", { name: "Servers" }).hover()
    await expect(page.getByRole("tooltip")).toContainText("Shortcut: G then S")
    await page.keyboard.press("Control+k")
    await expect(palette(page).getByRole("option", { name: /Table view/ })).toBeVisible()
  })
})

test.describe("phone breakpoint", () => {
  test.use({ viewport: { width: 1200, height: 800 } })

  test("crossing 900px with the panel open keeps focus and switches modality both ways", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    const logs = panel(page).getByRole("tab", { name: "Logs" })
    await logs.focus()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await expect(panel(page)).toHaveAttribute("aria-modal", "true")
    await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeHidden()
    expect(await page.locator("header[data-shell-chrome]").getAttribute("inert")).not.toBeNull()
    await expect(logs).toBeFocused()
    // Tab stays inside the dialog.
    for (let i = 0; i < 25; i++) {
      await page.keyboard.press("Tab")
      expect(await page.evaluate(() => Boolean(document.activeElement?.closest("[data-canvas-panel]")))).toBe(true)
    }
    await page.setViewportSize({ width: 1200, height: 800 })
    await expect(panel(page)).not.toHaveAttribute("role", "dialog")
    expect(await page.locator("header[data-shell-chrome]").getAttribute("inert")).toBeNull()
    expect(await activeDescription(page)).not.toBe("body")
    expect(await page.evaluate(() => Boolean(document.activeElement?.closest("[data-canvas-panel]")))).toBe(true)
  })

  test("a focused tile maps to its phone row and back; Back closes the phone panel", async ({ page }) => {
    await openCanvas(page)
    await tile(page, "worker").focus()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect.poll(() => activeDescription(page)).toContain(sampleIds.res.worker)
    expect(await activeDescription(page)).toMatch(/^button\|worker/)
    await page.setViewportSize({ width: 1200, height: 800 })
    await expect.poll(() => activeDescription(page)).toContain(sampleIds.res.worker)
    await page.setViewportSize({ width: 390, height: 844 })
    await page.getByRole("button", { name: /^api\s*,/ }).click()
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await page.goBack()
    await expect(panel(page)).toHaveCount(0)
  })

  test("an open activity panel folds into the list's approvals on a phone", async ({ page }) => {
    await openCanvas(page, "&panel=activity")
    await expect(page.locator("[data-canvas-panel]").getByRole("heading", { name: "Activity" })).toBeVisible()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(page).not.toHaveURL(/panel=activity/)
    await expect(page.locator("[data-canvas-panel]")).toHaveCount(0)
    await expect(page.locator("[data-phone-approvals]")).toBeFocused()
    await expect(page.locator("[data-phone-approvals]").getByRole("button", { name: "Approve" })).toBeVisible()
  })

  test("the palette re-filters across the breakpoint and never moves the highlight to another command", async ({ page }) => {
    await openCanvas(page)
    await page.keyboard.press("Control+k")
    await page.keyboard.type("view")
    await expect(palette(page).getByRole("option", { name: /Table view/ })).toHaveAttribute("data-highlighted", "")
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(palette(page).getByRole("option", { name: /Table view/ })).toHaveCount(0)
    await expect(palette(page).locator("[data-highlighted]")).toHaveCount(0)
    await page.keyboard.press("Enter")
    await expect(page).not.toHaveURL(/view=table/)
    await expect(palette(page).getByRole("combobox")).toBeFocused()
    // A command that survives keeps its highlight.
    await page.keyboard.press("Escape")
    await page.keyboard.press("Control+a")
    await page.keyboard.type("api logs")
    const logs = palette(page).getByRole("option", { name: "api logs" })
    await expect(logs).toHaveAttribute("data-highlighted", "")
    await page.setViewportSize({ width: 1200, height: 800 })
    await expect(logs).toHaveAttribute("data-highlighted", "")
  })

  test("no sideways scroll at 390 on Projects, Servers, the canvas and the panel; the log toolbar fits", async ({ page }) => {
    await installSampleApi(page, { apiDeploying: true })
    await page.setViewportSize({ width: 390, height: 844 })
    for (const path of ["/projects", "/servers", canvasPath(), canvasPath("&resource=api"), canvasPath("&resource=api&tab=deployments"), canvasPath("&resource=api&tab=logs")]) {
      await page.goto(path)
      await hydrated(page)
      await page.waitForTimeout(400)
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      expect(overflow, path).toBeLessThanOrEqual(0)
      const panelOverflow = await page.evaluate(() => {
        const el = document.querySelector("[data-canvas-panel]")
        return el ? el.scrollWidth - el.clientWidth : 0
      })
      expect(panelOverflow, `${path} panel`).toBeLessThanOrEqual(0)
    }
    // Deploy log toolbar: search, Follow and Download all inside the panel.
    await page.goto(canvasPath("&resource=api&tab=deployments"))
    await hydrated(page)
    const box = await panel(page).boundingBox()
    for (const control of [panel(page).getByRole("button", { name: "Download log" }), panel(page).getByRole("switch", { name: "Follow" }), panel(page).getByRole("searchbox").first()]) {
      await control.scrollIntoViewIfNeeded()
      const rect = await control.boundingBox()
      expect(rect && box && rect.x >= box.x && rect.x + rect.width <= box.x + box.width).toBeTruthy()
    }
    await expectAccessibleInBothThemes(page)
  })
})
