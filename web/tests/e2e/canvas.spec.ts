import { expect, test, type Page, type Request } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { envResourceId, installSampleApi, sampleIds } from "./support/sample-api"
import { expectAccessibleInBothThemes, settledPage } from "./support/ui"

// The project canvas, its panel, table view, environment switcher, shortcuts and the phone breakpoint, on the
// sample larchwood project (support/sample-api.ts): the agentless e2e backend can't produce running resources,
// pending approvals or a deploy in flight.

const canvasPath = (query = "") => `/projects/${sampleIds.project}?environment=production${query}`

async function openCanvas(page: Page, query = "", options: { apiDeploying?: boolean; envScopedDelete?: boolean } = {}) {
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
    await expect(panel(page).getByRole("tablist", { name: "api sections" }).getByRole("tab")).toHaveText(["Overview", "Deployments", "Domains", "Troubleshoot", "Security", "Settings"])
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

  test("the resource panel resizes by drag and keyboard, remembers its width, resets on double-click, and maximizes in place", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    const handle = panel(page).getByRole("separator", { name: "Resize panel" })
    await expect(handle).toBeVisible()
    const before = (await panel(page).boundingBox())!

    // Drag left by 120px to make the panel wider.
    const grip = (await handle.boundingBox())!
    const cx = grip.x + grip.width / 2
    const cy = grip.y + grip.height / 2
    await page.mouse.move(cx, cy)
    await page.mouse.down()
    await page.mouse.move(cx - 120, cy, { steps: 6 })
    await page.mouse.up()
    const widened = (await panel(page).boundingBox())!
    expect(widened.width).toBeGreaterThan(before.width + 80)

    // Keyboard resize widens further and persists across reloads.
    await handle.focus()
    await page.keyboard.press("Shift+ArrowLeft")
    const keyWidened = (await panel(page).boundingBox())!
    expect(keyWidened.width).toBeGreaterThan(widened.width)
    await page.reload()
    await hydrated(page)
    await expect(panel(page)).toBeVisible()
    const reloaded = (await panel(page).boundingBox())!
    expect(Math.abs(reloaded.width - keyWidened.width)).toBeLessThanOrEqual(2)

    // Double-click resets back to the responsive default.
    await panel(page).getByRole("separator", { name: "Resize panel" }).dblclick()
    const reset = (await panel(page).boundingBox())!
    expect(Math.abs(reset.width - before.width)).toBeLessThanOrEqual(2)

    // Maximize in place expands over the canvas stage, then restores.
    const maxButton = panel(page).getByRole("button", { name: "Maximize panel" })
    await maxButton.click()
    const stage = (await page.locator("[data-bleed]").boundingBox())!
    const maximized = (await panel(page).boundingBox())!
    expect(Math.abs(maximized.width - stage.width)).toBeLessThanOrEqual(2)
    await expect(panel(page).getByRole("separator", { name: "Resize panel" })).toHaveCount(0)
    await panel(page).getByRole("button", { name: "Restore panel" }).click()
    const restored = (await panel(page).boundingBox())!
    expect(Math.abs(restored.width - before.width)).toBeLessThanOrEqual(2)

    // Home and End go to the separator's own minimum and maximum width.
    const separator = panel(page).getByRole("separator", { name: "Resize panel" })
    await separator.focus()
    await page.keyboard.press("Home")
    await expect(separator).toHaveAttribute("aria-valuenow", (await separator.getAttribute("aria-valuemin"))!)
    await page.keyboard.press("End")
    await expect(separator).toHaveAttribute("aria-valuenow", (await separator.getAttribute("aria-valuemax"))!)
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

  test("grouped resource tabs keep their URLs, selection and history in the panel and on the page", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=deployments")
    await expect(panel(page).getByRole("tab", { name: "Deployments" })).toHaveAttribute("aria-selected", "true")
    await panel(page).getByRole("tab", { name: "Troubleshoot" }).click()
    await expect(page).toHaveURL(/resource=api&tab=logs/)
    await expect(panel(page).getByRole("link", { name: "Open api as a page" })).toHaveAttribute("href", `/resources/${sampleIds.res.api}/logs`)
    await panel(page).getByRole("tab", { name: "Terminal" }).click()
    await expect(page).toHaveURL(/resource=api&tab=terminal/)
    const tab = (name: string) => page.getByRole("tab", { name, exact: true })
    await expect(tab("Troubleshoot")).toHaveAttribute("aria-selected", "true")
    await expect(tab("Terminal")).toHaveAttribute("aria-selected", "true")
    await tab("Logs").click()
    await expect(page).toHaveURL(/resource=api&tab=logs/)
    await tab("Settings").click()
    await tab("Variables").click()
    await expect(page).toHaveURL(/resource=api&tab=environment/)
    await expect(tab("Settings")).toHaveAttribute("aria-selected", "true")
    await expect(tab("Variables")).toHaveAttribute("aria-selected", "true")
    await page.goBack()
    await expect(tab("General")).toHaveAttribute("aria-selected", "true")

    await page.goto(`/resources/${sampleIds.res.api}/environment`)
    await hydrated(page)
    await expect(tab("Variables")).toHaveAttribute("aria-selected", "true")
    await tab("Troubleshoot").click()
    await expect(page).toHaveURL(/\/logs$/)
    await tab("Terminal").click()
    await expect(page).toHaveURL(/\/terminal$/)
    await expect(tab("Troubleshoot")).toHaveAttribute("aria-selected", "true")
  })

  test("the live deploy: stage bar on the tile, deploy detail with its log, scoped to this environment", async ({ page }) => {
    await openCanvas(page, "", { apiDeploying: true })
    await expect(tile(page, "api")).toContainText(/#1483 Build/)
    await tile(page, "api").click()
    await panel(page).getByRole("tab", { name: "Deployments" }).click()
    const rows = panel(page).getByRole("table", { name: "Deployments of api" }).getByRole("row")
    // Eight of production's eleven deploys, with a way to the rest.
    await expect(rows).toHaveCount(9)
    await expect(panel(page).getByRole("link", { name: "All deployments of api" })).toHaveAttribute("href", `/resources/${sampleIds.res.api}/deployments`)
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

  test("deployments list keeps what changed up to 1200px; the selected tab stays in view", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=deployments")
    // The API has no commit message: the Change cell (what started it, and the commit) is what the list shows,
    // and both of its lines stay visible and unclipped.
    const row = panel(page).getByRole("table", { name: "Deployments of api" }).getByRole("row", { name: /#1482/ })
    for (const width of [1440, 1200, 1024]) {
      await page.setViewportSize({ width, height: 900 })
      const cell = row.getByRole("cell").filter({ hasText: "9c1e4b2" })
      await expect(cell.getByText("Deploy", { exact: true })).toBeVisible()
      await expect(cell.getByText(/9c1e4b2/)).toBeVisible()
      expect(await cell.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true)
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
    // The menu ends with New environment… (owners may create one), after the environments.
    await page.keyboard.press("End")
    await expect(menu.getByRole("menuitem", { name: "New environment…" })).toBeFocused()
    await page.keyboard.press("ArrowUp")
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
    await expect(rail.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Builds", "Backups", "AI chat", "Settings"])
    await rail.getByRole("link", { name: "Servers" }).hover()
    await expect(page.getByRole("tooltip")).toContainText("Shortcut: G then S")
    await page.keyboard.press("Control+k")
    await expect(palette(page).getByRole("option", { name: /Table view/ })).toBeVisible()
  })

  test("a deploy named in the URL is shown by its ID, even outside the list; an unknown one says so", async ({ page }) => {
    await openCanvas(page, `&resource=api&tab=deployments&deployment=${sampleIds.dep.d1300}`)
    await expect(panel(page).getByRole("heading", { level: 3, name: "Deploy #1300" })).toBeVisible()
    await expect(panel(page).getByRole("table", { name: "Deployments of api" }).locator("tr[data-selected]")).toHaveCount(0)
    await page.goto(canvasPath("&resource=api&tab=deployments&deployment=0193b3f2-0000-7000-8000-00000000dead"))
    await expect(panel(page).getByText("Deploy not found")).toBeVisible()
    await expect(panel(page).getByRole("heading", { level: 3, name: /^Deploy #/ })).toHaveCount(0)
    // staging's #212 isn't one of production api's deploys.
    await page.goto(canvasPath("&resource=api&tab=deployments&deployment=0193b3f2-0000-7000-8000-0000000a0212"))
    await expect(panel(page).getByText("Deploy not found")).toBeVisible()
  })

  test("history and the roll-back target follow the environment (staging)", async ({ page }) => {
    await installSampleApi(page)
    await page.goto(`/projects/${sampleIds.project}?environment=staging&resource=api&tab=deployments`)
    await hydrated(page)
    const stagingTile = page.getByRole("group", { name: /staging resources, canvas/ }).getByRole("button", { name: /^api\s*,/ })
    await expect(stagingTile).toHaveAttribute("data-node-id", envResourceId(sampleIds.res.api, sampleIds.env.staging))
    const rows = panel(page).getByRole("table", { name: "Deployments of api" }).getByRole("row")
    await expect(rows.filter({ hasText: /#21[012]/ })).toHaveCount(3)
    await expect(rows.filter({ hasText: "#1482" })).toHaveCount(0)
    await expect(panel(page).getByRole("button", { name: "Roll back to #211" })).toBeVisible()
    await expect(panel(page).getByRole("heading", { level: 3, name: "Deploy #212" })).toBeVisible()
  })

  test("one events stream per deploy: the tile and the panel share it; a finished snapshot hides the bar", async ({ page }) => {
    const { openSockets } = await installSampleApi(page, { apiDeploying: true })
    await page.goto(canvasPath("&resource=api&tab=deployments"))
    await hydrated(page)
    await expect(tile(page, "api")).toContainText(/#1483 Build/)
    await expect(panel(page).getByRole("heading", { level: 3, name: "Deploy #1483" })).toBeVisible()
    await page.waitForTimeout(500)
    // Open at the same time (development builds mount effects twice; a closed socket doesn't count).
    await expect.poll(() => openSockets().filter((url) => url.includes(`/deployments/${sampleIds.dep.d1483}/events`)).length).toBe(1)
  })

  test("a snapshot saying the deploy finished takes the stage bar off the tile", async ({ page }) => {
    await installSampleApi(page, { apiDeploying: true })
    await page.routeWebSocket(/\/deployments\/[^/]+\/events/, (ws) => {
      ws.send(JSON.stringify({ type: "snapshot", deployment: { id: sampleIds.dep.d1483, number: 1483, state: "succeeded", stages: [], created_at: new Date().toISOString() } }))
    })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(tile(page, "api")).toBeVisible()
    await expect(tile(page, "api")).not.toContainText("#1483")
  })

  test("a rolling deploy shows its phases and its old and new replicas live", async ({ page }) => {
    await installSampleApi(page, { apiDeploying: true })
    const at = (ms: number) => new Date(Date.now() - ms).toISOString()
    await page.routeWebSocket(/\/deployments\/[^/]+\/events/, (ws) => {
      ws.send(
        JSON.stringify({
          type: "snapshot",
          deployment: {
            id: sampleIds.dep.d1483, number: 1483, resource_id: sampleIds.res.api, environment_id: sampleIds.env.production, server_id: sampleIds.servers.ams1,
            release_id: sampleIds.dep.d1483, state: "deploying", trigger: "deploy", current: false, kept_previous: false, built_images: [], config_hash: "c0ffee",
            commit: "e71d0c38aa41b0c2", image: "ghcr.io/larchwood/api:4.12.2", image_digest: null, replicas: 3, requested_by: null, requested_label: "mira",
            rollback_available: false, source_type: "image", builder: null, origin: null, created_at: at(90_000), started_at: at(90_000), finished_at: null, duration_seconds: null,
            stages: [
              { stage: "queued", state: "succeeded", started_at: at(90_000), finished_at: at(88_000), message: "" },
              { stage: "build", state: "skipped", started_at: null, finished_at: null, message: "" },
              { stage: "push", state: "skipped", started_at: null, finished_at: null, message: "" },
              {
                stage: "roll_out", state: "running", started_at: at(88_000), finished_at: null, message: "health: api-7c1d-1 is healthy (1/3)",
                rollout: { strategy: "rolling", phase: "health", detail: "api-7c1d-1 is healthy (1/3)", old_total: 3, old_serving: 3, new_total: 3, new_healthy: 1 },
              },
              { stage: "healthy", state: "pending", started_at: null, finished_at: null, message: "" },
            ],
          },
        }),
      )
    })
    await page.goto(canvasPath("&resource=api&tab=deployments"))
    await hydrated(page)
    const rollout = panel(page).getByRole("list", { name: "Update" })
    await expect(rollout).toBeVisible()
    await expect(rollout.getByRole("listitem")).toHaveText([/Download.*done/, /Start new copy.*done/, /Health check.*in progress/, /Switch traffic.*not started/, /Retire old copy.*not started/])
    await expect(panel(page).getByText("Rolling update: new copies pass the health check before the old ones stop.")).toBeVisible()
    await expect(panel(page).getByText("3 serving")).toBeVisible()
    await expect(panel(page).getByText("1 of 3 healthy")).toBeVisible()
    await expectAccessibleInBothThemes(page)
  })

  test("closing replaces the URL, so Back doesn't reopen the panel", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/projects")
    await hydrated(page)
    await page.goto(canvasPath())
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await tile(page, "api").click()
    await expect(page).toHaveURL(/resource=api/)
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    await page.keyboard.press("a")
    await expect(page).toHaveURL(/panel=activity/)
    await page.locator("[data-canvas-panel]").getByRole("button", { name: "Close approvals and activity" }).click()
    await expect(page).not.toHaveURL(/panel=activity/)
    // Back walks through the canvas without opening either panel again, then leaves for Projects.
    for (let i = 0; i < 4 && !/\/projects$/.test(page.url()); i++) {
      await page.goBack()
      await expect(page).not.toHaveURL(/resource=|panel=/)
    }
    await expect(page).toHaveURL(/\/projects$/)
  })

  test("the palette lists the open resource's tabs once", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    await page.keyboard.press("Control+k")
    await page.keyboard.type("api logs")
    await expect(palette(page).getByRole("option", { name: "api logs" })).toHaveCount(1)
    await page.keyboard.press("Control+a")
    await page.keyboard.type("api deployments")
    await expect(palette(page).getByRole("option", { name: "api deployments" })).toHaveCount(1)
  })

  test("a reference added in Environment draws its edge once the panel closes", async ({ page }) => {
    await openCanvas(page)
    const edges = page.locator("[data-canvas-world] > svg path")
    await expect(edges).toHaveCount(4)
    await tile(page, "worker").click()
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    await panel(page).getByRole("tab", { name: "Variables" }).click()
    await panel(page).getByRole("button", { name: "Add variable" }).click()
    const dialog = page.getByRole("dialog", { name: "Add variable" })
    await dialog.getByRole("textbox", { name: "Name" }).fill("API_URL")
    await dialog.getByRole("textbox", { name: "Value" }).fill("${{ api.URL }}")
    await dialog.getByRole("button", { name: "Add variable" }).click()
    await expect(dialog).toBeHidden()
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    await expect(edges).toHaveCount(5)
  })

  test("adding a variable does not flash a duplicate-name error while refreshing", async ({ page }) => {
    await openCanvas(page)
    await tile(page, "worker").click()
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    await panel(page).getByRole("tab", { name: "Variables" }).click()
    await expect(panel(page).getByRole("button", { name: "Add variable" })).toBeVisible()

    // Keep created variables with their real name and hold the resolved-variables refresh so the own-variables
    // list updates with the new name while the Add variable dialog is still open.
    const created: Array<Record<string, unknown>> = []
    let releaseResolved: (() => void) | null = null
    const resolvedHeld = new Promise<void>((resolve) => {
      releaseResolved = resolve
    })
    let heldOnce = false
    await page.route("**/api/v1/resources/*/variables", async (route) => {
      const resourceId = route.request().url().match(/\/resources\/([^/]+)\/variables$/)?.[1] ?? "worker"
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as { name: string; value?: string; secret?: boolean; build?: boolean; runtime?: boolean }
        const now = new Date().toISOString()
        const item = {
          id: `v-${body.name}`,
          name: body.name,
          value: body.value ?? "",
          references: [],
          secret: Boolean(body.secret),
          build: Boolean(body.build),
          runtime: body.runtime ?? true,
          owner: { kind: "resource", id: resourceId },
          created_at: now,
          updated_at: now,
        }
        created.push(item)
        return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [item], warnings: [] }) })
      }
      if (route.request().method() === "GET") {
        return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: created }) })
      }
      await route.fallback()
    })
    await page.route("**/api/v1/resources/*/variables/resolved", async (route) => {
      if (!heldOnce && route.request().method() === "GET") {
        heldOnce = true
        await resolvedHeld
      }
      await route.fallback()
    })

    await panel(page).getByRole("button", { name: "Add variable" }).click()
    const dialog = page.getByRole("dialog", { name: "Add variable" })
    await dialog.getByRole("textbox", { name: "Name" }).fill("NEW_FLAG")
    await dialog.getByRole("textbox", { name: "Value" }).fill("1")

    await dialog.getByRole("button", { name: "Add variable" }).click()
    // The own-variables refetch has landed in the table behind the still-open dialog.
    await expect(panel(page).getByRole("row", { name: /NEW_FLAG/ })).toContainText("1")
    await expect(dialog).toBeVisible()
    await expect(dialog.getByText("A variable with this name already exists here.")).toHaveCount(0)

    releaseResolved!()
    await expect(dialog).toBeHidden()

    // Real duplicates are still caught before submitting.
    await panel(page).getByRole("button", { name: "Add variable" }).click()
    const duplicateDialog = page.getByRole("dialog", { name: "Add variable" })
    await duplicateDialog.getByRole("textbox", { name: "Name" }).fill("NEW_FLAG")
    await expect(duplicateDialog.getByText("A variable with this name already exists here.")).toBeVisible()
    await expect(duplicateDialog.getByRole("button", { name: "Add variable" })).toBeDisabled()
  })

  test("arrow selection pans a clipped tile into view", async ({ page }) => {
    // The tightest desktop canvas: 901 px with the sidebar collapsed to its rail and the panel open.
    await page.addInitScript(() => localStorage.setItem("kubeify-sidebar", "collapsed"))
    await page.setViewportSize({ width: 901, height: 640 })
    await openCanvas(page, "&resource=web")
    for (let i = 0; i < 8; i++) await page.getByRole("button", { name: "Zoom in" }).click()
    await tile(page, "web").focus()
    for (const key of ["ArrowDown", "ArrowDown", "ArrowRight"]) {
      await page.keyboard.press(key)
      await page.waitForTimeout(350)
      const box = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement
        const area = el.closest("[role=group]")!.getBoundingClientRect()
        const side = document.querySelector("[data-canvas-panel]")!.getBoundingClientRect()
        const r = el.getBoundingClientRect()
        return { name: el.textContent?.slice(0, 12), r: [r.left, r.top, r.right, r.bottom].map(Math.round), area: [area.left, area.top, side.left, area.bottom].map(Math.round) }
      })
      const [l, t, r, b] = box.r as [number, number, number, number]
      const [al, at, ar, ab] = box.area as [number, number, number, number]
      expect(l >= al && r <= ar && t >= at && b <= ab, `${key} ${JSON.stringify(box)}`).toBe(true)
    }
  })

  test("restoring deleted resources follows the environment's permission", async ({ page }) => {
    await installSampleApi(page, { envScopedDelete: true })
    await page.goto(`/projects/${sampleIds.project}/settings`)
    await hydrated(page)
    const staging = page.getByRole("region", { name: "Recently deleted in staging" })
    await expect(staging.getByRole("button", { name: "Restore" })).toBeVisible()
    await expect(page.getByRole("region", { name: "Recently deleted in production" })).toHaveCount(0)
  })

  test("single-key shortcuts can be turned off; Ctrl+K stays; they never fire while typing", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=logs")
    // While typing in a field, A, V and G then S stay text.
    const filter = panel(page).getByLabel("Show only lines matching")
    await filter.click()
    await page.keyboard.type("avgs")
    await expect(filter).toHaveValue("avgs")
    await expect(page).not.toHaveURL(/panel=activity|view=table|\/servers/)

    await page.goto("/account/preferences")
    await hydrated(page)
    const toggle = page.getByRole("switch", { name: "Single-key shortcuts" })
    await expect(toggle).toBeChecked()
    await toggle.click()
    await expect(toggle).not.toBeChecked()
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await expect(page.locator("[data-approvals-indicator]")).not.toHaveAttribute("aria-keyshortcuts", /./)
    await expect(page.locator("[data-approvals-indicator] kbd")).toHaveCount(0)
    await expect(page.getByRole("radiogroup", { name: "View" })).not.toHaveAttribute("aria-keyshortcuts", /./)
    await page.locator("body").click({ position: { x: 600, y: 700 } })
    for (const key of ["a", "v"]) await page.keyboard.press(key)
    await page.keyboard.press("g")
    await page.keyboard.press("s")
    await page.waitForTimeout(400)
    await expect(page).toHaveURL(new RegExp(`/projects/${sampleIds.project}\\?environment=production$`))
    // The rail's names are on screen; its tooltips only ever showed the chord, so there are none now.
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Servers" }).hover()
    await page.waitForTimeout(500)
    await expect(page.getByRole("tooltip")).toHaveCount(0)
    await page.keyboard.press("Control+k")
    await expect(palette(page)).toBeVisible()
    await page.keyboard.type("approvals and")
    await expect(palette(page).getByRole("option", { name: /Approvals and activity/ }).locator("kbd")).toHaveCount(0)
    // Saved in this browser.
    await page.keyboard.press("Escape")
    await page.reload()
    await hydrated(page)
    await expect(page.locator("html")).toHaveAttribute("data-single-key-shortcuts", "off")
  })

  test("edge requests stay at four at a time across an environment switch, and none outlive the canvas", async ({ page }) => {
    await installSampleApi(page)
    // In flight as the browser sees it: a request leaves the set when it's answered or cancelled.
    const active = new Set<Request>()
    let peak = 0
    let left = false
    let finishedAfterLeaving = 0
    const variables = (request: Request) => /\/api\/v1\/resources\/[^/]+\/variables$/.test(request.url())
    page.on("request", (request) => {
      if (!variables(request)) return
      active.add(request)
      peak = Math.max(peak, active.size)
    })
    page.on("requestfailed", (request) => active.delete(request))
    page.on("requestfinished", (request) => {
      if (!variables(request)) return
      active.delete(request)
      if (left) finishedAfterLeaving += 1
    })
    await page.route(/\/api\/v1\/resources\/[^/]+\/variables$/, async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 700))
      await route.fallback().catch(() => undefined)
    })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    // Switch while production's batch is still loading: staging's keys start under the same cap.
    await page.getByRole("button", { name: /^Environment: production/ }).click()
    await page.getByRole("menuitemradio", { name: /staging/ }).click()
    await expect(page).toHaveURL(/environment=staging/)
    await page.waitForTimeout(300)
    // Leave in the app (no page unload): whatever the canvas still had in flight is cancelled.
    left = true
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Servers" }).click()
    await expect(page).toHaveURL(/\/servers$/)
    await page.waitForTimeout(1500)
    expect(peak).toBeLessThanOrEqual(4)
    expect(finishedAfterLeaving).toBe(0)
    expect(active.size).toBe(0)
  })

  test("a malformed or empty ?deployment= behaves: not found, or no parameter", async ({ page }) => {
    await openCanvas(page, "&resource=api&tab=deployments&deployment=not-a-uuid")
    await expect(panel(page).getByText("Deploy not found")).toBeVisible()
    await expect(panel(page).getByRole("button", { name: "Try again" })).toHaveCount(0)
    await page.goto(canvasPath("&resource=api&tab=deployments&deployment="))
    await expect(panel(page).getByRole("heading", { level: 3, name: "Deploy #1482" })).toBeVisible()
  })

  test("panel tabs push like the full page's tabs; closing replaces", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/projects")
    await hydrated(page)
    await page.goto(canvasPath())
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await tile(page, "api").click()
    await panel(page).getByRole("tab", { name: "Troubleshoot" }).click()
    await expect(page).toHaveURL(/tab=logs/)
    await panel(page).getByRole("tab", { name: "Deployments" }).click()
    await expect(page).toHaveURL(/tab=deployments/)
    // Back returns to the tab you came from, as on the full page.
    await page.goBack()
    await expect(page).toHaveURL(/tab=logs/)
    await expect(panel(page).getByRole("tab", { name: "Logs" })).toHaveAttribute("aria-selected", "true")
    await page.goForward()
    await expect(page).toHaveURL(/tab=deployments/)
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    // Closing replaced the last entry: History is Projects, the canvas, Overview, Logs, the closed canvas.
    await page.goBack()
    await expect(page).toHaveURL(/tab=logs/)
  })

  test("the panel's log joining a stream the tile opened gets every line so far", async ({ page }) => {
    await installSampleApi(page, { apiDeploying: true })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(tile(page, "api")).toContainText(/#1483 Build/)
    // Lines 31 onwards arrive on the tile's socket (one every 400 ms) before the panel opens.
    await page.waitForTimeout(2600)
    await tile(page, "api").click()
    await panel(page).getByRole("tab", { name: "Deployments" }).click()
    const log = panel(page).getByRole("region", { name: "Log for deploy #1483" })
    // The REST log has the first 30 lines; the last ones came over the socket before the panel joined it.
    // Follow keeps the end in view (the log is virtualized), in line order, with nothing missing.
    for (const line of ["generated 1 warning", "Compiling api-http", "Linking api (release, lto=thin)"]) await expect(log).toContainText(line, { timeout: 1500 })
    const text = await log.innerText()
    expect(text.indexOf("Compiling api-http")).toBeLessThan(text.indexOf("Linking api"))
  })

  test("turning single-key shortcuts off disarms a pending G", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/account/preferences")
    await hydrated(page)
    await page.getByRole("heading", { level: 1, name: "Preferences" }).click()
    await page.keyboard.press("g")
    await page.getByRole("switch", { name: "Single-key shortcuts" }).click()
    await page.keyboard.press("s")
    await page.waitForTimeout(400)
    await expect(page).toHaveURL(/\/account\/preferences$/)
  })

  test("no hydration mismatch on reload with single-key shortcuts off", async ({ page }) => {
    await installSampleApi(page)
    const problems: string[] = []
    page.on("console", (message) => {
      if (message.type() === "error" && /hydrat|#418|#423|did not match/i.test(message.text())) problems.push(message.text())
    })
    page.on("pageerror", (error) => {
      if (/hydrat|#418|#423/i.test(error.message)) problems.push(error.message)
    })
    await page.goto("/projects")
    await page.evaluate(() => localStorage.setItem("kubeify-single-key-shortcuts", "off"))
    for (const path of ["/_gallery/screens/project", canvasPath(), "/account/preferences"]) {
      await page.goto(path)
      await hydrated(page)
      await page.waitForTimeout(500)
      await expect(page.locator("html")).toHaveAttribute("data-single-key-shortcuts", "off")
      await expect(page.locator("[data-shortcut-hint]:visible")).toHaveCount(0)
    }
    expect(problems).toEqual([])
  })

  test("with the panel open, the palette still opens the resource and its settings", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    await page.keyboard.press("Control+k")
    await page.keyboard.type("open api")
    await expect(palette(page).getByRole("option", { name: "Open api" })).toHaveCount(1)
    await page.keyboard.press("Control+a")
    await page.keyboard.type("api settings")
    await expect(palette(page).getByRole("option", { name: "api settings" })).toHaveCount(1)
  })

  test("another tab from inside the panel adds an entry, like a tab click: Overview's link, the palette", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/projects")
    await hydrated(page)
    // Overview's "All deployments": Back returns to Overview, then the canvas, then Projects.
    await page.goto(canvasPath())
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await tile(page, "api").click()
    await panel(page).getByRole("link", { name: "All deployments" }).click()
    await expect(page).toHaveURL(/resource=api&tab=deployments/)
    await page.goBack()
    await expect(page).toHaveURL(/resource=api/)
    await expect(page).not.toHaveURL(/tab=/)
    await page.goBack()
    await expect(page).not.toHaveURL(/resource=|tab=/)
    await expect(panel(page)).toHaveCount(0)
    await page.goBack()
    await expect(page).toHaveURL(/\/projects$/)
    // The palette's "api settings" and "api logs".
    await page.goto(canvasPath())
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await tile(page, "api").click()
    await expect(panel(page).getByRole("heading", { level: 2, name: "api" })).toBeFocused()
    await page.keyboard.press("Control+k")
    await page.keyboard.type("api settings")
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/resource=api&tab=settings/)
    await page.keyboard.press("Control+k")
    await page.keyboard.type("api logs")
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/resource=api&tab=logs/)
    await page.goBack()
    await expect(page).toHaveURL(/resource=api&tab=settings/)
    // Closing replaces: Back from the closed canvas goes to the tab before it, never forward again.
    await panel(page).getByRole("heading", { level: 2, name: "api" }).focus()
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    await page.goBack()
    await expect(page).toHaveURL(/resource=api/)
    await expect(page).not.toHaveURL(/tab=/)
  })

  test("a key the edge batch owns loads in its slots, even when a panel reads or invalidates it", async ({ page }) => {
    await installSampleApi(page)
    const active = new Set<Request>()
    let peak = 0
    let left = false
    let finishedAfterLeaving = 0
    const variables = (request: Request) => /\/api\/v1\/resources\/[^/]+\/variables$/.test(request.url()) && request.method() === "GET"
    page.on("request", (request) => {
      if (!variables(request)) return
      active.add(request)
      peak = Math.max(peak, active.size)
    })
    page.on("requestfailed", (request) => active.delete(request))
    page.on("requestfinished", (request) => {
      if (!variables(request)) return
      active.delete(request)
      if (left) finishedAfterLeaving += 1
    })
    await page.route(/\/api\/v1\/resources\/[^/]+\/variables$/, async (route) => {
      if (route.request().method() === "GET") await new Promise((resolve) => setTimeout(resolve, 5000))
      await route.fallback().catch(() => undefined)
    })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    // Four slots busy; nightly-report's key waits. Its panel reads it and a new variable invalidates it.
    await tile(page, "nightly-report").click()
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    await panel(page).getByRole("tab", { name: "Variables" }).click()
    await panel(page).getByRole("button", { name: "Add variable" }).click()
    const dialog = page.getByRole("dialog", { name: "Add variable" })
    await dialog.getByRole("textbox", { name: "Name" }).fill("API_URL")
    await dialog.getByRole("textbox", { name: "Value" }).fill("${{ api.URL }}")
    await dialog.getByRole("button", { name: "Add variable" }).click()
    // The dialog closes once its refresh (the delayed variables read) is done.
    await expect(dialog).toBeHidden({ timeout: 20_000 })
    expect(peak).toBeLessThanOrEqual(4)
    left = true
    await page.keyboard.press("Escape")
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Servers" }).click()
    await expect(page).toHaveURL(/\/servers$/)
    await page.waitForTimeout(5500)
    expect(peak).toBeLessThanOrEqual(4)
    expect(finishedAfterLeaving).toBe(0)
    expect(active.size).toBe(0)
  })

  test("a G pressed before shortcuts go off and on again is forgotten", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/account/preferences")
    await hydrated(page)
    await page.getByRole("heading", { level: 1, name: "Preferences" }).click()
    const toggle = page.getByRole("switch", { name: "Single-key shortcuts" })
    await page.keyboard.press("g")
    await toggle.click()
    await toggle.click()
    await expect(toggle).toBeChecked()
    await page.getByRole("heading", { level: 1, name: "Preferences" }).click()
    await page.keyboard.press("s")
    await page.waitForTimeout(400)
    await expect(page).toHaveURL(/\/account\/preferences$/)
  })

  test("Try again refetches a key the edge batch owns after its load failed", async ({ page }) => {
    await installSampleApi(page)
    const worker = `/api/v1/resources/${sampleIds.res.worker}/variables`
    let gets = 0
    await page.route((url) => url.pathname === worker, async (route) => {
      if (route.request().method() !== "GET") return route.fallback()
      gets += 1
      if (gets === 1) return route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify({ title: "Broken" }) })
      return route.fallback()
    })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await expect.poll(() => gets).toBe(1)
    await tile(page, "worker").click()
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    await panel(page).getByRole("tab", { name: "Variables" }).click()
    await panel(page).getByRole("region", { name: "Set on this app", exact: true }).getByRole("button", { name: "Try again" }).click()
    await expect.poll(() => gets).toBe(2)
    // Loaded, not just the table's loading rows: worker's variable is there.
    await expect(panel(page).getByRole("table", { name: "Variables of worker", exact: true }).getByRole("row", { name: /VAR_0/ })).toBeVisible()
    // And no loop: the failure isn't retried on its own.
    await page.waitForTimeout(800)
    expect(gets).toBe(2)
  })

  test("a reader of a key still queued in the edge batch loads it when the batch goes (crossing to a phone)", async ({ page }) => {
    await installSampleApi(page)
    // The first four reads hold their slots; nightly-report's waits in the queue.
    let release: () => void = () => {}
    const gate = new Promise<void>((resolve) => (release = resolve))
    const nightly = `/api/v1/resources/${sampleIds.res.nightly}/variables`
    await page.route(/\/api\/v1\/resources\/[^/]+\/variables$/, async (route) => {
      if (route.request().method() === "GET" && new URL(route.request().url()).pathname !== nightly) await gate
      await route.fallback().catch(() => undefined)
    })
    await page.goto(canvasPath())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeAttached()
    await tile(page, "nightly-report").click()
    await panel(page).getByRole("tab", { name: "Settings" }).click()
    await panel(page).getByRole("tab", { name: "Variables" }).click()
    // The tab is up and its read is waiting in the batch's queue (its table shows only loading rows).
    await expect(panel(page).getByRole("table", { name: "Variables of nightly-report", exact: true })).toBeVisible()
    await page.waitForTimeout(400)
    await expect(panel(page).getByRole("row", { name: /VAR_0/ })).toHaveCount(0)
    // The phone layout draws no edges: the batch goes, and the Environment tab's read must not be stranded.
    await page.setViewportSize({ width: 390, height: 844 })
    // Loaded, not just the table's loading rows: nightly-report's variable is there.
    await expect(panel(page).getByRole("table", { name: "Variables of nightly-report", exact: true }).getByRole("row", { name: /VAR_0/ })).toBeVisible()
    release()
  })
})

test.describe("phone breakpoint", () => {
  test.use({ viewport: { width: 1200, height: 800 } })

  test("crossing 900px with the panel open keeps focus and switches modality both ways", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    const tools = panel(page).getByRole("tab", { name: "Troubleshoot" })
    await tools.focus()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await expect(panel(page)).toHaveAttribute("aria-modal", "true")
    await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeHidden()
    expect(await page.locator("header[data-shell-chrome]").getAttribute("inert")).not.toBeNull()
    await expect(tools).toBeFocused()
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

  test("crossing into the modal panel moves focus into it, and the skip link is out of reach", async ({ page }) => {
    await openCanvas(page, "&resource=api")
    await page.getByRole("button", { name: /^Environment: production/ }).focus()
    await page.setViewportSize({ width: 390, height: 844 })
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await expect(panel(page).getByRole("heading", { level: 2, name: "api" })).toBeFocused()
    expect(await page.getByRole("link", { name: "Skip to content" }).evaluate((el) => el.closest("[inert]") !== null)).toBe(true)
    // A deep link at 390: the first Tab lands in the dialog, never on the skip link.
    await page.goto(canvasPath("&resource=api"))
    await hydrated(page)
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await page.keyboard.press("Tab")
    expect(await page.evaluate(() => Boolean(document.activeElement?.closest("[data-canvas-panel]")))).toBe(true)
  })

  test("the loading and error states have their way back; the loaded heading takes over focus", async ({ page }) => {
    await installSampleApi(page)
    let release: () => void = () => {}
    const gate = new Promise<void>((resolve) => (release = resolve))
    await page.route(new RegExp(`/api/v1/resources/${sampleIds.res.api}$`), async (route) => {
      await gate
      await route.fallback()
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(canvasPath("&resource=api"))
    await hydrated(page)
    const loading = panel(page).getByRole("heading", { level: 2, name: "Loading…" })
    await expect(loading).toBeVisible()
    await expect(panel(page).getByRole("button", { name: "larchwood / production" })).toBeVisible()
    await loading.focus()
    release()
    await expect(panel(page).getByRole("heading", { level: 2, name: "api" })).toBeFocused()

    await page.unrouteAll({ behavior: "ignoreErrors" })
    await installSampleApi(page)
    await page.route(new RegExp(`/api/v1/resources/${sampleIds.res.api}$`), (route) => route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify({ title: "Broken" }) }))
    await page.goto(canvasPath("&resource=api"))
    await hydrated(page)
    await expect(panel(page).getByRole("heading", { level: 2, name: "Couldn’t load this resource" })).toBeVisible()
    await panel(page).getByRole("button", { name: "larchwood / production" }).click()
    await expect(panel(page)).toHaveCount(0)
    await page.setViewportSize({ width: 1200, height: 800 })
    await page.goto(canvasPath("&resource=api"))
    await expect(panel(page).getByRole("button", { name: "Close panel" })).toBeVisible()
  })
})
