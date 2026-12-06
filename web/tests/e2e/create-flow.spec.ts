import { expect, test, type Page } from "@playwright/test"
import { COMPOSE_BAD, COMPOSE_OK } from "./support/compose-samples"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleIds, type CreateOptions } from "./support/sample-api"
import { expectAccessibleInBothThemes } from "./support/ui"

// The add-a-resource flow on the sample larchwood project (support/sample-api.ts answers detection, compose
// checks, databases, GitHub and what create and deploy return). Every acceptance item of the port brief
// (docs/design-options/railway/create-flow/PORT.md) has a test here.

const canvas = (environment = "staging", query = "") => `/projects/${sampleIds.project}?environment=${environment}${query}`
const panel = (page: Page) => page.locator("[data-canvas-panel]")
const search = (page: Page) => panel(page).getByRole("combobox", { name: /Search repositories/ })
const submit = (page: Page) => panel(page).locator("[data-add-submit]")
const newButton = (page: Page) => page.locator("[data-new-resource]").filter({ visible: true })

async function open(page: Page, url: string, create: CreateOptions = {}) {
  const sample = await installSampleApi(page, { create })
  await page.goto(url)
  await hydrated(page)
  return sample
}

async function activeDescription(page: Page) {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null
    if (!el || el === document.body) return "body"
    return `${el.tagName.toLowerCase()}|${el.getAttribute("aria-label") ?? el.getAttribute("name") ?? el.textContent?.trim().slice(0, 30)}`
  })
}

test.describe("add a resource", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("entry points: the header button, N, the palette and the empty canvas all open the panel in the URL", async ({ page }) => {
    await open(page, canvas(), { emptyPreview: true })
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await expect(newButton(page)).toHaveAttribute("aria-keyshortcuts", "N")
    await newButton(page).click()
    await expect(page).toHaveURL(/[?&]new=(&|$)/)
    await expect(search(page)).toBeFocused()
    await expectAccessibleInBothThemes(page)
    // Back closes it (opening pushed) and focus returns to the button.
    await page.goBack()
    await expect(panel(page)).toHaveCount(0)
    await expect(newButton(page)).toBeFocused()

    await page.locator("[data-canvas-heading]").focus()
    await page.keyboard.press("n")
    await expect(search(page)).toBeFocused()
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)

    await page.keyboard.press("Control+k")
    await page.keyboard.type("add postgres")
    await palette(page).getByRole("option", { name: /Add PostgreSQL/ }).click()
    await expect(page).toHaveURL(/new=database&engine=postgres/)
    await expect(panel(page).getByRole("radio", { name: /PostgreSQL/ })).toHaveAttribute("aria-checked", "true")

    await page.goto(canvas("preview-482"))
    await page.getByRole("button", { name: "New resource" }).first().click()
    await expect(page).toHaveURL(/environment=preview-482.*new=/)
  })

  test("one ranked list: repositories by latest push, prefix before word start before substring, keywords last", async ({ page }) => {
    await open(page, canvas("staging", "&new="))
    const options = panel(page).getByRole("option")
    await expect(options.nth(0)).toContainText("larchwood/docs")
    await expect(options.nth(0)).toContainText("pushed 12 min ago")
    await expect(options.nth(1)).toContainText("larchwood/api")
    await expect(options.nth(2)).toContainText("larchwood/search")
    await expect(panel(page).getByRole("option", { name: /All repositories/ })).toContainText("9")
    await search(page).fill("pos")
    await expect(options.first()).toContainText("PostgreSQL")
    await search(page).fill("doc")
    await expect(options.first()).toContainText("larchwood/docs")
    await expect(options.nth(1)).toContainText("Docker image")
    await search(page).fill("sql")
    await expect(options.first()).toContainText(/PostgreSQL|MySQL/)
    await search(page).fill("cache")
    // Only hidden keywords match: Redis and Valkey.
    await expect(options).toHaveText([/Redis/, /Valkey/])
  })

  test("N ↵ ↵ never deploys past stale detection or a known problem", async ({ page }) => {
    const sample = await open(page, canvas(), { detectMs: 1500 })
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await page.keyboard.press("n")
    await expect(search(page)).toBeFocused()
    // Until the repositories are in, the first row waits for them: Enter picks nothing else.
    await expect(panel(page).getByRole("option").first()).toContainText(/Loading repositories|larchwood\/docs/)
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")
    await expect(panel(page).getByRole("option").first()).toHaveAttribute("data-highlighted")
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/new=github&repo=larchwood%2Fdocs/)
    await page.keyboard.press("Enter")
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Detecting how larchwood/docs@main builds")
    expect(sample.made.creates).toHaveLength(0)
    await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
    await expect(submit(page)).toBeEnabled()
    // Detection asked for auto; create sends auto too.
    expect((sample.made.detections[0]!.source as { builder: string }).builder).toBe("auto")

    // Another branch: the slow answer for it arrives after the one for main and is dropped.
    const branch = panel(page).getByRole("textbox", { name: "Branch" })
    await branch.fill("slow")
    await expect(submit(page)).toBeDisabled()
    await branch.fill("main")
    await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
    await page.waitForTimeout(9500)
    await expect(panel(page).getByText("There’s no branch called slow.")).toHaveCount(0)
    await expect(submit(page)).toBeEnabled()

    await panel(page).getByRole("textbox", { name: "Name" }).focus()
    await page.keyboard.press("Enter")
    await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeVisible()
    const body = sample.made.creates[0] as { spec: { source: { builder: string; repository: { type: string; repository: string } } } }
    expect(body.spec.source.builder).toBe("auto")
    expect(body.spec.source.repository).toMatchObject({ type: "github", repository: "larchwood/docs" })
  })

  test("a detection problem blocks Deploy with its reason; fixing the root directory detects again", async ({ page }) => {
    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fplatform"))
    await expect(panel(page).getByRole("alert")).toContainText("Nothing to build at the repository root.")
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Nothing to build at the repository root. Fix it above to deploy.")
    await expectAccessibleInBothThemes(page)
    await panel(page).getByRole("alert").getByRole("textbox", { name: "Root directory" }).fill("apps/web")
    await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
    await expect(submit(page)).toBeEnabled()
    await expect(panel(page).locator("summary").filter({ hasText: "Build and run" })).toContainText("root apps/web · builder auto")
  })

  test("deploy shows each step, then the new resource's Deployments tab with its queued deploy", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"))
    await expect(submit(page)).toBeEnabled()
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "KEY=value, one per line" }).fill("A=1\nB=2")
    await expect(panel(page).locator("summary").filter({ hasText: "Variables" })).toContainText("2 to set")
    await submit(page).click()
    await expect(page).toHaveURL(/resource=docs&tab=deployments&deployment=/)
    await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeFocused()
    await expect(panel(page).getByText("Queued").first()).toBeVisible()
    await expect(page.locator("[data-node-id]").filter({ hasText: "docs" })).toContainText("Queued")
    expect(sample.made.imports).toHaveLength(1)
    expect(sample.made.deploys).toHaveLength(1)
  })

  test("protected: the button reads Request deploy, then the pending request; nobody approves their own", async ({ page }) => {
    await open(page, canvas("production", "&new=github&repo=larchwood%2Fdocs"), { deploy: "request" })
    await expect(submit(page)).toHaveText(/Request deploy/)
    await expect(panel(page).locator("#add-foot-note")).toContainText("asks for approval")
    await submit(page).click()
    await expect(page).toHaveURL(/resource=docs&tab=deployments/)
    const card = panel(page).getByRole("region", { name: /Waiting for approval/ })
    await expect(card).toContainText("Deploy docs to production")
    await expect(card.getByRole("button", { name: /^Approve/ })).toHaveCount(0)
  })

  test("refused by a freeze: the resource is kept and Resume is offered", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"), { deploy: "frozen" })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/imgproxy/imgproxy:v3.27.2")
    await submit(page).click()
    await expect(panel(page).getByText(/Deploys to staging are frozen/)).toBeVisible()
    await expect(submit(page)).toHaveText(/Resume: start deploy #1/)
    await expect(page.locator("[data-node-id]").filter({ hasText: "imgproxy" })).toBeVisible()
  })

  test("Resume survives closing and reopening, and never moves to another environment", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), { failVariablesOnce: true })
    await expect(submit(page)).toBeEnabled()
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "KEY=value, one per line" }).fill("A=1\nB=2")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: set 2 variables/)
    await expect(panel(page).getByRole("alert")).toContainText("docs was created, but “Set 2 variables” failed.")
    await expectAccessibleInBothThemes(page)
    const created = String((await page.evaluate(() => document.querySelector("[data-node-id]:last-of-type")?.getAttribute("data-node-id"))) ?? "")
    expect(created).not.toBe("")

    // Switching the top bar's environment keeps the steps on staging's docs.
    await page.getByRole("button", { name: /staging/ }).first().click()
    await page.getByRole("menuitemradio", { name: /production/ }).click()
    await expect(page).toHaveURL(/environment=production.*new=github/)
    await expect(panel(page).getByText("in staging")).toBeVisible()

    // Close, switch back to staging, open docs: its panel offers Resume with the variables still to set.
    await panel(page).getByRole("button", { name: "Close" }).click()
    await expect(panel(page)).toHaveCount(0)
    await page.getByRole("button", { name: /production/ }).first().click()
    await page.getByRole("menuitemradio", { name: /staging/ }).click()
    await page.locator("[data-node-id]").filter({ hasText: "docs" }).click()
    const resume = panel(page).getByRole("button", { name: "Resume: set 2 variables" })
    await expect(resume).toBeVisible()
    await resume.click()
    await expect(page).toHaveURL(/environment=staging&resource=docs&tab=deployments&deployment=/)
    const imports = sample.made.imports as { resource: string }[]
    expect(imports).toHaveLength(2)
    expect(imports[1]!.resource).toBe(imports[0]!.resource)
    expect(sample.made.deploys).toEqual([imports[0]!.resource])
  })

  test("after a reload, a created resource that never deployed still offers Resume (from the server's state)", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"), { deploy: "frozen" })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/thumbs:1.0")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: start deploy #1/)
    await page.reload()
    await hydrated(page)
    await page.goto(canvas("staging", "&resource=thumbs"))
    await expect(panel(page).getByRole("button", { name: "Resume: start deploy #1" })).toBeVisible()
    await panel(page).getByRole("button", { name: "Resume: start deploy #1" }).click()
    await expect(panel(page).getByText(/Deploys to staging are frozen/)).toBeVisible()
    expect(sample.made.deploys).toHaveLength(2)
  })

  test("focus: Escape steps back to the list with the query and the row, then closes to the opener", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await newButton(page).click()
    await search(page).fill("doc")
    await page.keyboard.press("Enter")
    await expect(panel(page).getByRole("textbox", { name: "Name" })).toBeFocused()
    await page.keyboard.press("Escape")
    await expect(search(page)).toBeFocused()
    await expect(search(page)).toHaveValue("doc")
    await expect(panel(page).getByRole("option", { name: /larchwood\/docs/ })).toHaveAttribute("data-highlighted")
    await expect(page).toHaveURL(/[?&]new=(&|$)/)
    await page.keyboard.press("Escape")
    await expect(search(page)).toHaveValue("")
    await page.keyboard.press("Escape")
    await expect(panel(page)).toHaveCount(0)
    await expect(newButton(page)).toBeFocused()
  })

  test("focus: Ctrl+K from a field returns there; Ctrl+Enter submits only the visible form; Escape leaves a filled editor first", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"))
    const image = panel(page).getByRole("textbox", { name: "Image" })
    await expect(image).toBeFocused()
    await page.keyboard.press("Control+k")
    await expect(palette(page)).toBeVisible()
    await page.keyboard.press("Escape")
    await expect(palette(page)).toBeHidden()
    await expect(image).toBeFocused()

    await expect(submit(page)).toHaveAttribute("aria-keyshortcuts", "Control+Enter Meta+Enter")
    await page.keyboard.press("Control+Enter")
    expect(sample.made.creates).toHaveLength(0)
    await image.fill("ghcr.io/imgproxy/imgproxy:v3.27.2")
    await page.keyboard.press("Control+Enter")
    await expect(panel(page).getByRole("heading", { level: 2, name: "imgproxy" })).toBeVisible()
    expect(sample.made.creates).toHaveLength(1)
    expect(sample.made.creates[0]).toMatchObject({ kind: "service", spec: { ports: [] } })

    await page.goto(canvas("staging", "&new=compose"))
    const editor = panel(page).getByRole("textbox", { name: "compose.yaml" })
    await editor.fill(COMPOSE_OK)
    await page.keyboard.press("Escape")
    await expect(editor).not.toBeFocused()
    await expect(page).toHaveURL(/new=compose/)
    await page.keyboard.press("Escape")
    await expect(page).toHaveURL(/[?&]new=(&|$)/)
    // On the list, Ctrl+Enter submits nothing.
    await page.keyboard.press("Control+Enter")
    expect(sample.made.creates).toHaveLength(1)
  })

  test("only shortcuts that work are shown: N follows the single-key preference", async ({ page }) => {
    await open(page, canvas())
    await expect(newButton(page).locator("kbd")).toHaveText("N")
    await page.keyboard.press("Control+k")
    await page.keyboard.type("new resource")
    await expect(palette(page).getByRole("option", { name: /New resource/ }).locator("kbd")).toHaveText("N")
    await page.keyboard.press("Escape")
    await page.keyboard.press("Escape")
    await page.goto("/settings")
    await hydrated(page)
    await page.getByRole("switch", { name: "Single-key shortcuts" }).click()
    await expect(page.getByRole("switch", { name: "Single-key shortcuts" })).not.toBeChecked()
    await page.goto(canvas())
    await hydrated(page)
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await expect(newButton(page)).not.toHaveAttribute("aria-keyshortcuts", /.+/)
    await expect(newButton(page).locator("kbd")).toHaveCount(0)
    await page.locator("[data-canvas-heading]").focus()
    await page.keyboard.press("n")
    await expect(panel(page)).toHaveCount(0)
    await newButton(page).click()
    await expect(panel(page).locator("footer").getByText("From the canvas")).toHaveCount(0)
  })

  test("permissions: shown, not hidden; a Deployer can't add to production or approve there", async ({ page }) => {
    await open(page, canvas("production", "&new="), { deployerInProduction: true })
    await expect(panel(page).getByText("You can’t add resources to production")).toBeVisible()
    await expect(panel(page).getByRole("option", { name: /PostgreSQL/ })).toHaveAttribute("aria-disabled", "true")
    await page.keyboard.press("Control+k")
    await page.keyboard.type("add postgres")
    await expect(palette(page).getByRole("option", { name: /Add PostgreSQL/ })).toHaveAttribute("aria-disabled", "true")
    await expect(palette(page).getByRole("option", { name: /Add PostgreSQL/ })).toContainText("needs resource:create")
    await page.keyboard.press("Escape")
    await page.keyboard.press("Escape")

    // Approve lives in approvals and activity; policy says this person can't.
    await page.locator("[data-approvals-indicator]").click()
    await expect(page.locator("#activity-panel")).toContainText("Deploy api")
    await expect(page.locator("#activity-panel").getByRole("button", { name: /^Approve/ })).toHaveCount(0)

    await page.goto(canvas("production", "&new="))
    await panel(page).getByRole("button", { name: "Add to staging instead" }).click()
    await expect(page).toHaveURL(/environment=staging.*new=/)
    await expect(panel(page).getByRole("option", { name: /PostgreSQL/ })).not.toHaveAttribute("aria-disabled", "true")
  })

  test("database: engine, default version, Create; the reference to copy and its readiness", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=database"))
    await expect(panel(page).getByRole("radio", { name: /PostgreSQL/ })).toHaveAttribute("aria-checked", "true")
    await panel(page).getByRole("radio", { name: /Redis/ }).click()
    await expect(panel(page).getByRole("textbox", { name: "Name" })).toHaveValue("redis")
    await expect(panel(page).getByRole("radio", { name: "8 default" })).toHaveAttribute("aria-checked", "true")
    await expectAccessibleInBothThemes(page)
    await submit(page).click()
    await expect(page).toHaveURL(/resource=redis/)
    expect(sample.made.creates[0]).toMatchObject({ engine: "redis", version: "8", name: "redis", deploy: true })
    await expect(panel(page).getByText("${{ redis.DATABASE_URL }}").first()).toBeVisible()
    await expect(panel(page).getByRole("button", { name: /Copy variable reference/ })).toBeVisible()
    await expect(page.locator("[data-node-id]").filter({ hasText: "redis" })).toContainText("Queued")
  })

  test("compose: the server checks it, problems point at lines, unset variables block Deploy until set", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=compose"))
    const editor = panel(page).getByRole("textbox", { name: "compose.yaml" })
    await editor.fill(COMPOSE_BAD)
    const problems = panel(page).getByRole("list", { name: "Problems in the compose file" })
    await expect(problems.getByRole("button")).toHaveText(["line 5", "line 10"])
    await expect(submit(page)).toBeDisabled()
    await expectAccessibleInBothThemes(page)
    await problems.getByRole("button", { name: "line 10" }).click()
    await expect(editor).toBeFocused()
    expect(await editor.evaluate((el: HTMLTextAreaElement) => el.value.slice(el.selectionStart, el.selectionEnd))).toBe("      - umami-postgres")

    await editor.fill(COMPOSE_OK)
    await expect(panel(page).getByText("Valid", { exact: true })).toBeVisible()
    await expect(panel(page).getByRole("table", { name: "Services in start order" }).getByRole("row")).toHaveCount(3)
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Set UMAMI_DB_PASSWORD, UMAMI_APP_SECRET to deploy.")
    await panel(page).getByLabel("UMAMI_DB_PASSWORD").fill("s3cret-db")
    await panel(page).getByLabel("UMAMI_APP_SECRET").fill("s3cret-app")
    await expect(submit(page)).toHaveText(/Deploy 2 services/)
    await submit(page).click()
    await expect(page).toHaveURL(/resource=stack/)
    expect(sample.made.imports[0]).toMatchObject({ secret: true })
    await expect(page.locator("[data-node-id]").filter({ hasText: "stack" })).toContainText("umami-db")
  })

  test("image: Deploy waits for a reference; a port makes it an app", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"))
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Enter an image to deploy.")
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await panel(page).getByRole("textbox", { name: /Port/ }).fill("80")
    await submit(page).click()
    await expect(page).toHaveURL(/resource=nginx/)
    expect(sample.made.creates[0]).toMatchObject({ kind: "app", spec: { source: { type: "image", image: "nginx:1.27" }, ports: [{ container_port: 80 }] } })
  })

  test("GitHub not connected: the app is made in a new tab and the panel moves on only when the API reports it", async ({ page, context }) => {
    await context.route("https://github.example/**", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<title>GitHub</title>" }))
    await open(page, canvas("staging", "&new=github"), { github: "none", installAfterPolls: 4 })
    await expect(panel(page).getByRole("heading", { name: "Connect GitHub first" })).toBeVisible()
    await expectAccessibleInBothThemes(page)
    const popup = page.waitForEvent("popup")
    await panel(page).getByRole("button", { name: /Create GitHub App/ }).click()
    await (await popup).close()
    await expect(panel(page).getByRole("status").filter({ hasText: "Waiting for GitHub" })).toBeVisible()
    // Coming back to the tab isn't the signal; the installation is.
    await page.bringToFront()
    await expect(page).toHaveURL(/new=github/)
    await expect(search(page)).toBeVisible({ timeout: 20_000 })
    await expect(page).toHaveURL(/[?&]new=(&|$)/)
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")
  })

  test("More options opens the full form with what was entered so far", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"))
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/worker:2.1")
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/projects\/[^/]+\/new\?/)
    await expect(page.getByRole("textbox", { name: "Image" })).toHaveValue("ghcr.io/acme/worker:2.1")
    // staging already has a worker.
    await expect(page.getByRole("textbox", { name: "Name" })).toHaveValue("worker-2")
  })

  test("the ghost tile mirrors the name and never moves the canvas", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await newButton(page).click()
    await page.waitForTimeout(500)
    const world = page.locator("[data-canvas-world]")
    const before = await world.getAttribute("style")
    await page.goto(canvas("staging", "&new=image"))
    await expect(page.locator("[data-ghost-tile]")).toBeVisible()
    await page.waitForTimeout(500)
    const withGhost = await world.getAttribute("style")
    await panel(page).getByRole("textbox", { name: "Name" }).fill("thumbnailer")
    await expect(page.locator("[data-ghost-tile]")).toContainText("thumbnailer")
    await expect(page.locator("[data-ghost-tile]")).toBeInViewport()
    expect(await world.getAttribute("style")).toBe(withGhost)
    expect(withGhost).toBe(before)
  })
})

test.describe("phones", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true })

  test("a full-screen dialog: rest inert, focus trapped through foldouts, no autofocus, Back closes to the opener", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-phone-list-heading]")).toBeVisible()
    await newButton(page).click()
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await expect(panel(page)).toHaveAttribute("aria-modal", "true")
    await expect(panel(page).getByRole("heading", { level: 2, name: "New resource" })).toBeFocused()
    await expect(search(page)).not.toBeFocused()
    await expect(page.locator("[data-stage]")).toHaveAttribute("inert", "")
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)

    await panel(page).getByRole("option", { name: /larchwood\/docs/ }).click()
    await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    // Tab cycles inside the panel, foldouts included.
    const seen = new Set<string>()
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press("Tab")
      const inside = await page.evaluate(() => Boolean(document.activeElement?.closest("[data-canvas-panel]")))
      expect(inside).toBe(true)
      seen.add(await activeDescription(page))
    }
    expect([...seen].some((item) => item.startsWith("summary|"))).toBe(true)

    // Steps inside replace the entry opening pushed: one Back closes it.
    await page.goBack()
    await expect(panel(page)).toHaveCount(0)
    await expect(newButton(page)).toBeFocused()
  })

  test("More options works on a phone", async ({ page }) => {
    await open(page, canvas("staging", "&new=git"))
    await panel(page).getByRole("textbox", { name: "Repository URL" }).fill("git@git.example.com:acme/api.git")
    await expect(panel(page).getByText("SSH repository: detected once it can be read")).toBeVisible()
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/new\?/)
    await expect(page.getByRole("textbox", { name: "Repository URL" })).toHaveValue("git@git.example.com:acme/api.git")
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  })
})
