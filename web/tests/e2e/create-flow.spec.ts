import { expect, test, type Page } from "@playwright/test"
import { COMPOSE_BAD, COMPOSE_OK, COMPOSE_SHAPES, COMPOSE_SPLIT } from "./support/compose-samples"
import { hydrated, palette } from "./helpers"
import { installSampleApi, sampleData, sampleIds, type CreateOptions } from "./support/sample-api"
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
    // Picked in the list already: one line with its version, the cards only behind Change.
    await expect(panel(page).getByRole("radiogroup", { name: "PostgreSQL version" })).toBeVisible()
    await panel(page).getByRole("button", { name: "Change engine" }).click()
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

  test("choices are grouped by task, say what they’re for, and are found by technical name or example", async ({ page }) => {
    await open(page, canvas("staging", "&new="))
    const group = (name: RegExp) => panel(page).getByRole("group", { name })
    await expect(group(/^Your own code/).getByRole("option").first()).toContainText("larchwood/docs")
    await expect(group(/^Your own code/).getByRole("option").last()).toContainText("Code hosted elsewhere")
    await expect(group(/^Ready-made apps/).getByRole("option")).toHaveText([/One ready-made app.*Docker image/, /Several apps together.*Docker Compose/])
    await expect(group(/^Databases and storage/).getByRole("option").first()).toContainText("A good first choice for most apps")
    await expect(group(/^Databases and storage/).getByRole("option").last()).toContainText("Storage")

    const first = panel(page).getByRole("option").first()
    await search(page).fill("grafana")
    await expect(first).toContainText("One ready-made app")
    await search(page).fill("volume")
    await expect(first).toContainText("Storage")
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/new=volume/)
    await panel(page).getByRole("button", { name: "Create data", exact: true }).click()
    await expect(panel(page).getByRole("tablist", { name: "data sections" }).getByRole("tab")).toHaveText(["Overview", "Settings"])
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
    await expect(panel(page).locator("#add-foot-note")).toContainText("Checking how larchwood/docs@main builds")
    expect(sample.made.creates).toHaveLength(0)
    await expect(panel(page).getByText("No Dockerfile found")).toBeVisible()
    await expect(submit(page)).toBeEnabled()
    // Detection asked for auto; create sends auto too.
    expect((sample.made.detections[0]!.source as { builder: string }).builder).toBe("auto")

    // Another branch: the slow answer for it arrives after the one for main and is dropped.
    const branch = panel(page).getByRole("textbox", { name: "Branch" })
    await branch.fill("slow")
    await expect(submit(page)).toBeDisabled()
    await branch.fill("main")
    await expect(panel(page).getByText("No Dockerfile found")).toBeVisible()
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
    await panel(page).getByRole("alert").getByRole("textbox", { name: "Folder to build from" }).fill("apps/web")
    await expect(panel(page).getByText("No Dockerfile found")).toBeVisible()
    await expect(submit(page)).toBeEnabled()
    await expect(panel(page).locator("summary").filter({ hasText: "Build and start" })).toContainText("Automatic · folder apps/web")
  })

  test("deploy shows each step, then the new resource's Deployments tab with its queued deploy", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"))
    await expect(submit(page)).toBeEnabled()
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("A=1\nB=2")
    await expect(panel(page).locator("summary").filter({ hasText: "Variables" })).toContainText("2 variables")
    await submit(page).click()
    await expect(page).toHaveURL(/resource=docs&tab=deployments&deployment=/)
    await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeFocused()
    await expect(panel(page).getByText("Waiting").first()).toBeVisible()
    await expect(page.locator("[data-node-id]").filter({ hasText: "docs" })).toContainText("Waiting")
    // The row says what the build server built it with: Railpack, as detection chose.
    await expect(panel(page).getByRole("table").first()).toContainText("built with Automatic (Railpack)")
    expect(sample.made.imports).toHaveLength(1)
    expect(sample.made.deploys).toHaveLength(1)
  })

  test("protected: the button reads Request deploy, then the pending request; nobody approves their own", async ({ page }) => {
    await open(page, canvas("production", "&new=github&repo=larchwood%2Fdocs"), { deploy: "request" })
    await expect(submit(page)).toHaveText(/Request deploy/)
    await expect(panel(page).locator("#add-foot-note")).toContainText("waits for approval")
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
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("A=1\nB=2")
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

    // While it can't run, the shortcut isn't announced (and does nothing).
    await expect(submit(page)).not.toHaveAttribute("aria-keyshortcuts", /.+/)
    await page.keyboard.press("Control+Enter")
    expect(sample.made.creates).toHaveLength(0)
    await image.fill("ghcr.io/imgproxy/imgproxy:v3.27.2")
    await expect(submit(page)).toHaveAttribute("aria-keyshortcuts", "Control+Enter Meta+Enter")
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
    await page.goto("/account/preferences")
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
    await expect(palette(page).getByRole("option", { name: /Add PostgreSQL/ })).toContainText("your role can’t add here")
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
    await expect(panel(page).getByRole("radio", { name: "8 (default)" })).toHaveAttribute("aria-checked", "true")
    await expectAccessibleInBothThemes(page)
    await submit(page).click()
    await expect(page).toHaveURL(/resource=redis/)
    expect(sample.made.creates[0]).toMatchObject({ engine: "redis", version: "8", name: "redis", deploy: true })
    await expect(panel(page).getByText("${{ redis.DATABASE_URL }}").first()).toBeVisible()
    await expect(panel(page).getByRole("button", { name: /Copy variable reference/ })).toBeVisible()
    await expect(page.locator("[data-node-id]").filter({ hasText: "redis" })).toContainText("Waiting")
  })

  test("database keeps a typed name and applies the selected version only to its engine", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=database&engine=postgres"))
    const name = panel(page).getByRole("textbox", { name: "Name" })
    await name.fill("ledger")
    await panel(page).getByRole("radio", { name: "16", exact: true }).click()
    await panel(page).getByRole("button", { name: "Change engine" }).click()
    await panel(page).getByRole("radio", { name: /Redis/ }).click()
    await expect(name).toHaveValue("ledger")
    await expect(panel(page).getByRole("radio", { name: "8 (default)" })).toBeChecked()
    await panel(page).getByRole("radio", { name: /PostgreSQL/ }).click()
    await expect(panel(page).getByRole("radio", { name: "16", exact: true })).toBeChecked()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=ledger/)
    expect(sample.made.creates[0]).toMatchObject({ engine: "postgres", version: "16", name: "ledger" })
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
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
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

  test("image: tracking a pinned repository opts into updates on latest", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"))
    const field = panel(page).getByRole("textbox", { name: "Image" })
    await field.fill(`ghcr.io/acme/orbitid@sha256:${"a".repeat(64)}`)
    await panel(page).getByRole("button", { name: "Track :latest automatically" }).click()
    await expect(field).toHaveValue("ghcr.io/acme/orbitid:latest")
    await expect(panel(page).getByRole("checkbox", { name: "Deploy automatically when this tag changes" })).toBeChecked()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=orbitid/)
    expect(sample.made.creates[0]).toMatchObject({ image_updates: { enabled: true }, spec: { source: { type: "image", image: "ghcr.io/acme/orbitid:latest" } } })
  })

  test("image: Settings keeps the source and Automatic updates in sync", async ({ page }) => {
    await installSampleApi(page)
    const path = `/resources/${sampleIds.res.web}`
    const resource = sampleData(Date.now()).resources.find((item) => item.id === sampleIds.res.web)!
    resource.spec.source.image = `ghcr.io/acme/orbitid@sha256:${"a".repeat(64)}`
    let enabled = false
    await page.route(`**/api/v1${path}`, (route) => {
      if (route.request().method() === "PATCH") {
        const body = route.request().postDataJSON()
        resource.spec = body.spec
        resource.updated_at = new Date().toISOString()
        enabled = body.image_updates.enabled
      }
      return route.fulfill({ json: resource })
    })
    await page.route(`**/api/v1${path}/image-updates`, (route) => {
      if (route.request().method() === "PUT") enabled = route.request().postDataJSON().enabled
      return route.fulfill({ json: { enabled, eligible: false, interval_minutes: 15, images: [] } })
    })
    await page.goto(`${path}/settings`)
    await hydrated(page)
    const source = page.getByRole("region", { name: "Source", exact: true })
    const automatic = source.getByRole("checkbox", { name: "Deploy automatically when this tag changes" })
    const updates = page.getByRole("switch", { name: "Deploy new versions of the image automatically" })
    const save = source.getByRole("button", { name: "Save", exact: true })
    await source.getByRole("button", { name: "Track :latest automatically" }).click()
    await save.click()
    await expect(updates).toBeChecked()
    await expect(save).toHaveCount(0)
    expect(resource.spec.source.image).toBe("ghcr.io/acme/orbitid:latest")
    await updates.click()
    await expect(automatic).not.toBeChecked()
    await automatic.click()
    await save.click()
    await expect(updates).toBeChecked()
    await updates.click()
    await expect(automatic).not.toBeChecked()
    // Changing the draft back to the saved value also leaves it following the switch.
    await automatic.click()
    await automatic.click()
    await updates.click()
    await expect(automatic).toBeChecked()
    await expect(save).toHaveCount(0)
  })

  test("image: Settings clears stale draft override, preserves opt-out on source switch, and ignores delayed polls", async ({ page }) => {
    await installSampleApi(page)
    const path = `/resources/${sampleIds.res.web}`
    const resource = sampleData(Date.now()).resources.find((item) => item.id === sampleIds.res.web)!
    resource.spec.source.image = "ghcr.io/acme/orbitid:latest"
    // Compose rejects resource-level ports and replicas != 1; match a valid transition.
    resource.spec.ports = []
    resource.spec.replicas = 1
    let enabled = false
    const patches: Array<Record<string, unknown>> = []
    let holdNextGet = false
    let releaseHeldGet: (() => void) | null = null
    let heldGetSeen: (() => void) | null = null
    const waitHeldGet = new Promise<void>((resolve) => {
      heldGetSeen = resolve
    })
    await page.route(`**/api/v1${path}`, (route) => {
      if (route.request().method() === "PATCH") {
        const body = route.request().postDataJSON() as Record<string, unknown>
        patches.push(body)
        resource.spec = body.spec as typeof resource.spec
        resource.updated_at = new Date().toISOString()
        if (body.image_updates && typeof body.image_updates === "object" && "enabled" in body.image_updates) {
          enabled = Boolean((body.image_updates as { enabled: boolean }).enabled)
        }
      }
      return route.fulfill({ json: resource })
    })
    await page.route(`**/api/v1${path}/image-updates`, async (route) => {
      if (route.request().method() === "PUT") {
        enabled = Boolean((route.request().postDataJSON() as { enabled: boolean }).enabled)
        return route.fulfill({ json: { enabled, eligible: true, interval_minutes: 15, images: [] } })
      }
      const snapshot = enabled
      if (holdNextGet) {
        holdNextGet = false
        heldGetSeen?.()
        await new Promise<void>((resolve) => {
          releaseHeldGet = resolve
        })
        return route.fulfill({ json: { enabled: snapshot, eligible: true, interval_minutes: 15, images: [] } }).catch(() => undefined)
      }
      return route.fulfill({ json: { enabled: snapshot, eligible: true, interval_minutes: 15, images: [] } })
    })
    await page.goto(`${path}/settings`)
    await hydrated(page)
    const source = page.getByRole("region", { name: "Source", exact: true })
    const automatic = source.getByRole("checkbox", { name: "Deploy automatically when this tag changes" })
    const updates = page.getByRole("switch", { name: "Deploy new versions of the image automatically" })
    const save = source.getByRole("button", { name: "Save", exact: true })

    // 1. Unsaved Source opt-in is cleared when Automatic updates turns on, so turning it off again stays clean.
    await automatic.click()
    await expect(save).toBeVisible()
    await updates.click()
    await expect(updates).toBeChecked()
    await expect(save).toHaveCount(0)
    await updates.click()
    await expect(updates).not.toBeChecked()
    await expect(automatic).not.toBeChecked()
    await expect(save).toHaveCount(0)
    await source.getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/orbitid:v2")
    holdNextGet = true
    await save.click()
    await expect(save).toHaveCount(0)
    expect(patches.at(-1)?.image_updates).toBeUndefined()
    await expect(updates).not.toBeChecked()

    // 2. A delayed GET refresh is cancelled when PUT updates the cache and cannot revert the switch.
    await waitHeldGet
    const cancelled = page.waitForEvent("requestfailed", (request) => request.url().endsWith(`${path}/image-updates`) && request.method() === "GET")
    try {
      await updates.click()
      await cancelled
      await expect(updates).toBeChecked()
      await expect(automatic).toBeChecked()
    } finally {
      releaseHeldGet?.()
    }

    // 3. Unchecking auto-deploy then switching Source away from Image to Compose preserves { enabled: false }.
    await automatic.click()
    await source.getByRole("radio", { name: "Compose file" }).click()
    await source.getByRole("textbox", { name: "compose.yaml" }).fill("services:\n  web:\n    image: nginx:latest\n")
    await save.click()
    await expect(save).toHaveCount(0)
    expect(patches.at(-1)).toMatchObject({ image_updates: { enabled: false }, spec: { source: { type: "compose" } } })
  })

  test("image: Settings blocks pinning until watch state loads and recovers on retry", async ({ page }) => {
    await installSampleApi(page)
    const path = `/resources/${sampleIds.res.web}`
    const resource = sampleData(Date.now()).resources.find((item) => item.id === sampleIds.res.web)!
    resource.spec.source.image = "ghcr.io/acme/orbitid:latest"
    const patches: Array<Record<string, unknown>> = []
    let failFirstGet = true
    let enabled = true
    await page.route(`**/api/v1${path}`, (route) => {
      if (route.request().method() === "PATCH") {
        const body = route.request().postDataJSON() as Record<string, unknown>
        patches.push(body)
        resource.spec = body.spec as typeof resource.spec
        resource.updated_at = new Date().toISOString()
        if (body.image_updates && typeof body.image_updates === "object" && "enabled" in body.image_updates) {
          enabled = Boolean((body.image_updates as { enabled: boolean }).enabled)
        }
      }
      return route.fulfill({ json: resource })
    })
    await page.route(`**/api/v1${path}/image-updates`, (route) => {
      if (failFirstGet && route.request().method() === "GET") {
        failFirstGet = false
        return route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "Server Error", status: 500, detail: "Temporary error." }) })
      }
      return route.fulfill({ json: { enabled, eligible: true, interval_minutes: 15, images: [] } })
    })
    await page.goto(`${path}/settings`)
    await hydrated(page)
    const source = page.getByRole("region", { name: "Source", exact: true })
    const save = source.getByRole("button", { name: "Save", exact: true })
    await source.getByRole("textbox", { name: "Image" }).fill(`ghcr.io/acme/orbitid@sha256:${"a".repeat(64)}`)
    await expect(save).toBeDisabled()
    await expect(source.getByText("Couldn’t load automatic update settings before pinning this image.")).toBeVisible()
    await source.getByRole("button", { name: "Retry" }).click()
    await expect(save).toBeEnabled()
    await save.click()
    await expect(save).toHaveCount(0)
    expect(patches.at(-1)).toMatchObject({ image_updates: { enabled: false } })
  })

  test("GitHub not connected: the app is made in a new tab and the panel moves on only when the API reports it", async ({ page, context }) => {
    await context.route("https://github.example/**", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<title>GitHub</title>" }))
    const sample = await open(page, canvas("staging", "&new=github"), { github: "none", installAfterPolls: 4 })
    await expect(panel(page).getByRole("heading", { name: "Connect GitHub first" })).toBeVisible()
    await expectAccessibleInBothThemes(page)
    const popup = page.waitForEvent("popup")
    await panel(page).getByRole("button", { name: /Create GitHub App/ }).click()
    await (await popup).close()
    // The manifest flow really started before anything reports an installation.
    await expect.poll(() => sample.made.manifests).toBe(1)
    await expect(panel(page).getByRole("status").filter({ hasText: "Waiting for GitHub" })).toBeVisible()
    // Coming back to the tab isn't the signal; the installation is.
    await page.bringToFront()
    await expect(page).toHaveURL(/new=github/)
    // Installed: the repository picker, in the same place.
    await expect(search(page)).toBeVisible({ timeout: 20_000 })
    await expect(page).toHaveURL(/new=github(&|$)/)
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")
  })

  test("GitHub not connected and no public address: the error says where an instance admin sets it, not a config key", async ({ page, context }) => {
    await context.route("https://github.example/**", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<title>GitHub</title>" }))
    await open(page, canvas("staging", "&new=github"), { github: "none" })
    await page.route("**/api/v1/orgs/*/github/apps/manifest", (route) =>
      route.fulfill({ status: 409, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "Conflict", status: 409, detail: "Kubeify has no public URL yet." }) }),
    )
    await panel(page).getByRole("button", { name: /Create GitHub App/ }).click()
    const alert = panel(page).getByRole("alert")
    await expect(alert).toContainText("GitHub has to reach Kubeify over HTTPS.")
    await expect(alert.getByRole("link", { name: "Settings → Kubeify → Addresses" })).toHaveAttribute("href", "/settings/instance/domains")
    await expect(alert).not.toContainText("public_base_url")
  })

  test("More options opens the full form with what was entered so far", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"))
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/worker:2.1")
    await panel(page).getByRole("checkbox", { name: "Deploy automatically when this tag changes" }).click()
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/projects\/[^/]+\/new\?/)
    await expect(page.getByRole("textbox", { name: "Image" })).toHaveValue("ghcr.io/acme/worker:2.1")
    await expect(page.getByRole("checkbox", { name: "Deploy automatically when this tag changes" })).toBeChecked()
    // staging already has a worker.
    await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveValue("worker-2")
    await page.getByRole("button", { name: "Create background service" }).click()
    await expect.poll(() => sample.made.creates[0]).toMatchObject({ image_updates: { enabled: true }, spec: { source: { type: "image", image: "ghcr.io/acme/worker:2.1" } } })
  })

  test("the ghost tile mirrors the name and never moves the canvas", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await newButton(page).click()
    const world = page.locator("[data-canvas-world]")
    // Settled: the canvas refit beside the panel (its transform stays put across a few reads).
    await page.waitForTimeout(800)
    let before = ""
    await expect
      .poll(async () => {
        const now = (await world.getAttribute("style")) ?? ""
        const same = now === before
        before = now
        return same
      }, { intervals: [400, 400, 400] })
      .toBe(true)
    await panel(page).getByRole("option", { name: /Docker image/ }).click()
    await expect(page.locator("[data-ghost-tile]")).toBeVisible()
    await page.waitForTimeout(400)
    expect(await world.getAttribute("style")).toBe(before)
    await panel(page).getByRole("textbox", { name: "Name" }).fill("thumbnailer")
    await expect(page.locator("[data-ghost-tile]")).toContainText("thumbnailer")
    await expect(page.locator("[data-ghost-tile]")).toBeInViewport()
    await page.waitForTimeout(400)
    expect(await world.getAttribute("style")).toBe(before)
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
    await expect(panel(page).getByText("No Dockerfile found")).toBeVisible()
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

    // Going from the list into a step pushes: Back returns to the list, once more closes it.
    await page.goBack()
    await expect(page).toHaveURL(/new=(&|$)/)
    await expect(panel(page)).toHaveCount(1)
    await page.goBack()
    await expect(panel(page)).toHaveCount(0)
    await expect(newButton(page)).toBeFocused()
  })

  test("More options works on a phone", async ({ page }) => {
    await open(page, canvas("staging", "&new=git"))
    await panel(page).getByRole("textbox", { name: "Repository URL" }).fill("git@git.example.com:acme/api.git")
    await expect(panel(page).getByText("Build details appear once Kubeify can read the repository")).toBeVisible()
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/new\?/)
    await expect(page.getByRole("textbox", { name: "Repository URL" })).toHaveValue("git@git.example.com:acme/api.git")
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  })
})

test.describe("council fixes", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("after a reload, Resume names the variables that weren't set and asks for them again or deploys without them", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), { failVariablesOnce: true })
    await expect(submit(page)).toBeEnabled()
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("API_KEY=one\nREGION=ams")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: set 2 variables/)
    await page.reload()
    await hydrated(page)
    await page.locator("[data-node-id]").filter({ hasText: "docs" }).click()
    const strip = panel(page).locator("[data-resume]")
    await expect(strip).toContainText("2 variables weren’t set: API_KEY, REGION")
    await expect(strip).toContainText("weren’t kept after the page reloaded")
    // Nothing is sent from memory: the values must be pasted again, or skipped explicitly.
    await expect(strip.getByRole("button", { name: /Set them and deploy/ })).toBeDisabled()
    await strip.getByRole("textbox").fill("API_KEY=two\nREGION=fra")
    await strip.getByRole("button", { name: /Set 2 variables and deploy #1/ }).click()
    await expect(page).toHaveURL(/tab=deployments&deployment=/)
    expect((sample.made.imports.at(-1) as { dotenv: string }).dotenv).toBe("API_KEY=two\nREGION=fra")
  })

  test("a refused .env keeps the editor open; Resume waits for a change and never resends it", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"), { refuseVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    const editor = panel(page).getByRole("textbox", { name: "One per line, as NAME=value" })
    await editor.fill("A=1\nB=2")
    await submit(page).click()
    await expect(panel(page).getByRole("alert")).toContainText("Line 2 isn’t NAME=value.")
    await expect(editor).toBeEditable()
    await expect(panel(page).getByRole("textbox", { name: "Image" })).toBeDisabled()
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Correct the variables to resume.")
    await editor.fill("A=1\nB=3")
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=nginx/)
    expect(sample.made.imports.map((item) => (item as { dotenv: string }).dotenv)).toEqual(["A=1\nB=2", "A=1\nB=3"])
  })

  test("More options carries deploy-on-push, the server and a pasted compose file (by its own key, kept across a reload)", async ({ page }) => {
    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"))
    await panel(page).getByRole("switch", { name: /Deploy on every push/ }).click()
    await panel(page).locator("summary").filter({ hasText: "Server" }).click()
    await panel(page).getByRole("combobox", { name: "Runs on" }).click()
    await page.getByRole("option", { name: "ams-2" }).click()
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("A=1")
    await expect(panel(page).getByText("Pasted variables don’t carry over. Add them under Settings → Variables after creating.")).toBeVisible()
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/new\?/)
    await expect(page.getByRole("switch", { name: "Deploy on every push" })).not.toBeChecked()
    await expect(page.getByRole("combobox", { name: "Server" })).toContainText("ams-2")

    await page.goto(canvas("staging", "&new=compose"))
    await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_OK)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await panel(page).getByRole("link", { name: "More options" }).click()
    await expect(page).toHaveURL(/\/new\?.*prefill=[\w-]+/)
    expect(page.url()).not.toContain("umami")
    await expect(page.getByLabel("compose.yaml")).toHaveValue(COMPOSE_OK)
    await page.reload()
    await hydrated(page)
    await expect(page.getByLabel("compose.yaml")).toHaveValue(COMPOSE_OK)
  })

  test("detection: main → dev → main keeps Deploy off until the new answer; the picked server is sent as a hint", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), { detectMs: 1200 })
    await expect(submit(page)).toBeEnabled({ timeout: 10_000 })
    const branch = panel(page).getByRole("textbox", { name: "Branch" })
    await branch.fill("dev")
    await branch.fill("main")
    await expect(submit(page)).toBeDisabled()
    await page.waitForTimeout(400)
    await expect(submit(page)).toBeDisabled()
    await expect(submit(page)).toBeEnabled({ timeout: 10_000 })
    await panel(page).locator("summary").filter({ hasText: "Server" }).click()
    await panel(page).getByRole("combobox", { name: "Runs on" }).click()
    await page.getByRole("option", { name: "ams-2" }).click()
    await expect(submit(page)).toBeEnabled({ timeout: 10_000 })
    expect(sample.made.detections.at(-1)).toMatchObject({ app_server_id: sampleIds.servers.ams2 })
  })

  test("a create that finishes after the panel was closed doesn't move the view; a toast links to it", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"), { createMs: 1500 })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await submit(page).click()
    await panel(page).getByRole("button", { name: "Close" }).click()
    await expect(panel(page)).toHaveCount(0)
    const toast = page.getByRole("region", { name: "Status messages" })
    await expect(toast).toContainText("nginx created, deploy #1 waiting to start", { timeout: 10_000 })
    await expect(page).not.toHaveURL(/resource=/)
    await toast.getByRole("link", { name: "Open nginx" }).click()
    await expect(page).toHaveURL(/resource=nginx&tab=deployments/)
  })

  test("field errors from create show at their fields and by path in the footer", async ({ page }) => {
    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), {
      createFieldErrors: [
        { field: "/spec/source/context", message: "The root directory can’t leave the repository." },
        { field: "/spec/timeout", message: "Unknown field." },
      ],
    })
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    const errors = panel(page).getByRole("list", { name: "Fields the server refused" })
    await expect(errors).toContainText("Folder to build from: The root directory can’t leave the repository.")
    await expect(errors).toContainText("Timeout: Unknown field.")
    await expect(panel(page).getByText("Some fields need a look.")).toHaveCount(0)
    await panel(page).locator("summary").filter({ hasText: "Build and start" }).click()
    await expect(panel(page).getByText("The root directory can’t leave the repository.").first()).toBeVisible()
  })

  test("an empty environment shows the ghost tile; its notice steps aside while the panel is open", async ({ page }) => {
    await open(page, canvas("preview-482", "&new=image"), { emptyPreview: true })
    await expect(page.getByRole("heading", { name: /Nothing in preview-482 yet/ })).toHaveCount(0)
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/thumbs:1.0")
    await expect(page.locator("[data-ghost-tile]")).toContainText("thumbs")
    await expect(page.locator("[data-ghost-tile]")).toBeInViewport()
  })

  test("?new=github picks a repository; the palette lands there; an installation listing none says how to grant access", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-node-id]").first()).toBeVisible()
    await page.keyboard.press("Control+k")
    await page.keyboard.type("deploy a repository")
    await palette(page).getByRole("option", { name: /Deploy a repository/ }).click()
    await expect(page).toHaveURL(/new=github(&|$)/)
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")
    await expect(panel(page).getByRole("option", { name: /Docker image/ })).toHaveCount(0)
    await panel(page).getByRole("option", { name: /larchwood\/search/ }).click()
    await expect(page).toHaveURL(/new=github&repo=larchwood%2Fsearch/)

    const sample = await open(page, canvas("staging", "&new=github"), { noRepos: true })
    await expect(panel(page).getByText("Asking GitHub which repositories the app can see")).toBeVisible()
    await expect.poll(() => sample.made.syncs).toBeGreaterThan(0)
    await expect(panel(page).getByText("No repositories are visible to Kubeify’s GitHub App")).toBeVisible({ timeout: 20_000 })
    await expect(panel(page).getByRole("link", { name: /Choose repositories on GitHub/ })).toBeVisible()
  })

  test("SSH: create opens Settings on Repository access with Generate deploy key focused", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=git"))
    await panel(page).getByRole("textbox", { name: "Repository URL" }).fill("git@git.example.com:acme/billing.git")
    await expect(panel(page).getByText("Generate the deploy key there").first()).toBeVisible()
    await expect(submit(page)).toHaveText(/Create billing/)
    await submit(page).click()
    await expect(page).toHaveURL(/resource=billing&tab=settings/)
    await expect(panel(page).getByRole("button", { name: "Generate deploy key" })).toBeFocused()
    expect(sample.made.deploys).toHaveLength(0)
    expect(sample.made.detections).toHaveLength(0)
  })

  test("compose: one bare use makes a variable required; one used in image is imported plain, one only in environment as a secret", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=compose"))
    const editor = panel(page).getByRole("textbox", { name: "compose.yaml" })
    await editor.fill(`services:\n  web:\n    image: nginx:\${TAG:-latest}\n    environment:\n      TAG: \${TAG}\n`)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await expect(panel(page).getByLabel("TAG")).toHaveAttribute("placeholder", "required")
    await expect(submit(page)).toBeDisabled()

    await editor.fill(COMPOSE_SPLIT)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await expect(panel(page).getByText("Stored as a plain variable, because the file uses it outside a service’s environment section.")).toBeVisible()
    await expect(panel(page).getByText("Stored as a secret.")).toBeVisible()
    await panel(page).getByLabel("TAG").fill("1.27")
    await panel(page).getByLabel("PW").fill("s3cret")
    await submit(page).click()
    await expect(page).toHaveURL(/resource=stack/)
    const imports = sample.made.imports as { dotenv: string; secret: boolean }[]
    expect(imports.map((item) => [item.dotenv, item.secret])).toEqual([
      ['PW="s3cret"', true],
      ['TAG="1.27"', false],
    ])
  })

  test("compose from a repository: checked when the deploy starts; any relative path the server accepts", async ({ page }) => {
    await open(page, canvas("staging", "&new=compose"))
    await panel(page).getByRole("radio", { name: "From a repository" }).click()
    await expect(panel(page).getByText("Checked when the deploy starts")).toBeVisible()
    await panel(page).getByRole("combobox", { name: "Repository" }).click()
    await page.getByRole("option", { name: "larchwood/infra" }).click()
    const path = panel(page).getByRole("textbox", { name: "Path in the repository" })
    await path.fill("../compose.yaml")
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("A relative path inside the repository")
    // No suffix needed, like the server's check.
    await path.fill("deploy/stack")
    await expect(submit(page)).toBeEnabled()
  })

  test("GitHub failures say so with Try again: the list, ?new=github and a repository URL", async ({ page }) => {
    await open(page, canvas("staging", "&new="), { installationsErrorOnce: true })
    const error = panel(page).getByText("Couldn’t load the GitHub repositories")
    await expect(error).toBeVisible()
    await expect(panel(page).getByRole("option", { name: /Connect GitHub/ })).toHaveCount(0)
    await panel(page).getByRole("button", { name: "Try again" }).click()
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")
    await expect(error).toHaveCount(0)

    await open(page, canvas("staging", "&new=github"), { installationsErrorOnce: true })
    await expect(panel(page).getByText("Couldn’t load the GitHub repositories")).toBeVisible()
    await expect(panel(page).getByRole("status", { name: /Loading/ })).toHaveCount(0)
    await panel(page).getByRole("button", { name: "Try again" }).click()
    await expect(panel(page).getByRole("option").first()).toContainText("larchwood/docs")

    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), { reposErrorOnce: true })
    await expect(panel(page).getByText("Couldn’t load the GitHub repositories")).toBeVisible()
    await expect(panel(page).getByText(/isn’t in the GitHub installations/)).toHaveCount(0)
    await panel(page).getByRole("button", { name: "Try again" }).click()
    await expect(panel(page).getByText("No Dockerfile found")).toBeVisible()
  })

  test("More options: one handoff by its own key, carried by the keyboard too, dropped when the form is left", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"))
    await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/acme/worker:2.1")
    await panel(page).getByRole("link", { name: "More options" }).focus()
    await page.keyboard.press("Enter")
    await expect(page).toHaveURL(/\/new\?environment=staging&prefill=[\w-]+$/)
    await expect(page.getByRole("textbox", { name: "Image" })).toHaveValue("ghcr.io/acme/worker:2.1")
    const keys = () => page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("kubeify-new-resource-prefill:")))
    expect(await keys()).toHaveLength(1)
    await page.goBack()
    await expect(page).toHaveURL(/\/projects\/[^/]+\?environment=staging/)
    await expect.poll(keys).toHaveLength(0)
  })

  test("Resume after a reload keeps each variable's secret flag", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=compose"), { failVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_SPLIT)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await panel(page).getByLabel("TAG").fill("1.27")
    await panel(page).getByLabel("PW").fill("s3cret")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: set 2 variables/)
    await page.reload()
    await hydrated(page)
    await page.locator("[data-node-id]").filter({ hasText: "stack" }).click()
    const strip = panel(page).locator("[data-resume]")
    await expect(strip).toContainText("PW, TAG")
    await strip.getByRole("textbox").fill("PW=again\nTAG=1.28")
    await strip.getByRole("button", { name: /Set 2 variables and deploy #1/ }).click()
    await expect(page).toHaveURL(/tab=deployments&deployment=/)
    const imports = (sample.made.imports as { dotenv: string; secret: boolean }[]).slice(-2)
    expect(imports.map((item) => [item.dotenv, item.secret])).toEqual([
      ["PW=again", true],
      ["TAG=1.28", false],
    ])
  })

  test("Resume checks required values like Deploy does", async ({ page }) => {
    await open(page, canvas("staging", "&new=compose"), { refuseVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_SPLIT)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await panel(page).getByLabel("TAG").fill("1.27")
    await panel(page).getByLabel("PW").fill("s3cret")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: set 2 variables/)
    await panel(page).getByLabel("PW").fill("")
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("Set PW to resume.")
    await panel(page).getByLabel("PW").fill("changed")
    await expect(submit(page)).toBeEnabled()
  })

  test("only content refusals hold Resume: a rate limit keeps it on with the same text and says so", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"), { rateLimitVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("A=1")
    await submit(page).click()
    await expect(panel(page).getByRole("alert")).toContainText("Too many requests right now")
    await expect(panel(page).getByRole("textbox", { name: "One per line, as NAME=value" })).toBeDisabled()
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=nginx/)
    expect(sample.made.imports.map((item) => (item as { dotenv: string }).dotenv)).toEqual(["A=1", "A=1"])
  })

  test("without provider:manage the picker doesn't sync or wait; it says who can", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=github"), { noRepos: true, noProviderManage: true })
    await expect(panel(page).getByText("No repositories are visible to Kubeify’s GitHub App")).toBeVisible()
    await expect(panel(page).getByText(/Ask an organization owner or admin to give it access/)).toBeVisible()
    await expect(panel(page).getByText("Asking GitHub which repositories the app can see")).toHaveCount(0)
    await expect(panel(page).getByRole("button", { name: "Ask GitHub again" })).toHaveCount(0)
    await expect(panel(page).getByRole("link", { name: /Choose repositories on GitHub/ })).toHaveCount(0)
    expect(sample.made.syncs).toBe(0)
  })

  test("a role that can't add opening a step by URL runs no detection", async ({ page }) => {
    const sample = await open(page, canvas("production", "&new=github&repo=larchwood%2Fdocs"), { deployerInProduction: true })
    await expect(panel(page).getByText("You can’t add resources to production").first()).toBeVisible()
    await page.waitForTimeout(1500)
    expect(sample.made.detections).toHaveLength(0)
    await expect(panel(page).getByText("Couldn’t check how it builds")).toHaveCount(0)
  })

  test("nits: no shortcut hint while the action can't run; the engine is in the URL", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"))
    await expect(submit(page)).toBeDisabled()
    await expect(submit(page).locator("kbd")).toHaveCount(0)
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await expect(submit(page).locator("kbd")).toHaveCount(1)
    await page.goto(canvas("staging", "&new=database"))
    await expect(page).toHaveURL(/new=database&engine=postgres/)
  })
})

test.describe("council fixes on phones", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true })

  test("changing the environment inside the form replaces history: Back returns to the list, then closes", async ({ page }) => {
    await open(page, canvas())
    await expect(page.locator("[data-phone-list-heading]")).toBeVisible()
    await newButton(page).click()
    await panel(page).getByRole("option", { name: /Docker image/ }).click()
    await panel(page).getByRole("combobox", { name: "Environment" }).click()
    await page.getByRole("option", { name: "preview-482" }).click()
    await expect(page).toHaveURL(/environment=preview-482.*new=image/)
    await page.goBack()
    await expect(page).toHaveURL(/environment=staging.*new=(&|$)/)
    await page.goBack()
    await expect(panel(page)).toHaveCount(0)
    await expect(page).toHaveURL(/environment=staging$/)
  })

  test("closing from an empty environment returns focus to its New resource", async ({ page }) => {
    await open(page, canvas("preview-482"), { emptyPreview: true })
    const cta = page.getByRole("region", { name: /Nothing in preview-482 yet/ }).getByRole("button", { name: "New resource" })
    await cta.click()
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await panel(page).getByRole("button", { name: "Close" }).click()
    await expect(panel(page)).toHaveCount(0)
    await expect(cta).toBeFocused()
  })
})

test.describe("fourth council round", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("compose variables are secrets unless a use is certainly outside environment, in every environment shape", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=compose"))
    await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_SHAPES)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    for (const name of ["DB_PASSWORD", "CACHE_PW", "PW", "WORKER_PW"]) {
      await expect(panel(page).getByLabel(name, { exact: true })).toHaveAccessibleDescription(/Stored as a secret\./)
    }
    await expect(panel(page).getByLabel("TAG", { exact: true })).toHaveAccessibleDescription(/Stored as a plain variable, because the file uses it outside a service’s environment section\./)
    for (const name of ["DB_PASSWORD", "CACHE_PW", "TAG", "PW", "WORKER_PW"]) await panel(page).getByLabel(name, { exact: true }).fill(`v-${name}`)
    await submit(page).click()
    await expect(page).toHaveURL(/resource=stack/)
    const names = (dotenv: string) => dotenv.split("\n").map((line) => line.split("=")[0]).sort()
    const imports = sample.made.imports as { dotenv: string; secret: boolean }[]
    expect(imports.map((item) => [names(item.dotenv), item.secret])).toEqual([
      [["CACHE_PW", "DB_PASSWORD", "PW", "WORKER_PW"], true],
      [["TAG"], false],
    ])
  })

  test("a 409 on import is retried: Resume stays on with the same text", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"), { conflictVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await panel(page).locator("summary").filter({ hasText: "Variables" }).click()
    await panel(page).getByRole("textbox", { name: "One per line, as NAME=value" }).fill("A=1")
    await submit(page).click()
    await expect(panel(page).getByRole("alert")).toContainText("same name was being saved at the same moment")
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=nginx/)
    expect(sample.made.imports.map((item) => (item as { dotenv: string }).dotenv)).toEqual(["A=1", "A=1"])
  })

  test("the repository path refuses C1 control characters like the server", async ({ page }) => {
    await open(page, canvas("staging", "&new=compose"))
    await panel(page).getByRole("radio", { name: "From a repository" }).click()
    await panel(page).getByRole("combobox", { name: "Repository" }).click()
    await page.getByRole("option", { name: "larchwood/infra" }).click()
    await panel(page).getByRole("textbox", { name: "Path in the repository" }).fill("deploy/\u0085stack.yaml")
    await expect(submit(page)).toBeDisabled()
    await expect(panel(page).locator("#add-foot-note")).toContainText("A relative path inside the repository")
  })

  test("pressing More options drops handoffs older than an hour", async ({ page }) => {
    await open(page, canvas("staging", "&new=image"))
    await page.evaluate(() => {
      sessionStorage.setItem("kubeify-new-resource-prefill:old", JSON.stringify({ name: "old", __at: Date.now() - 2 * 3600_000 }))
      sessionStorage.setItem("kubeify-new-resource-prefill:unstamped", JSON.stringify({ name: "x" }))
      sessionStorage.setItem("kubeify-new-resource-prefill:recent", JSON.stringify({ name: "recent", __at: Date.now() - 60_000 }))
    })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await panel(page).getByRole("link", { name: "More options" }).dispatchEvent("pointerdown")
    const keys = await page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("kubeify-new-resource-prefill:")).sort())
    expect(keys).toHaveLength(2)
    expect(keys).toContain("kubeify-new-resource-prefill:recent")
    expect(keys.some((key) => key.endsWith(":old") || key.endsWith(":unstamped"))).toBe(false)
  })

  test("the list's permission notice keeps its spacing", async ({ page }) => {
    await open(page, canvas("production", "&new="), { deployerInProduction: true })
    const box = panel(page).getByText("You can’t add resources to production").locator("xpath=ancestor::div[contains(@class, '_denied')][1]")
    const margins = await box.evaluate((el) => {
      const style = getComputedStyle(el)
      return { top: style.marginTop, bottom: style.marginBottom }
    })
    expect(margins.top).toBe("0px")
    expect(Number.parseFloat(margins.bottom)).toBeGreaterThan(0)
  })
})

test.describe("merged backend contract", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("detection warnings show as a quiet note; Deploy stays available", async ({ page }) => {
    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fsearch"))
    await expect(panel(page).getByText("Built as the Dockerfile says")).toBeVisible()
    await panel(page).locator("summary").filter({ hasText: "Build and start" }).click()
    await panel(page).getByRole("textbox", { name: "Build command" }).fill("make all")
    const notes = panel(page).getByRole("list", { name: "Notes from detection" })
    await expect(notes).toContainText("The build and start commands are ignored")
    await expect(submit(page)).toBeEnabled()
  })

  test("a Dockerfile build's row says Dockerfile", async ({ page }) => {
    await open(page, canvas("staging", "&new=github&repo=larchwood%2Fsearch"))
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=search&tab=deployments/)
    await expect(panel(page).getByRole("table").first()).toContainText("built with Dockerfile")
  })
})

test.describe("final council round", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("a 409 at create says the name is taken; renaming creates it, no Resume", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=image"), { createConflictOnce: true })
    await panel(page).getByRole("textbox", { name: "Image" }).fill("nginx:1.27")
    await submit(page).click()
    await expect(panel(page).getByText("That name is taken in staging. Choose another.").first()).toBeVisible()
    await expect(panel(page).getByText(/same name was being saved/)).toHaveCount(0)
    await expect(submit(page)).toHaveText(/^Deploy/)
    await panel(page).getByRole("textbox", { name: "Name" }).fill("nginx-edge")
    await expect(submit(page)).toBeEnabled()
    await submit(page).click()
    await expect(page).toHaveURL(/resource=nginx-edge/)
    expect(sample.made.creates).toHaveLength(2)
  })

  test("Resume on a compose stack stores a name it didn't know as a secret", async ({ page }) => {
    const sample = await open(page, canvas("staging", "&new=compose"), { failVariablesOnce: true })
    await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_SPLIT)
    await expect(panel(page).getByText("The file is valid", { exact: true })).toBeVisible()
    await panel(page).getByLabel("TAG").fill("1.27")
    await panel(page).getByLabel("PW").fill("s3cret")
    await submit(page).click()
    await expect(submit(page)).toHaveText(/Resume: set 2 variables/)
    await page.reload()
    await hydrated(page)
    await page.locator("[data-node-id]").filter({ hasText: "stack" }).click()
    const strip = panel(page).locator("[data-resume]")
    await strip.getByRole("textbox").fill("PW=a\nTAG=b\nNEW_TOKEN=c")
    await strip.getByRole("button", { name: /Set 3 variables and deploy #1/ }).click()
    await expect(page).toHaveURL(/tab=deployments&deployment=/)
    const imports = (sample.made.imports as { dotenv: string; secret: boolean }[]).slice(-2)
    expect(imports.map((item) => [item.dotenv, item.secret])).toEqual([
      ["PW=a\nNEW_TOKEN=c", true],
      ["TAG=b", false],
    ])
  })
})

