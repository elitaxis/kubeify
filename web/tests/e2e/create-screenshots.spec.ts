import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test, type Page } from "@playwright/test"
import { hydrated, palette } from "./helpers"
import { COMPOSE_BAD, COMPOSE_OK } from "./support/compose-samples"
import { installSampleApi, sampleIds, type CreateOptions } from "./support/sample-api"

// The add-a-resource flow in the running app with the sample larchwood API, into docs/screenshots/railway/create/
// under the prototype's names: dark and light at 1440×900, plus 02, 04 and 06 at 390 in dark.
const dir = `${path.resolve(__dirname, "../../../docs/screenshots/railway/create")}/`
mkdirSync(dir, { recursive: true })

const canvas = (environment = "staging", query = "") => `/projects/${sampleIds.project}?environment=${environment}${query}`
const panel = (page: Page) => page.locator("[data-canvas-panel]")

async function open(page: Page, url: string, create: CreateOptions = {}) {
  const sample = await installSampleApi(page, { create })
  await page.goto(url)
  await hydrated(page)
  return sample
}

async function ready(page: Page, blur = true) {
  await page.evaluate(() => document.fonts.ready)
  await page.waitForTimeout(600)
  if (blur) await page.evaluate(() => (document.activeElement instanceof HTMLElement && !document.activeElement.closest("[role=dialog]") ? document.activeElement.blur() : undefined))
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: `${dir}${name}.png`, animations: "disabled" })
}

for (const theme of ["dark", "light"] as const) {
  test.describe(`${theme} at 1440`, () => {
    test.use({ viewport: { width: 1440, height: 900 }, colorScheme: theme })

    test("entry, list, search and the repository paths", async ({ page }) => {
      await open(page, canvas())
      await expect(page.locator("[data-node-id]").first()).toBeVisible()
      await page.keyboard.press("Control+k")
      await page.keyboard.type("new")
      await expect(palette(page).getByRole("option").first()).toBeVisible()
      await ready(page, false)
      await shot(page, `01-entry-${theme}`)
      // The first Escape clears the palette's search, the second closes it.
      await page.keyboard.press("Escape")
      await page.keyboard.press("Escape")
      await expect(palette(page)).toBeHidden()

      await page.keyboard.press("n")
      await expect(panel(page).getByRole("combobox", { name: /Search repositories/ })).toBeFocused()
      await ready(page, false)
      await shot(page, `02-picker-${theme}`)

      await page.keyboard.type("doc")
      await ready(page, false)
      await shot(page, `03-repo-search-${theme}`)

      await page.keyboard.press("Enter")
      await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
      await ready(page)
      await shot(page, `04-detected-railpack-${theme}`)

      await page.goto(canvas("staging", "&new=github&repo=larchwood%2Fsearch"))
      await expect(panel(page).getByText("Built as written")).toBeVisible()
      await ready(page)
      await shot(page, `05-detected-dockerfile-${theme}`)

      await page.goto(canvas("staging", "&new=github&repo=larchwood%2Fplatform"))
      await expect(panel(page).getByText("Nothing to build at the repository root.").first()).toBeVisible()
      await ready(page)
      await shot(page, `12-nothing-to-build-${theme}`)
    })

    test("deploying, the database, compose and image", async ({ page }) => {
      await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"))
      await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
      await panel(page).getByRole("button", { name: /^Deploy/ }).click()
      await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeVisible()
      await expect(panel(page).getByText("Queued").first()).toBeVisible()
      await ready(page)
      await shot(page, `06-deploying-${theme}`)

      await page.goto(canvas("staging", "&new=database&engine=redis"))
      // Picked in the list, so the step names the engine (with its versions) instead of asking again.
      await expect(panel(page).getByRole("radiogroup", { name: "Redis version" })).toBeVisible()
      await ready(page)
      await shot(page, `07-database-${theme}`)
      await panel(page).getByRole("button", { name: "Create redis" }).click()
      await expect(panel(page).getByRole("heading", { level: 2, name: "redis" })).toBeVisible()
      await expect(panel(page).getByText("${{ redis.DATABASE_URL }}").first()).toBeVisible()
      await ready(page)
      await shot(page, `08-database-ready-${theme}`)

      await page.goto(canvas("staging", "&new=compose"))
      await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_OK)
      await expect(panel(page).getByText("Valid", { exact: true })).toBeVisible()
      await panel(page).getByLabel("UMAMI_APP_SECRET").fill("correct horse battery staple")
      await ready(page)
      await shot(page, `09-compose-${theme}`)
      await panel(page).getByRole("textbox", { name: "compose.yaml" }).fill(COMPOSE_BAD)
      await expect(panel(page).getByText("2 problems").first()).toBeVisible()
      await ready(page)
      await shot(page, `10-compose-errors-${theme}`)

      await page.goto(canvas("staging", "&new=image"))
      await panel(page).getByRole("textbox", { name: "Image" }).fill("ghcr.io/imgproxy/imgproxy:v3.27.2")
      await ready(page, false)
      await shot(page, `11-image-${theme}`)
    })

    test("GitHub not connected, an empty environment, no permission, protected, resume", async ({ page }) => {
      await open(page, canvas("staging", "&new=github"), { github: "none", emptyPreview: true })
      await expect(panel(page).getByRole("heading", { name: "Connect GitHub first" })).toBeVisible()
      await ready(page)
      await shot(page, `13-github-connect-${theme}`)

      await page.goto(canvas("preview-482"))
      await expect(page.getByRole("heading", { name: /Nothing in preview-482 yet/ })).toBeVisible()
      await ready(page)
      await shot(page, `14-empty-environment-${theme}`)
    })

    test("no permission in production", async ({ page }) => {
      await open(page, canvas("production", "&new="), { deployerInProduction: true })
      await expect(panel(page).getByText("You can’t add resources to production")).toBeVisible()
      await ready(page)
      await shot(page, `15-no-permission-${theme}`)
    })

    test("protected: Request deploy, then the pending request", async ({ page }) => {
      await open(page, canvas("production", "&new=github&repo=larchwood%2Fdocs"), { deploy: "request" })
      const button = panel(page).getByRole("button", { name: /^Request deploy/ })
      await expect(button).toBeEnabled()
      await button.click()
      await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeVisible()
      await expect(panel(page).getByRole("region", { name: /Waiting for approval/ })).toBeVisible()
      await ready(page)
      await shot(page, `16-protected-${theme}`)
    })

    test("resume after a failed step", async ({ page }) => {
      await open(page, canvas("staging", "&new=github&repo=larchwood%2Fdocs"), { failVariablesOnce: true })
      await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
      await panel(page).getByText("Variables").click()
      await panel(page).getByRole("textbox", { name: "KEY=value, one per line" }).fill("NEXT_PUBLIC_SITE_URL=https://docs.staging.larchwood.example\nSEARCH_API_URL=http://search:8080")
      await panel(page).getByRole("button", { name: /^Deploy/ }).click()
      await expect(panel(page).getByRole("button", { name: /^Resume: set 2 variables/ })).toBeVisible()
      await ready(page)
      await shot(page, `17-resume-${theme}`)
    })
  })
}

test.describe("dark at 390", () => {
  test.use({ viewport: { width: 390, height: 844 }, colorScheme: "dark", hasTouch: true })

  test("the list, a detected repository and deploying, full screen", async ({ page }) => {
    await open(page, canvas("staging", "&new="))
    await expect(panel(page)).toHaveAttribute("role", "dialog")
    await ready(page)
    await shot(page, "02-picker-390-dark")
    await page.goto(canvas("staging", "&new=github&repo=larchwood%2Fdocs"))
    await expect(panel(page).getByText("No Dockerfile in the repository")).toBeVisible()
    await ready(page)
    await shot(page, "04-detected-railpack-390-dark")
    await panel(page).getByRole("button", { name: /^Deploy/ }).click()
    await expect(panel(page).getByRole("heading", { level: 2, name: "docs" })).toBeVisible()
    await ready(page)
    await shot(page, "06-deploying-390-dark")
  })
})
