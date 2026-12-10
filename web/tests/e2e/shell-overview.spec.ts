import { expect, test, type Page } from "@playwright/test"
import { hydrated } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"

// The shell's three related pieces: the sidebar collapses to an icon rail (per browser), Overview is home, and
// sections, sub-navigation and tabs carry a dot when something there needs attention.

const sidebar = (page: Page) => page.getByRole("complementary", { name: "Sidebar" })
const mainNav = (page: Page) => sidebar(page).getByRole("navigation", { name: "Main" })

// What GET /orgs/{id}/attention answers in the sample: one item per section, problems and warnings.
const attention = [
  { kind: "server_offline", severity: "problem", section: "servers", instance: true, subject: { id: sampleIds.servers.fra1, name: "fra-1" }, at: new Date(Date.now() - 600_000).toISOString() },
  { kind: "resource_failed", severity: "problem", section: "projects", instance: false, subject: { id: sampleIds.res.api, name: "api" }, project: { id: sampleIds.project, name: "larchwood" }, environment: { id: sampleIds.env.production, name: "production" } },
  { kind: "self_backup_failed", severity: "problem", section: "backups", instance: true, at: new Date(Date.now() - 3_600_000).toISOString() },
  { kind: "mail_not_configured", severity: "warning", section: "settings", instance: true },
  { kind: "kubeify_update", severity: "warning", section: "settings", instance: true, detail: "1.3.0" },
]

test.describe("collapsible sidebar", () => {
  test("collapses to an icon rail and back, by button and by [, and remembers it after a reload", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/servers")
    await hydrated(page)
    const aside = sidebar(page)
    // Expanded by default: names on screen.
    await expect(page.locator("html")).toHaveAttribute("data-sidebar", "expanded")
    await expect(mainNav(page).getByText("Projects", { exact: true })).toBeVisible()
    const wide = (await aside.boundingBox())!.width
    expect(wide).toBeGreaterThan(200)

    await aside.getByRole("button", { name: "Collapse sidebar" }).click()
    await expect(page.locator("html")).toHaveAttribute("data-sidebar", "collapsed")
    await expect.poll(async () => (await aside.boundingBox())!.width).toBeLessThan(64)
    // Icons only, still named links; their tooltip says the name and the chord.
    const projects = mainNav(page).getByRole("link", { name: "Projects" })
    await expect.poll(async () => (await projects.getByText("Projects", { exact: true }).boundingBox())?.width ?? 0).toBeLessThanOrEqual(1)
    await expect(projects).toBeVisible()
    await projects.hover()
    await expect(page.getByRole("tooltip")).toContainText("Projects")
    await expect(page.getByRole("tooltip")).toContainText("Shortcut: G then P")
    await expect(aside.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute("aria-expanded", "false")

    // Saved in this browser, applied before the page is interactive (no jump from wide to narrow).
    await page.reload({ waitUntil: "commit" })
    await page.waitForSelector("aside")
    expect(await page.evaluate(() => document.documentElement.getAttribute("data-sidebar"))).toBe("collapsed")
    expect((await page.locator("aside").boundingBox())!.width).toBeLessThan(64)
    await hydrated(page)

    // [ toggles it (a single-key shortcut), also listed in the palette.
    await page.locator("body").click({ position: { x: 700, y: 600 } })
    await page.keyboard.press("[")
    await expect(page.locator("html")).toHaveAttribute("data-sidebar", "expanded")
    await expect.poll(async () => (await aside.boundingBox())!.width).toBeGreaterThan(200)
    await page.keyboard.press("Control+k")
    const palette = page.getByRole("dialog", { name: "Command palette" })
    await page.keyboard.type("collapse sidebar")
    await expect(palette.getByRole("option", { name: /Collapse sidebar/ }).locator("kbd")).toHaveText("[")
    await page.keyboard.press("Enter")
    await expect(page.locator("html")).toHaveAttribute("data-sidebar", "collapsed")
  })

  test("phones keep the tab bar and have no sidebar toggle", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await installSampleApi(page)
    await page.goto("/servers")
    await hydrated(page)
    await expect(sidebar(page)).toBeHidden()
    await expect(page.getByRole("button", { name: /(Collapse|Expand) sidebar/ })).toBeHidden()
    const tabs = page.getByRole("navigation", { name: "Main" })
    await expect(tabs.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Backups", "Settings"])
    await page.keyboard.press("[")
    await expect(page.locator("html")).toHaveAttribute("data-sidebar", "expanded")
  })
})

test.describe("attention indicators", () => {
  test("mark each section, its sub-navigation item and its tab, with names that say so", async ({ page }) => {
    await installSampleApi(page, { attention })
    await page.goto("/servers")
    await hydrated(page)
    const nav = mainNav(page)
    await expect(nav.getByRole("link", { name: "Settings — 2 items need attention" })).toBeVisible()
    await expect(nav.getByRole("link", { name: "Servers — 1 item needs attention" })).toBeVisible()
    await expect(nav.getByRole("link", { name: "Projects — 1 item needs attention" })).toBeVisible()
    await expect(nav.getByRole("link", { name: "Backups — 1 item needs attention" })).toBeVisible()
    await expect(nav.getByRole("link", { name: "Overview", exact: true })).toBeVisible()
    // Red for problems, amber for warnings; the visible names don't change.
    await expect(nav.getByRole("link", { name: /^Servers/ }).locator("[data-attention-dot]:visible")).toHaveAttribute("data-tone", "danger")
    await expect(nav.getByRole("link", { name: /^Settings/ }).locator("[data-attention-dot]:visible")).toHaveAttribute("data-tone", "warning")
    await expect(nav.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Backups", "Settings"])

    // Collapsed, the dot sits on the icon and the name keeps the count.
    await sidebar(page).getByRole("button", { name: "Collapse sidebar" }).click()
    await expect(nav.getByRole("link", { name: /^Settings/ }).locator("[data-attention-dot]:visible")).toHaveCount(1)
    await nav.getByRole("link", { name: /^Settings/ }).hover()
    await expect(page.getByRole("tooltip")).toContainText("Settings — 2 items need attention")
    await sidebar(page).getByRole("button", { name: "Expand sidebar" }).click()

    // Settings: the step into the instance's list, then its Mail and Updates items.
    await page.goto("/settings")
    await hydrated(page)
    const settings = page.getByRole("navigation", { name: "Settings" })
    await expect(settings.getByRole("link", { name: "Instance — 2 items need attention" })).toBeVisible()
    await expect(settings.getByRole("link", { name: /Members/ })).not.toHaveAccessibleName(/attention/)
    await page.goto("/settings/instance/mail")
    await hydrated(page)
    const instance = page.getByRole("navigation", { name: "Instance settings" })
    await expect(instance.getByRole("link", { name: "Mail — 1 item needs attention" })).toBeVisible()
    await expect(instance.getByRole("link", { name: "Updates — 1 item needs attention" })).toBeVisible()
    await expect(instance.getByRole("link", { name: "Encryption keys", exact: true })).toBeVisible()

    // Backups: the Kubeify itself tab, not Overview.
    await page.goto("/backups")
    await hydrated(page)
    const tabs = page.getByRole("tablist", { name: "Backups" })
    await expect(tabs.getByRole("tab", { name: /Kubeify itself/ })).toHaveAccessibleName(/needs attention/)
    await expect(tabs.getByRole("tab", { name: /Overview/ })).not.toHaveAccessibleName(/needs attention/)
  })

  test("nothing to look at: no dots", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/servers")
    await hydrated(page)
    await expect(mainNav(page).locator("[data-attention-dot]")).toHaveCount(0)
    await expect(mainNav(page).getByRole("link", { name: "Settings", exact: true })).toBeVisible()
  })
})

test.describe("overview", () => {
  test("lists what needs attention, each linking to its page, with the org's numbers", async ({ page }) => {
    await installSampleApi(page, { attention })
    await page.goto("/overview")
    await hydrated(page)
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible()
    await expect(mainNav(page).getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page")
    const list = page.locator("[data-attention-list]")
    // Problems first.
    await expect(list.getByRole("link")).toHaveCount(5)
    await expect(list.getByRole("link").nth(0)).toHaveAttribute("data-tone", "danger")
    await expect(list.getByRole("link").nth(4)).toHaveAttribute("data-tone", "warning")
    await expect(list.getByRole("link", { name: /Mail isn’t set up/ })).toHaveAttribute("href", "/settings/instance/mail")
    await expect(list.getByRole("link", { name: /fra-1 is offline/ })).toHaveAttribute("href", `/servers/${sampleIds.servers.fra1}`)
    await expect(list.getByRole("link", { name: /api is failing/ })).toHaveAttribute("href", `/resources/${sampleIds.res.api}`)
    await expect(list.getByRole("link", { name: /Kubeify 1\.3\.0 is available/ })).toHaveAttribute("href", "/settings/instance/updates")
    await expect(page.getByRole("group", { name: "At a glance" })).toContainText("need attention")
    await expect(page.getByRole("region", { name: "Projects" }).getByRole("table", { name: "Projects" })).toBeVisible()
    await list.getByRole("link", { name: /Mail isn’t set up/ }).click()
    await expect(page).toHaveURL(/\/settings\/instance\/mail$/)
  })

  test("is home: the root, the mark and G then O lead to it", async ({ page }) => {
    await installSampleApi(page)
    await page.goto("/")
    await expect(page).toHaveURL(/\/overview$/)
    await hydrated(page)
    await expect(page.getByRole("region", { name: "Needs attention" })).toContainText("Nothing needs attention.")
    await page.goto("/servers")
    await hydrated(page)
    await page.locator("body").click({ position: { x: 700, y: 600 } })
    await page.keyboard.press("g")
    await page.keyboard.press("o")
    await expect(page).toHaveURL(/\/overview$/)
    await page.goto("/servers")
    await hydrated(page)
    await sidebar(page).getByRole("link", { name: "Larchwood" }).click()
    await expect(page).toHaveURL(/\/overview$/)
  })
})

// The real API, as the signed-in owner of a fresh install (an instance admin without a mail provider).
test("the live overview shows the real attention list", async ({ page }) => {
  await page.goto("/overview")
  await hydrated(page)
  const list = page.locator("[data-attention-list]")
  await expect(list.getByRole("link", { name: /Mail isn’t set up/ })).toBeVisible()
  await expect(mainNav(page).getByRole("link", { name: /^Settings — \d+ items? needs? attention$/ })).toBeVisible()
  await expect(page.getByRole("region", { name: "Projects" })).toBeVisible()
})
