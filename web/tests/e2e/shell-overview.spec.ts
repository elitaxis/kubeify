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

interface OrgState {
  projects?: unknown[]
  servers?: unknown[]
  instancePermissions?: string[]
  permissions?: string[]
}

// The sample org early on: these answers replace the sample's own (a route added later wins).
async function installEarlyOrg(page: Page, state: OrgState, items: Record<string, unknown>[] = []) {
  await installSampleApi(page, { attention: items })
  const answer = (path: string, body: unknown) =>
    page.route(
      (url) => url.pathname === `/api/v1${path}`,
      (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) }),
    )
  await answer(`/orgs/${sampleIds.org}/backups`, { items: [], next_before: null })
  if (state.projects) await answer(`/orgs/${sampleIds.org}/projects`, { items: state.projects })
  if (state.servers) await answer("/servers", state.servers)
  const permissions = state.permissions ?? ["project:read", "project:create", "resource:read", "resource:create"]
  await answer("/me/permissions", { user_id: "sample", instance_admin: false, instance_permissions: state.instancePermissions ?? ["instance:servers"], permissions, held_anywhere: permissions })
}

const emptyProject = {
  id: sampleIds.project,
  org_id: sampleIds.org,
  name: "larchwood",
  slug: "larchwood",
  description: "",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  summary: { resources: 0, running: 0, degraded: 0, failed: 0, deploying: 0, stopped: 0, not_deployed: 0, unknown: 0, last_deployed_at: null },
}

const overviewRegion = (page: Page, name: string) => page.getByRole("main").getByRole("region", { name, exact: true })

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
    const palette = page.getByRole("dialog", { name: "Search or jump to" })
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
    await expect(tabs.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Builds", "Backups", "AI chat", "Settings"])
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
    await expect(nav.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Builds", "Backups", "AI chat", "Settings"])

    // Collapsed, the dot sits on the icon and the name keeps the count.
    await sidebar(page).getByRole("button", { name: "Collapse sidebar" }).click()
    await expect(nav.getByRole("link", { name: /^Settings/ }).locator("[data-attention-dot]:visible")).toHaveCount(1)
    await nav.getByRole("link", { name: /^Settings/ }).hover()
    await expect(page.getByRole("tooltip")).toContainText("Settings — 2 items need attention")
    await sidebar(page).getByRole("button", { name: "Expand sidebar" }).click()

    // Settings: Kubeify's Email and Updates items in the one list, and the overview's Kubeify row.
    await page.goto("/settings")
    await hydrated(page)
    const settings = page.getByRole("navigation", { name: "Settings" })
    const instance = settings.getByRole("list", { name: "Kubeify" })
    await expect(instance.getByRole("link", { name: "Email — 1 item needs attention" })).toBeVisible()
    await expect(instance.getByRole("link", { name: "Updates — 1 item needs attention" })).toBeVisible()
    await expect(instance.getByRole("link", { name: "Encryption keys", exact: true })).toBeVisible()
    await expect(settings.getByRole("link", { name: /Members/ })).not.toHaveAccessibleName(/attention/)
    const rows = page.getByRole("list", { name: "Organization settings" })
    await expect(rows.getByRole("link", { name: /^Kubeify\b.* — 2 items need attention$/ })).toBeVisible()
    await expect(rows.getByRole("link", { name: /^Members/ })).not.toHaveAccessibleName(/attention/)
    await page.goto("/settings/instance/mail")
    await hydrated(page)
    await expect(page.getByRole("navigation", { name: "Settings" }).getByRole("list", { name: "Kubeify" }).getByRole("link", { name: "Email — 1 item needs attention" })).toHaveAttribute("aria-current", "page")

    // Backups: the Kubeify tab, not Overview.
    await page.goto("/backups")
    await hydrated(page)
    const tabs = page.getByRole("tablist", { name: "Backups" })
    await expect(tabs.getByRole("tab", { name: "Kubeify" })).toHaveAccessibleName(/needs attention/)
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
    await expect(list.getByRole("link", { name: /Email isn’t set up/ })).toHaveAttribute("href", "/settings/instance/mail")
    await expect(list.getByRole("link", { name: /fra-1 is offline/ })).toHaveAttribute("href", `/servers/${sampleIds.servers.fra1}`)
    await expect(list.getByRole("link", { name: /api is failing/ })).toHaveAttribute("href", `/resources/${sampleIds.res.api}`)
    await expect(list.getByRole("link", { name: /Kubeify 1\.3\.0 is available/ })).toHaveAttribute("href", "/settings/instance/updates")
    await expect(list.getByRole("link", { name: /Kubeify’s own backup failed/ })).toHaveAttribute("href", "/backups/kubeify")
    const head = page.locator("[data-page-head]")
    await expect(head).toContainText("3 problems, 2 warnings")
    await expect(head.getByRole("link", { name: "4 projects, 8 resources" })).toHaveAttribute("href", "/projects")
    await expect(head.getByRole("link", { name: "3 of 3 servers online" })).toHaveAttribute("href", "/servers")
    await expect(head.getByRole("button", { name: "New project" })).toHaveCount(0) // No project:create grant.
    await expect(page.getByRole("region", { name: "Projects" }).getByRole("table", { name: "Projects" })).toBeVisible()
    // An org with apps shows every area and no first step.
    for (const name of ["Recent deploys", "Backups", "Servers"]) await expect(overviewRegion(page, name)).toBeVisible()
    await expect(page.getByRole("heading", { name: /^(Add a server first|Create your first project|Add your first app)$/ })).toHaveCount(0)
    await list.getByRole("link", { name: /Email isn’t set up/ }).click()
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

test.describe("overview, first run", () => {
  test("without a server: adding one is the one step, alerts stay, and no empty areas repeat it", async ({ page }) => {
    await installEarlyOrg(page, { projects: [], servers: [] }, [attention[3]!])
    await page.goto("/overview")
    await hydrated(page)
    const step = overviewRegion(page, "Add a server first")
    await expect(step.getByRole("link", { name: "Add server" })).toHaveAttribute("href", "/servers?add=1")
    await expect(page.locator("[data-attention-list]").getByRole("link", { name: /Email isn’t set up/ })).toBeVisible()
    for (const name of ["Projects", "Recent deploys", "Backups", "Servers"]) await expect(overviewRegion(page, name)).toHaveCount(0)
    await expect(page.getByRole("main").getByRole("table")).toHaveCount(0)
    await expect(page.locator("[data-page-head]")).toHaveText("Overview")
  })

  test("with a server: creating a project opens right here, and the server stays listed", async ({ page }) => {
    await installEarlyOrg(page, { projects: [] })
    await page.goto("/overview")
    await hydrated(page)
    await expect(overviewRegion(page, "Servers").getByRole("table", { name: "Servers" })).toBeVisible()
    await overviewRegion(page, "Create your first project").getByRole("button", { name: "Create project" }).click()
    await expect(page.getByRole("dialog", { name: "New project" }).getByLabel("Name", { exact: true })).toBeFocused()
  })

  test("with an empty project: the step leads to adding an app to it", async ({ page }) => {
    await installEarlyOrg(page, { projects: [emptyProject] })
    await page.goto("/overview")
    await hydrated(page)
    const step = overviewRegion(page, "Add your first app")
    await expect(step).toContainText("larchwood")
    await expect(overviewRegion(page, "Projects").getByRole("table", { name: "Projects" })).toContainText("No apps yet")
    for (const name of ["Recent deploys", "Backups"]) await expect(overviewRegion(page, name)).toHaveCount(0)
    await expect(step.getByRole("link", { name: "Choose what to add" })).toHaveAttribute("href", `/projects/${sampleIds.project}?new=`)
  })

  test("without the permissions: says who can help and offers nothing that would be refused", async ({ page }) => {
    await installEarlyOrg(page, { projects: [], instancePermissions: [], permissions: ["project:read"] })
    await page.goto("/overview")
    await hydrated(page)
    const step = overviewRegion(page, "No projects yet")
    await expect(step).toContainText("Ask an organization admin")
    await expect(step.getByRole("button")).toHaveCount(0)
    await expect(step.getByRole("link")).toHaveCount(0)
    await expect(overviewRegion(page, "Servers")).toHaveCount(0)
  })

  test("someone who sees an empty server pool but can’t add to it is told who can", async ({ page }) => {
    await installEarlyOrg(page, { projects: [emptyProject], servers: [], instancePermissions: [], permissions: ["project:read", "server:read"] })
    await page.goto("/overview")
    await hydrated(page)
    const step = overviewRegion(page, "No servers yet")
    await expect(step).toContainText("Ask a Kubeify admin to add a server for apps and databases.")
    await expect(step.getByRole("link")).toHaveCount(0)
    await expect(step.getByRole("button")).toHaveCount(0)
  })

  test("projects that couldn’t be loaded aren’t taken for none", async ({ page }) => {
    await installEarlyOrg(page, {})
    let failing = true
    await page.route(
      (url) => url.pathname === `/api/v1/orgs/${sampleIds.org}/projects`,
      (route) => (failing ? route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify({ title: "Internal Server Error", status: 500 }) }) : route.fallback()),
    )
    await page.goto("/overview")
    await hydrated(page)
    const projects = overviewRegion(page, "Projects")
    await expect(projects).toContainText("Couldn’t load projects")
    await expect(page.getByRole("heading", { name: "Create your first project" })).toHaveCount(0)
    failing = false
    await projects.getByRole("button", { name: "Try again" }).click()
    await expect(projects.getByRole("table", { name: "Projects" })).toContainText("larchwood")
  })
})

// Security findings (n73): each has a sentence, a page and a tab that carries the dot.
test("security findings link to the resource's Security and Settings tabs and the server's Updates tab", async ({ page }) => {
  const resource = { project: { id: sampleIds.project, name: "larchwood" }, environment: { id: sampleIds.env.production, name: "production" } }
  await installSampleApi(page, {
    attention: [
      { kind: "image_vulnerabilities", severity: "problem", section: "projects", instance: false, subject: { id: sampleIds.res.api, name: "api" }, ...resource, count: 3, detail: "critical" },
      { kind: "image_update_failed", severity: "warning", section: "projects", instance: false, subject: { id: sampleIds.res.api, name: "api" }, ...resource, at: new Date(Date.now() - 600_000).toISOString() },
      { kind: "auto_security_update_failed", severity: "problem", section: "servers", instance: true, subject: { id: sampleIds.servers.fra1, name: "fra-1" }, detail: "update", at: new Date(Date.now() - 3_600_000).toISOString() },
    ],
  })
  await page.goto("/overview")
  await hydrated(page)
  const list = page.locator("[data-attention-list]")
  await expect(list.getByRole("link")).toHaveCount(3)
  const vulnerable = list.getByRole("link", { name: /3 fixable vulnerabilities in api/ })
  await expect(vulnerable).toHaveAttribute("href", `/resources/${sampleIds.res.api}/security`)
  await expect(vulnerable).toHaveAttribute("data-tone", "danger")
  await expect(vulnerable).toContainText("larchwood · production, the worst is critical")
  await expect(list.getByRole("link", { name: /Checking api for a newer image failed/ })).toHaveAttribute("href", `/resources/${sampleIds.res.api}/settings`)
  const automatic = list.getByRole("link", { name: /The automatic security update of fra-1 failed/ })
  await expect(automatic).toHaveAttribute("href", `/servers/${sampleIds.servers.fra1}/updates`)
  // Also among the host updates, not "nothing pending".
  const maintenance = page.getByRole("list", { name: "Updates and HTTPS certificates" })
  await expect(maintenance).toContainText("The automatic security update of fra-1 failed")
  await expect(maintenance).not.toContainText("No security updates waiting or restarts needed")
  await expect(mainNav(page).getByRole("link", { name: "Projects — 2 items need attention" })).toBeVisible()

  await page.goto(`/resources/${sampleIds.res.api}/security`)
  await hydrated(page)
  const tabs = page.getByRole("tablist", { name: "api" })
  await expect(tabs.getByRole("tab", { name: /^Security/ })).toHaveAccessibleName(/needs attention/)
  await expect(tabs.getByRole("tab", { name: /^Settings/ })).toHaveAccessibleName(/needs attention/)
  await expect(tabs.getByRole("tab", { name: /^Troubleshoot/ })).not.toHaveAccessibleName(/needs attention/)
  // The server's Updates tab dot is covered against the real API (phase-8 `security.spec.ts`); the sample has no
  // server pages.
  await expect(mainNav(page).getByRole("link", { name: "Servers — 1 item needs attention" })).toBeVisible()
  await expect(mainNav(page).getByRole("link", { name: /^Servers/ }).locator("[data-attention-dot]:visible")).toHaveAttribute("data-tone", "danger")
})

// The real API, as the signed-in owner of a fresh install (an instance admin without a mail provider).
test("the live overview shows the real attention list", async ({ page }) => {
  await page.goto("/overview")
  await hydrated(page)
  const list = page.locator("[data-attention-list]")
  await expect(list).toBeVisible()
  const viewAll = overviewRegion(page, "Needs attention").getByRole("button", { name: /^View all \d+$/ })
  let scope = list
  if (await viewAll.isVisible()) {
    await viewAll.click()
    scope = page.getByRole("dialog", { name: "Needs attention" })
  }
  await expect(scope.getByRole("link", { name: /Email isn’t set up/ })).toBeVisible()
  if (scope !== list) await page.keyboard.press("Escape")
  await expect(mainNav(page).getByRole("link", { name: /^Settings — \d+ items? needs? attention$/ })).toBeVisible()
  // Other specs may have made a project by now; until then the next step stands in for the list.
  await expect(overviewRegion(page, "Projects").or(page.getByRole("heading", { name: /^(Add a server first|Create your first project)$/ })).first()).toBeVisible()
})
