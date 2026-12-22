import { expect, test, type Page } from "@playwright/test"
import { installSampleApi, sampleData, sampleIds } from "./support/sample-api"
import { expectAccessibleInBothThemes } from "./support/ui"

const serverPath = `/servers/${sampleIds.servers.ams1}`
const runnersPath = `**/api/v1${serverPath}/github-runners`
const defaults = { cleanup_pending: false, docker_ready: false, services_ready: false, enabled: false, slots: 1, cache_enabled: false, docker_cache_enabled: false, shared_cache_enabled: false, services_enabled: false, allow_public: false, repositories: [], can_edit_repositories: true, hidden_repositories: 0, active: 0, last_error: null }

async function serverSettings(page: Page, controlPlane = false) {
  await installSampleApi(page)
  const server = { ...sampleData(Date.now()).servers[0], purpose: "apps", is_control_plane: controlPlane }
  await page.route(`**/api/v1${serverPath}`, (route) => route.fulfill({ json: server }))
  await page.route(`**/api/v1${serverPath}/routing`, (route) => route.fulfill({ json: { revision: 0, published: [] } }))
  await page.route("**/api/v1/instance/orgs", (route) => route.fulfill({ json: { items: [] } }))
}

test("runners need a trusted repository, then save capacity and cache on this server only", async ({ page }) => {
  await serverSettings(page)
  const writes: unknown[] = []
  const repo = { installation_id: sampleIds.installation, repository_id: 9001 }
  const data = { ...defaults }
  await page.route(runnersPath, (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON()
      writes.push(body)
      Object.assign(data, body, { repositories: body.enabled ? [{ ...repo, full_name: "larchwood/api", private: true }] : [], active: 1 })
    }
    return route.fulfill({ json: data })
  })
  await page.goto(`${serverPath}/settings`)
  const section = page.getByRole("region", { name: "GitHub Actions runners" })
  const enable = section.getByRole("checkbox", { name: "Run GitHub Actions on this server" })
  const save = section.getByRole("button", { name: "Save runners" })
  await expect(enable).not.toBeChecked()
  await enable.click()
  await expect(save).toBeDisabled()
  await expect(section).toContainText("runs-on: kubeify")
  await expect(section).toContainText("this server can run at most 4 jobs at once")
  await section.getByRole("combobox", { name: "Add a repository" }).fill("api")
  await page.getByRole("option", { name: /larchwood\/api/ }).click()
  await section.getByRole("button", { name: "Remove larchwood/api" }).click()
  await expect(save).toBeDisabled()
  const picker = section.getByRole("combobox", { name: "Add a repository" })
  await picker.fill("larchwood/api")
  await picker.press("ArrowDown")
  await picker.press("Enter")
  await section.getByRole("button", { name: "Increase" }).click()
  await section.getByText("Caches, Docker builds and service containers", { exact: true }).click()
  await section.getByRole("checkbox", { name: "Keep a local package cache" }).click()
  const docker = section.getByRole("checkbox", { name: "Enable Docker builds and layer caching" })
  await expect(docker).not.toBeChecked()
  await docker.click()
  await expect(section).toContainText("runs-on: kubeify-docker")
  const shared = section.getByRole("checkbox", { name: "Share package caches across servers" })
  const services = section.getByRole("checkbox", { name: "Enable Docker service containers" })
  await expect(services).not.toBeChecked()
  await expect(shared).not.toBeChecked()
  await services.click()
  await shared.click()
  await expect(section).toContainText("runs-on: kubeify-services")
  await expect(section).toContainText("64 MiB compressed")
  expect(writes).toEqual([])
  await save.click()
  await expect(section).toContainText("1 active runner")
  await expect(docker).toBeChecked()
  await expect(shared).toBeChecked()
  await expect(services).toBeChecked()
  await expect(section).toContainText("Waiting for service containers to be checked")
  expect(writes).toEqual([{ enabled: true, slots: 2, cache_enabled: true, docker_cache_enabled: true, shared_cache_enabled: true, services_enabled: true, allow_public: false, repositories: [repo] }])
  // Saved: nothing is left to save, so the save row is gone.
  await expect(save).toHaveCount(0)
  await page.setViewportSize({ width: 390, height: 844 })
  await expectAccessibleInBothThemes(page)
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
  await enable.click()
  await section.getByRole("button", { name: "Disable runners" }).click()
  await expect.poll(() => writes[1]).toEqual({ enabled: false, slots: 2, cache_enabled: false, docker_cache_enabled: false, shared_cache_enabled: false, services_enabled: false, allow_public: false, repositories: [] })
  await expect(section).toContainText("1 active runner")
})

test("clearing server caches requires confirmation and waits for active jobs", async ({ page }) => {
  await serverSettings(page)
  const saved = { ...defaults, enabled: true, docker_cache_enabled: true, docker_ready: true, services_enabled: true, services_ready: true, shared_cache_enabled: true, active: 1 }
  let requests = 0
  await page.route(runnersPath, (route) => route.fulfill({ json: saved }))
  await page.route(`${runnersPath}/clear-caches`, (route) => {
    expect(route.request().method()).toBe("POST")
    requests++
    saved.cleanup_pending = true
    return route.fulfill({ status: 202, json: saved })
  })
  await page.goto(`${serverPath}/settings`)
  const section = page.getByRole("region", { name: "GitHub Actions runners" })
  await expect(section).toContainText("Docker builder ready")
  await expect(section).toContainText("Service containers ready")
  const clear = section.getByRole("button", { name: "Clear runner caches" })
  await clear.click()
  await expect(page.getByRole("alertdialog", { name: "Clear runner caches?" })).toContainText("across all participating servers")
  expect(requests).toBe(0)
  await page.getByRole("button", { name: "Clear caches", exact: true }).click()
  await expect(section).toContainText("waiting for jobs to finish")
  expect(requests).toBe(1)
  await expect(clear).toBeDisabled()
})

test("public repositories need explicit permission and cannot use the local cache", async ({ page }) => {
  await serverSettings(page, true)
  const writes: unknown[] = []
  const repo = { installation_id: sampleIds.installation, repository_id: 9000 }
  await page.route(runnersPath, (route) => {
    if (route.request().method() === "PUT") writes.push(route.request().postDataJSON())
    const saved = { ...defaults, enabled: true, allow_public: true, repositories: [{ ...repo, private: false, full_name: "larchwood/docs" }], last_error: "Check GitHub App permissions." }
    return route.fulfill({ json: writes.length ? saved : defaults })
  })
  await page.goto(`${serverPath}/settings`)
  const section = page.getByRole("region", { name: "GitHub Actions runners" })
  await section.getByRole("checkbox", { name: "Run GitHub Actions on this server" }).click()
  await expect(section).toContainText("This server runs Kubeify itself")
  const allow = section.getByRole("checkbox", { name: "Allow public repositories" })
  const picker = section.getByRole("combobox", { name: "Add a repository" })
  const docs = page.getByRole("option", { name: /larchwood\/docs/ })
  await expect(allow).not.toBeChecked()
  await picker.fill("docs")
  await expect(page.getByText("No matching private repositories.")).toBeVisible()
  await expect(docs).toHaveCount(0)
  await picker.press("Escape")
  await allow.click()
  await expect(section).toContainText("Public repositories can’t use saved caches")
  await picker.fill("docs")
  await docs.click()
  await section.getByText("Caches, Docker builds and service containers", { exact: true }).click()
  await expect(section.getByRole("checkbox", { name: "Keep a local package cache" })).toBeDisabled()
  await expect(section.getByRole("checkbox", { name: "Enable Docker builds and layer caching" })).toBeDisabled()
  await expect(section.getByRole("checkbox", { name: "Share package caches across servers" })).toBeDisabled()
  await expect(section.getByRole("checkbox", { name: "Enable Docker service containers" })).toBeDisabled()
  const save = section.getByRole("button", { name: "Save runners" })
  await save.click()
  await expect(section).toContainText("Check GitHub App permissions.")
  expect(writes).toEqual([{ enabled: true, slots: 1, allow_public: true, cache_enabled: false, docker_cache_enabled: false, shared_cache_enabled: false, services_enabled: false, repositories: [repo] }])
  await allow.click()
  await expect(section.getByRole("table", { name: "Allowed repositories" })).toHaveCount(0)
  await expect(save).toBeDisabled()
})

test("managing the current organization alone does not grant access to edit another organization’s runners", async ({ page }) => {
  await serverSettings(page)
  const repo = {
    installation_id: sampleIds.installation, repository_id: 9001, private: true, full_name: "other-org/api",
    snapshot_bytes: null, snapshot_outcome: "saved", snapshot_reported_at: new Date().toISOString(),
  }
  await page.route(runnersPath, (route) => route.fulfill({ json: { ...defaults, enabled: true, shared_cache_enabled: true, can_edit_repositories: false, repositories: [repo] } }))
  await page.goto(`${serverPath}/settings`)
  const section = page.getByRole("region", { name: "GitHub Actions runners" })
  await expect(section).toContainText("Repository settings are read-only")
  await expect(section).toContainText("No shared snapshot")
  await expect(section).toContainText("Last transfer · Uploaded snapshot")
  await expect(section.getByRole("button", { name: "Remove other-org/api" })).toHaveCount(0)
  await expect(section.getByRole("button", { name: "Clear runner caches" })).toBeDisabled()
  await expect(section.getByRole("button", { name: "Save runners" })).toHaveCount(0)
  await section.getByRole("checkbox", { name: "Run GitHub Actions on this server" }).click()
  await expect(section.getByRole("button", { name: "Disable runners" })).toBeEnabled()
})

test("only server admins get the runner settings or make a runner request", async ({ page }) => {
  await serverSettings(page)
  let requests = 0
  await page.route(runnersPath, (route) => {
    requests++
    return route.abort()
  })
  await page.route("**/api/v1/me/permissions?*", (route) => route.fulfill({ json: { instance_permissions: [], permissions: ["server:read"], held_anywhere: ["server:read"] } }))
  await page.goto(`${serverPath}/settings`)
  await expect(page.getByRole("heading", { name: "Name and labels" })).toBeVisible()
  await expect(page.getByText("Only Kubeify admins can change servers.").first()).toBeVisible()
  await expect(page.getByRole("heading", { name: "GitHub Actions runners" })).toHaveCount(0)
  expect(requests).toBe(0)
})

test("an admin with partial repository access can disable runners without seeing hidden grants", async ({ page }) => {
  await serverSettings(page)
  const writes: unknown[] = []
  await page.route(runnersPath, (route) => {
    if (route.request().method() === "PUT") writes.push(route.request().postDataJSON())
    const enabled = writes.length === 0
    return route.fulfill({ json: { ...defaults, enabled, hidden_repositories: enabled ? 1 : 0, can_edit_repositories: !enabled } })
  })
  await page.goto(`${serverPath}/settings`)
  const section = page.getByRole("region", { name: "GitHub Actions runners" })
  await expect(section).toContainText("Some repositories are hidden")
  await expect(section.getByRole("button", { name: "Save runners" })).toHaveCount(0)
  await section.getByRole("checkbox", { name: "Run GitHub Actions on this server" }).click()
  await expect(section).toContainText("clears the repository list")
  await section.getByRole("button", { name: "Disable runners" }).click()
  await expect.poll(() => writes[0]).toMatchObject({ enabled: false, repositories: [] })
})

test("extra GitHub App permissions require explicit opt-in", async ({ page }) => {
  await installSampleApi(page)
  const requests: unknown[] = []
  await page.route("**/api/v1/orgs/*/github/apps/manifest", (route) => {
    requests.push(route.request().postDataJSON())
    return route.fulfill({ status: 409, json: { title: "Public URL required", status: 409 } })
  })
  await page.goto("/settings/integrations/github")
  await page.getByRole("button", { name: "Connect GitHub" }).click()
  const dialog = page.getByRole("dialog", { name: "Connect GitHub" })
  const runners = dialog.getByRole("checkbox", { name: "Request self-hosted runner permissions" })
  const submit = dialog.getByRole("button", { name: "Continue on GitHub" })
  await expect(runners).not.toBeChecked()
  await runners.click()
  await page.keyboard.press("Escape")
  await page.getByRole("button", { name: "Connect GitHub" }).click()
  await expect(runners).not.toBeChecked()
  await submit.click()
  await expect.poll(() => requests.length).toBe(1)
  expect(requests[0]).not.toHaveProperty("runners")
  await runners.click()
  await submit.click()
  await expect.poll(() => requests[1]).toMatchObject({ runners: true })
})

const analyticsPath = "/settings/integrations/github/analytics"
const analyticsApi = `**/api/v1/orgs/${sampleIds.org}/github/runners/analytics?*`

async function analyticsSettings(page: Page, allowed = true) {
  await installSampleApi(page)
  const permissions = allowed ? ["org:read"] : []
  await page.route("**/api/v1/me/permissions?*", (route) => route.fulfill({ json: { instance_permissions: [], permissions, held_anywhere: permissions } }))
}

test("CI analytics shows job outcomes, timing, daily trends and recent GitHub jobs for this organization", async ({ page }) => {
  await analyticsSettings(page)
  const stats = { total: 6, queued: 1, running: 1, succeeded: 3, failed: 1, cancelled: 0, completed: 4, success_rate: 75, avg_queue_seconds: 7.4, avg_duration_seconds: 84, active_servers: 2 }
  const url = "https://github.com/larchwood/api/actions/runs/41/job/101"
  const common = { github_host: "https://github.com", repository_id: 501, queued_at: "2026-12-12T06:30:00Z", label: "kubeify-services", repository: "larchwood/api" }
  await page.route(analyticsApi, (route) => {
    const days = Number(new URL(route.request().url()).searchParams.get("days"))
    if (days === 30) return route.fulfill({ json: { days, summary: { ...stats, total: 30 }, daily: [], repositories: [], recent: [] } })
    expect(days).toBe(7)
    return route.fulfill({ json: {
      days, summary: stats,
      daily: Array.from({ length: days }, (_, i) => ({ date: new Date(Date.UTC(2026, 11, 6 + i)).toISOString().slice(0, 10), stats: { ...stats, total: i === 6 ? 6 : 0, failed: i === 6 ? 1 : 0 } })),
      repositories: [
        { ...common, stats },
        { ...common, github_host: "https://git.company.test", stats: { ...stats, total: 1 } },
      ],
      recent: [
        { ...common, name: "Postgres tests", job_id: 101, status: "completed", conclusion: "failure", queue_seconds: 11, duration_seconds: 61, url },
        { ...common, github_host: "https://git.company.test", name: "Publish image", job_id: 101, status: "in_progress", label: "kubeify-docker", conclusion: null, queue_seconds: 3, duration_seconds: null, url: null },
      ],
    } })
  })
  await page.goto("/settings/integrations/github")
  await page.getByRole("tab", { name: "CI analytics" }).click()
  await expect(page).toHaveURL(new RegExp(analyticsPath + "$"))
  const activity = page.getByRole("region", { name: "Runner activity" })
  await expect(activity).toContainText("75%")
  await expect(activity).toContainText("7s")
  await expect(activity).toContainText("1m 24s")
  await expect(activity).toContainText("2 servers used")
  await expect(activity).toContainText("Dec 6 – Dec 12")
  await expect(activity.locator("figure svg")).toHaveCount(2)
  await activity.getByText("Daily breakdown", { exact: true }).first().click()
  const daily = activity.getByRole("table", { name: "Daily breakdown" })
  await expect(daily.getByRole("row")).toHaveCount(8)
  await expect(daily.getByRole("row").last()).toContainText("Dec 12")
  await expect(daily.getByRole("row").last()).toContainText("75%")
  await expect(page.getByRole("table", { name: "Busiest repositories" })).toContainText("larchwood/api")
  const jobs = page.getByRole("table", { name: "Recent jobs" })
  await expect(jobs.getByRole("link", { name: "Postgres tests" })).toHaveAttribute("href", url)
  await expect(jobs).toContainText("Failed")
  await expect(jobs).toContainText("Running")
  await expect(jobs).toContainText("git.company.test/larchwood/api")
  await expect(page.getByRole("table", { name: "Busiest repositories" })).toContainText("git.company.test/larchwood/api")
  await expect(jobs).toContainText("1m 1s")
  const filter = page.getByRole("searchbox", { name: "Filter recent jobs" })
  await filter.fill("KUBEIFY-DOCKER")
  await expect(jobs).not.toContainText("Postgres tests")
  await expect(jobs).toContainText("Publish image")
  await filter.fill("does not exist")
  await expect(page.getByText("No recent jobs match this filter.")).toBeVisible()
  await filter.clear()
  await page.setViewportSize({ width: 390, height: 844 })
  await expectAccessibleInBothThemes(page)
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
  await page.getByRole("radio", { name: "30 days" }).click()
  await expect(activity.getByText("30", { exact: true })).toBeVisible()
})

test("CI analytics can recover from an API error and show an empty period", async ({ page }) => {
  await analyticsSettings(page)
  let requests = 0
  await page.route(analyticsApi, (route) => ++requests === 1
    ? route.fulfill({ status: 500, json: { title: "Internal Server Error", status: 500 } })
    : route.fulfill({ json: { days: 7, summary: { total: 0 }, daily: [], repositories: [], recent: [] } }))
  await page.goto(analyticsPath)
  await expect(page.getByText("Couldn’t load CI analytics")).toBeVisible()
  await page.getByRole("button", { name: "Try again" }).click()
  await expect(page.getByRole("heading", { name: "No jobs in the last 7 days" })).toBeVisible()
  await expect(page.getByRole("link", { name: "View servers" })).toHaveCount(0)
})

test("CI analytics requires org:read even on direct navigation", async ({ page }) => {
  await analyticsSettings(page, false)
  let requests = 0
  await page.route(analyticsApi, (route) => {
    requests++
    return route.abort()
  })
  await page.goto(analyticsPath)
  await expect(page.getByText("CI analytics unavailable")).toBeVisible()
  await expect(page.getByRole("tab", { name: "CI analytics" })).toHaveCount(0)
  expect(requests).toBe(0)
})

test("a skipped upload shows the previous shared snapshot and its limits", async ({ page }) => {
  await serverSettings(page)
  const repo = {
    installation_id: sampleIds.installation, repository_id: 9001, private: true, full_name: "larchwood/api",
    snapshot_bytes: 1048576, snapshot_saved_at: new Date(Date.now() - 60000).toISOString(),
    snapshot_outcome: "too_large", snapshot_reported_at: new Date().toISOString(),
  }
  await page.route(runnersPath, (route) => route.fulfill({
    json: { ...defaults, enabled: true, shared_cache_enabled: true, repositories: [repo] },
  }))
  await page.goto(`${serverPath}/settings`)
  const region = page.getByRole("region", { name: "GitHub Actions runners" })
  await expect(region).toContainText("1.0 MiB shared snapshot")
  await expect(region).toContainText("Upload skipped. Reduce the cache to 64 MiB compressed and 512 MiB unpacked.")
  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
})
