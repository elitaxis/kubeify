import { expect, test } from "@playwright/test"
import { installSampleApi, sampleData, sampleIds } from "./support/sample-api"

test("project search filters the whole list, keeps the sort and follows the selected view", async ({ page }) => {
  await installSampleApi(page)
  const { project } = sampleData(Date.now())
  const projects = Array.from({ length: 60 }, (_, index) => ({
    ...project,
    id: `project-${index}`,
    name: `Project ${index}`,
    slug: index === 58 ? "needle" : `project-${index}`,
    description: index === 59 ? "Needle in the description" : "",
  }))
  const deleted = { ...project, name: "Old project", slug: "needle-old", deleted_at: project.updated_at, purge_after: project.updated_at }
  await page.route(`**/api/v1/orgs/${sampleIds.org}/projects*`, (route) => {
    const removed = new URL(route.request().url()).searchParams.has("deleted")
    return route.fulfill({ json: { items: removed ? [...projects, deleted] : projects } })
  })

  await page.goto("/projects")
  const table = page.getByRole("table", { name: "Projects", exact: true })
  const search = page.getByRole("searchbox", { name: "Filter projects" })
  await expect(table).toHaveAttribute("aria-rowcount", "61")
  await search.fill(" NEEDLE ")
  const rows = table.getByRole("rowheader")
  await expect(rows).toHaveCount(2)
  await expect(rows.first()).toContainText("Project 58")
  await table.getByRole("button", { name: "Name" }).click()
  await expect(rows.first()).toContainText("Project 59")
  await search.fill("no match")
  await expect(table).toContainText("No projects match this filter.")
  await search.fill("needle")
  await expect(rows.first()).toContainText("Project 59")
  await page.getByRole("radio", { name: "Recently deleted" }).click()
  const removed = page.getByRole("table", { name: "Recently deleted projects" })
  await expect(removed.getByRole("rowheader")).toHaveCount(1)
  await expect(removed).toContainText("Old project")
  await expect(search).toHaveValue("needle")
  await page.getByRole("radio", { name: "Active", exact: true }).click()
  await search.clear()
  await expect(table).toHaveAttribute("aria-rowcount", "61")
})

test("server search matches labels and clearing restores every server", async ({ page }) => {
  await installSampleApi(page)
  await page.goto("/servers")
  const search = page.getByRole("searchbox", { name: "Filter servers" })
  const servers = page.getByRole("table", { name: "Servers", exact: true })
  await expect(servers.getByRole("rowheader")).toHaveCount(3)
  await search.fill(" ZONE=FRA ")
  await expect(servers.getByRole("rowheader")).toHaveCount(1)
  await expect(servers).toContainText("fra-1")
  await search.clear()
  await expect(servers.getByRole("rowheader")).toHaveCount(3)
})

test("build filters combine the selected outcome, branch and time range in the API request", async ({ page }) => {
  await installSampleApi(page)
  const path = `/api/v1/orgs/${sampleIds.org}/builds`
  await page.route(`**${path}/analytics?*`, (route) => route.fulfill({ json: { summary: { total: 1, succeeded: 0, failed: 1, cancelled: 0 }, daily: [] } }))
  const queries: URLSearchParams[] = []
  await page.route(`**${path}?*`, (route) => {
    queries.push(new URL(route.request().url()).searchParams)
    return route.fulfill({ json: { items: [] } })
  })
  await page.goto("/builds")
  await page.getByRole("combobox", { name: "Outcome" }).click()
  await page.getByRole("option", { name: "Failed" }).click()
  const branch = page.getByRole("searchbox", { name: "Branch" })
  await branch.fill(" feature/test ")
  await page.getByRole("radio", { name: "30 days" }).click()
  const lastRequest = () => Object.fromEntries(queries.at(-1) ?? [])
  await expect.poll(lastRequest).toMatchObject({ state: "failed", branch: "feature/test", days: "30" })
  await branch.clear()
  await expect.poll(lastRequest).toEqual({ state: "failed", days: "30", limit: "50" })
})

test("changing versions ignores an upgrade plan that arrives late", async ({ page }) => {
  await installSampleApi(page)
  const id = "0193b3f2-0000-7000-8000-00000000a001"
  const path = `**/api/v1/clusters/${id}`
  const cluster = { id, kind: "k3s", name: "Edge", status: "ready", k3s_version: "1.0", environment_count: 1 }
  await page.route(path, (route) => route.fulfill({ json: { cluster, manages_nodes: true, nodes: [] } }))
  await page.route(path + "/operations", (route) => route.fulfill({ json: [] }))
  await page.route(path + "/events?*", (route) => route.fulfill({ json: [] }))
  await page.route("**/api/v1/k3s-versions", (route) => route.fulfill({ json: { versions: ["1.1", "1.2"] } }))
  let requests = 0
  let release!: () => void
  const slow = new Promise<void>((resolve) => { release = resolve })
  await page.route(path + "/upgrade-plan?*", async (route) => {
    const version = new URL(route.request().url()).searchParams.get("version")
    const first = ++requests === 1
    if (first) await slow
    const steps = first ? [] : [{ node: "server-" + version, to: version }]
    await route.fulfill({ json: { version, steps } })
  })
  await page.goto(`/servers/clusters/${id}`)
  await page.getByRole("button", { name: "Upgrade…" }).click()
  const dialog = page.getByRole("dialog", { name: "Upgrade k3s" })
  const first = page.waitForRequest(/upgrade-plan\?version=1\.1/)
  const select = async (version: string) => {
    await dialog.getByRole("combobox").click()
    await page.getByRole("option", { name: version }).click()
  }
  await select("1.1")
  const original = await first
  await select("1.2")
  await expect(dialog).toContainText("server-1.2")
  await select("1.1")
  await expect(dialog).toContainText("server-1.1")
  release()
  await (await original.response())!.finished()
  await dialog.getByRole("button", { name: "Review upgrade" }).click()
  const confirmation = page.getByRole("alertdialog")
  await expect(confirmation).toContainText("Upgrade to 1.1?")
  await expect(confirmation).toContainText("1 server")
})

test("repository filters combine without changing or submitting report settings", async ({ page }) => {
  await installSampleApi(page)
  const app = { id: sampleIds.app, org_id: sampleIds.org, name: "Example", slug: "example", state: "active", web_url: "https://github.com" }
  await page.route(`**/api/v1/github/apps/${app.id}`, (route) => route.fulfill({ json: app }))
  await page.goto(`/settings/integrations/github/${app.id}`)
  await page.getByRole("button", { name: "larchwood", exact: true }).click()
  const search = page.getByRole("searchbox", { name: "Search repositories" })
  const show = page.getByRole("combobox", { name: "Show", exact: true })
  const table = page.getByRole("table", { name: "Repositories of larchwood" })
  await search.fill("API")
  await expect(table.getByRole("rowheader")).toHaveCount(1)
  await show.click()
  await page.getByRole("option", { name: "Public", exact: true }).click()
  await expect(table).toContainText("No matching repositories.")
  await expect(page.getByRole("button", { name: "Discard", exact: true })).toHaveCount(0)
  await search.fill("docs")
  await table.getByRole("combobox", { name: "Reports for larchwood/docs" }).click()
  await page.getByRole("option", { name: "Exclude" }).click()
  await search.press("Enter")
  await page.getByRole("button", { name: "Discard", exact: true }).click()
  await expect(search).toHaveValue("docs")
  await expect(show).toContainText("Public")
  await expect(table.getByRole("combobox", { name: "Reports for larchwood/docs" })).toContainText("Default")
})

for (const outcome of ["successful", "failed"]) {
  test(`a ${outcome} patch save reports the outcome and preserves newer edits`, async ({ page }) => {
    await installSampleApi(page)
    const path = `**/api/v1/resources/${sampleIds.res.api}/kubernetes`
    await page.route(path, (route) => route.fulfill({ json: { mode: "kubernetes", namespace: "example", strategy: "rolling", status: {} } }))
    await page.route(path + "/manifests", (route) => route.fulfill({ json: { objects: [] } }))
    let release!: () => void
    const slow = new Promise<void>((resolve) => { release = resolve })
    await page.route(path + "/overrides", async (route) => {
      if (route.request().method() === "PUT") {
        await slow
        if (outcome === "failed") return route.fulfill({ status: 503, json: { title: "Try later", status: 503 } })
      }
      await route.fulfill({ json: { patches: [], revision: 1 } })
    })
    await page.goto(`/resources/${sampleIds.res.api}/settings`)
    await page.getByRole("link", { name: "Cluster options" }).click()
    await page.getByText("Advanced", { exact: true }).click()
    const editor = page.getByRole("textbox", { name: "Patches (JSON)" })
    await expect(editor).toHaveValue("[]")
    await editor.fill("{")
    await page.getByRole("button", { name: "Validate", exact: true }).click()
    await expect(page.getByText(/Not valid JSON/)).toBeVisible()
    await editor.fill("[ ]")
    const save = page.getByRole("button", { name: "Save patches" })
    const request = page.waitForRequest((req) => req.method() === "PUT" && req.url().endsWith("/overrides"))
    await save.click()
    expect((await request).postDataJSON()).toEqual({ patches: [] })
    await editor.fill("[{}]")
    release()
    const message = outcome === "failed" ? "Couldn’t save patches" : "Patches saved"
    await expect(page.getByText(message, { exact: true })).toBeVisible()
    await expect(page.getByText("These patches can’t be used")).toHaveCount(0)
    await expect(save).toBeEnabled()
    await expect(editor).toHaveValue("[{}]")
  })
}
