import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { settledPage } from "../support/ui"

// Undo after a delete, against the real server: the thing comes back, and what restoring doesn't do is said. No agent
// here, so an app that ran has its deploy marked as served.
// One after another, so the server is added once.
test.describe.configure({ mode: "default" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("undo-host")

const toasts = (page: Page) => page.locator('[data-slot="toast"]')

test.beforeAll(() => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
})

async function withOwner<T>(work: (owner: Api) => Promise<T>): Promise<T> {
  const owner = await Api.as(ownerStatePath, baseURL)
  try {
    return await work(owner)
  } finally {
    await owner.dispose()
  }
}

const newProject = (name: string) =>
  withOwner(async (owner) => {
    const org = await defaultOrg(owner)
    const created = await owner.send<{ project: { id: string }; environments: { id: string }[] }>("POST", `/orgs/${org.id}/projects`, { name, environments: ["production"] })
    return { projectId: created.project.id, environmentId: created.environments[0]!.id }
  })

const newApp = (environmentId: string, name: string, { ran = false } = {}) =>
  withOwner(async (owner) => {
    const { id } = await owner.send<{ id: string }>("POST", `/environments/${environmentId}/resources`, {
      kind: "app",
      name,
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" } },
    })
    if (ran) {
      const deploy = await owner.send<{ id: string }>("POST", `/resources/${id}/deploy`, {}, 202)
      sql(`UPDATE deployments SET state = 'succeeded', finished_at = now() WHERE id = '${deploy.id}'`)
      sql(`UPDATE resources SET current_deployment_id = '${deploy.id}' WHERE id = '${id}'`)
    }
    return id
  })

async function confirmDelete(page: Page, button: string, slug: string) {
  await page.getByRole("button", { name: button, exact: true }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill(slug)
  await confirm.getByRole("button", { name: button, exact: true }).click()
  await expect(confirm).toBeHidden()
}

async function deleteApp(page: Page, id: string, name: string, projectId: string) {
  await page.goto(`/resources/${id}/settings`)
  await settledPage(page)
  await confirmDelete(page, "Delete app", name)
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}`))
}

const undo = (page: Page, name: string) => toasts(page).filter({ hasText: `Deleted ${name}` }).getByRole("button", { name: "Undo" })

test("Undo brings a deleted project back to the list", async ({ page }) => {
  const name = unique("plum")
  const { projectId } = await newProject(name)
  await page.goto(`/projects/${projectId}/settings`)
  await settledPage(page)
  await confirmDelete(page, "Delete project", name)
  await expect(page).toHaveURL(/\/projects$/)
  await settledPage(page)
  const listed = page.getByRole("main").getByRole("link", { name: new RegExp(name) })
  await expect(listed).toHaveCount(0)
  await undo(page, name).click()
  await expect(toasts(page).filter({ hasText: `Restored ${name}` })).toBeVisible()
  await listed.first().click()
  await expect(page.getByRole("heading", { level: 1, name: `${name}, production` })).toBeAttached()
})

test("Undo brings a deleted app back, opens it and says it has to be started", async ({ page }) => {
  const { projectId, environmentId } = await newProject(unique("quince"))
  const web = await newApp(environmentId, "web", { ran: true })
  await deleteApp(page, web, "web", projectId)
  await undo(page, "web").click()
  await expect(toasts(page).filter({ hasText: "Restored web" })).toContainText("Start it to put it back online.")
  await expect(page).toHaveURL(new RegExp(`/resources/${web}`))
  await expect(page.getByRole("heading", { level: 1, name: "web" })).toBeVisible()
  await expect(page.getByRole("main")).toContainText("Stopped")
  // It says so because that is what the server did, and Start is there.
  expect((await withOwner((owner) => owner.get<{ desired_state: string }>(`/resources/${web}`))).desired_state).toBe("stopped")
  await page.getByRole("button", { name: "More actions for web" }).click()
  await expect(page.getByRole("menuitem", { name: "Start", exact: true })).toBeVisible()
})

test("an app that never ran has to be deployed after Undo", async ({ page }) => {
  const { projectId, environmentId } = await newProject(unique("damson"))
  const draft = await newApp(environmentId, "draft")
  await deleteApp(page, draft, "draft", projectId)
  await undo(page, "draft").click()
  await expect(toasts(page).filter({ hasText: "Restored draft" })).toContainText("Deploy it to put it online.")
})

test("an Undo that can’t work says why and changes nothing", async ({ page }) => {
  const { projectId, environmentId } = await newProject(unique("medlar"))
  const web = await newApp(environmentId, "web")
  await deleteApp(page, web, "web", projectId)
  // Its short name is taken before Undo is pressed.
  await newApp(environmentId, "web")
  const answer = page.waitForResponse((response) => response.url().endsWith(`/resources/${web}/restore`))
  await undo(page, "web").click()
  expect((await answer).status()).toBe(409)
  const failed = toasts(page).filter({ hasText: "Couldn’t restore web" })
  await expect(failed).toBeVisible()
  await expect(failed).toContainText(/already|taken|in use/i)
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}`))
})
