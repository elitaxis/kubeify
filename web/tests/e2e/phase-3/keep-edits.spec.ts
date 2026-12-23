import { randomUUID } from "node:crypto"
import { expect, test, type Page, type Route } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { settledPage } from "../support/ui"

// The settings of one app are many forms over one stored spec: saving one keeps what the others stored and what is
// still being typed in them.
test.describe.configure({ mode: "default" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("edits-host")

interface Stored {
  description: string
  spec: { replicas?: number; pre_deploy?: { command: string[] } | null }
}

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

async function openSettings(page: Page): Promise<string> {
  const id = await withOwner(async (owner) => {
    const org = await defaultOrg(owner)
    const created = await owner.send<{ environments: { id: string }[] }>("POST", `/orgs/${org.id}/projects`, { name: unique("edits"), environments: ["production"] })
    const app = await owner.send<{ id: string }>("POST", `/environments/${created.environments[0]!.id}/resources`, {
      kind: "app",
      name: "shop",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" } },
    })
    return app.id
  })
  await page.goto(`/resources/${id}/settings`)
  await settledPage(page)
  return id
}

const stored = (id: string) => withOwner((owner) => owner.get<Stored>(`/resources/${id}`))
const section = (page: Page, name: string) => page.getByRole("region", { name, exact: true })
const copies = (page: Page) => section(page, "Copies and limits").getByLabel("Copies", { exact: true })
const before = (page: Page) => section(page, "Commands").getByLabel("Before a deploy")
const save = (page: Page, name: string) => section(page, name).getByRole("button", { name: "Save", exact: true })
const saved = (page: Page, name: string) => section(page, name).getByText("Saved", { exact: true })

test("two sections saved at once are both stored", async ({ page }) => {
  const id = await openSettings(page)
  await copies(page).fill("3")
  await before(page).fill("echo ready")
  // Slow enough that the second save starts before the first is answered.
  await page.route(`**/api/v1/resources/${id}`, async (route: Route) => {
    if (route.request().method() === "PATCH") await new Promise((resolve) => setTimeout(resolve, 600))
    await route.continue()
  })
  await save(page, "Copies and limits").click()
  await save(page, "Commands").click()
  await expect(saved(page, "Copies and limits")).toBeVisible()
  await expect(saved(page, "Commands")).toBeVisible()
  const now = await stored(id)
  expect(now.spec.replicas).toBe(3)
  expect(now.spec.pre_deploy?.command).toEqual(["echo", "ready"])
  await page.reload()
  await expect(copies(page)).toHaveValue("3")
  await expect(before(page)).toHaveValue("echo ready")
})

test("a save is made on what is stored, not on what the page loaded", async ({ page }) => {
  const id = await openSettings(page)
  await withOwner(async (owner) => {
    const { spec } = await owner.get<Stored>(`/resources/${id}`)
    await owner.send("PATCH", `/resources/${id}`, { spec: { ...spec, replicas: 4 } })
  })
  await before(page).fill("echo later")
  await save(page, "Commands").click()
  await expect(saved(page, "Commands")).toBeVisible()
  expect((await stored(id)).spec.replicas).toBe(4)
  // The section nobody touched shows what is stored now.
  await expect(copies(page)).toHaveValue("4")
})

test("saving one section keeps the edits in another, and typing on during a save is kept", async ({ page }) => {
  const id = await openSettings(page)
  await copies(page).fill("5")
  await before(page).fill("echo one")
  await save(page, "Commands").click()
  await expect(saved(page, "Commands")).toBeVisible()
  await expect(copies(page)).toHaveValue("5")
  await expect(save(page, "Copies and limits")).toBeVisible()
  await save(page, "Copies and limits").click()
  await expect(saved(page, "Copies and limits")).toBeVisible()

  const description = section(page, "Name and description").getByLabel("Description")
  let release = () => {}
  const held = new Promise<void>((resolve) => (release = resolve))
  await page.route(`**/api/v1/resources/${id}`, async (route: Route) => {
    if (route.request().method() === "PATCH") await held
    await route.continue()
  })
  await description.fill("first")
  await save(page, "Name and description").click()
  await description.press("End")
  await description.pressSequentially(" and more")
  release()
  await expect.poll(async () => (await stored(id)).description).toBe("first")
  await expect(save(page, "Name and description")).toBeEnabled()
  await expect(description).toHaveValue("first and more")
  await save(page, "Name and description").click()
  await expect(saved(page, "Name and description")).toBeVisible()
  expect(await stored(id)).toMatchObject({ description: "first and more", spec: { replicas: 5 } })
})

test("a command is typed word by word, quotes included", async ({ page }) => {
  const id = await openSettings(page)
  await before(page).pressSequentially(`sh -c "echo 'a b' && ./migrate up"`)
  await save(page, "Commands").click()
  await expect(saved(page, "Commands")).toBeVisible()
  expect((await stored(id)).spec.pre_deploy?.command).toEqual(["sh", "-c", "echo 'a b' && ./migrate up"])
  await page.reload()
  await expect(before(page)).toHaveValue(`sh -c "echo 'a b' && ./migrate up"`)
})

test("a save the server tidied up counts as saved", async ({ page }) => {
  const id = await openSettings(page)
  const about = section(page, "Name and description")
  await about.getByLabel("Description").fill("trimmed ")
  await save(page, "Name and description").click()
  await expect(saved(page, "Name and description")).toBeVisible()
  await expect(about.getByRole("button", { name: "Save", exact: true })).toHaveCount(0)
  expect((await stored(id)).description).toBe("trimmed")
})

for (const width of [1440, 390]) {
  test(`the list of settings marks the group it goes to, at ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await openSettings(page)
    const list = page.getByRole("navigation", { name: "Settings groups" })
    for (const name of ["What it runs", "Traffic and health", "Scheduled jobs", "Delete", "Basics"]) {
      await list.getByRole("link", { name, exact: true }).click()
      await expect(list.locator('a[aria-current="true"]')).toHaveText(name)
      await expect(page.getByRole("heading", { level: 2, name, exact: true })).toBeInViewport()
    }
    if (width < 900) return
    // Its first link isn't under the top bar.
    await page.mouse.wheel(0, 1500)
    await expect(list.locator('a[aria-current="true"]')).not.toHaveText("Basics")
    await list.getByRole("link", { name: "Basics", exact: true }).click()
    await expect(list.locator('a[aria-current="true"]')).toHaveText("Basics")
  })
}
