import { randomUUID } from "node:crypto"
import { expect, test, type Page, type Response } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { expectAccessibleInBothThemes, settledPage } from "../support/ui"

// Tailscale-only names and projects (decision n94) against the real API, nothing mocked: the screens and the API agree
// on requests, on what a refusal looks like and on what a name's access is. The server has no agent; what an agent
// would say about Tailscale is put into the database.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-ts-host")
const ADDRESSES = ["100.101.102.103", "fd7a:115c:a1e0::1234:5678"]
let projectId = ""
let production = ""
let webId = ""
let apiId = ""
const image = "mirror.gcr.io/library/nginx:1.29-alpine"

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

const answered = (page: Page, method: string, path: string): Promise<Response> =>
  page.waitForResponse((response) => response.request().method() === method && new URL(response.url()).pathname === `/api/v1${path}`)

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at, agent_capabilities) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now(), '{routing_mesh_ingress,routing_tailscale_ingress}')`,
  )
  sql(`INSERT INTO server_tailscale (server_id, state, version, addresses, dns_name) VALUES ('${serverId}', 'ready', '1.98.1', '{${ADDRESSES.join(",")}}', 'host.tail1a2b3.ts.net')`)
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string }; environments: { id: string }[] }>("POST", `/orgs/${org.id}/projects`, { name: unique("backoffice"), environments: ["production"] })
  projectId = created.project.id
  production = created.environments[0]!.id
  const app = (name: string, ports: unknown[]) =>
    owner.send<{ id: string }>("POST", `/environments/${production}/resources`, { kind: "app", name, placement: { server_id: serverId }, spec: { source: { type: "image", image }, ports } })
  webId = (await app("web", [{ container_port: 80 }])).id
  apiId = (await app("worker", [{ container_port: 8080, publish: {} }])).id
  await owner.send("POST", `/resources/${webId}/domains`, { hostname: "www.larchwood-ts.dev" })
  await owner.dispose()
})

test("a main server that is gone for good: refused until an admin marks it as gone, and it counts again when it reports in", async ({ page }) => {
  const main = randomUUID()
  const name = unique("e2e-old-main")
  sql(
    `INSERT INTO servers (id, name, status, hostname, is_control_plane, agent_version, last_seen_at) VALUES ('${main}', '${name}', 'offline', '${name}', TRUE, '1.0.0', now() - interval '3 days')`,
  )
  try {
    await open(page, `/resources/${webId}/domains`)
    await page.getByRole("button", { name: "Add domain" }).click()
    const add = page.getByRole("dialog", { name: "Add domain" })
    await add.getByLabel("Domain", { exact: true }).fill("early.larchwood-ts.dev")
    await add.getByRole("radio", { name: "Tailscale only" }).click()
    await add.getByRole("button", { name: "Add domain" }).click()
    await expect(add).toContainText(name)
    await expect(add).toContainText("mark it as gone in its settings")
    await add.getByRole("button", { name: "Cancel" }).click()

    await open(page, `/servers/${main}/settings`)
    await page.getByRole("button", { name: "Mark as gone…" }).click()
    const dialog = page.getByRole("dialog", { name: `Mark ${name} as gone?` })
    await expect(dialog).toContainText("can’t open your Tailscale-only domains to the internet")
    const submit = dialog.getByRole("button", { name: "Mark as gone" })
    await expect(submit).toBeDisabled()
    await dialog.getByLabel("Why won’t it come back?").fill("The machine burned down.")
    await dialog.getByLabel(`Type ${name} to confirm`).fill(name)
    await expectAccessibleInBothThemes(page)
    const answer = answered(page, "POST", `/servers/${main}/declare-gone`)
    await submit.click()
    expect(await (await answer).json()).toMatchObject({ gone: { reason: "The machine burned down." } })
    await expect(dialog).toBeHidden()
    await expect(page.getByText("Marked as gone for good")).toBeVisible()
    await expect(page.getByRole("button", { name: "Mark as gone…" })).toHaveCount(0)

    sql(`UPDATE servers SET last_seen_at = now() WHERE id = '${main}'`)
    await open(page, `/servers/${main}/settings`)
    await expect(page.getByRole("button", { name: "Mark as gone…" })).toBeVisible()
    await expect(page.getByText("Marked as gone for good")).toHaveCount(0)
  } finally {
    sql(`DELETE FROM servers WHERE id = '${main}'`)
  }
})

test("a Tailscale-only domain: the real answer reaches the form, the table and the overview", async ({ page }) => {
  await open(page, `/resources/${webId}/domains`)
  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  await dialog.getByLabel("Domain", { exact: true }).fill("ops.larchwood-ts.dev")
  await dialog.getByRole("radio", { name: "Tailscale only" }).click()
  const needs = dialog.getByLabel("What a Tailscale-only name needs")
  for (const address of ADDRESSES) await expect(needs.getByText(address, { exact: true })).toBeVisible()
  const check = answered(page, "POST", `/resources/${webId}/domains/dns-check`)
  await dialog.getByRole("button", { name: "Check DNS" }).click()
  expect((await (await check).json()) as object).toMatchObject({ expected: ADDRESSES })
  const post = answered(page, "POST", `/resources/${webId}/domains`)
  await dialog.getByRole("button", { name: "Add domain" }).click()
  const answer = await post
  expect(answer.status()).toBe(201)
  expect(await answer.json()).toMatchObject({ access: "tailscale", effective_access: "tailscale", access_source: "domain", access_problem: null })
  await expect(dialog).toBeHidden()
  const table = page.getByRole("table", { name: "Domains of web" })
  await expect(table.getByRole("row", { name: /ops\.larchwood-ts\.dev/ })).toContainText("Tailscale only")
  await expect(table.getByRole("row", { name: /www\.larchwood-ts\.dev/ })).not.toContainText("Tailscale only")

  // Another path of the name with the other access: the API's own refusal shows at the choice.
  await page.getByRole("button", { name: "Add domain" }).click()
  await dialog.getByLabel("Domain", { exact: true }).fill("ops.larchwood-ts.dev")
  await dialog.getByLabel("Path prefix").fill("/v2")
  await dialog.getByRole("radio", { name: "Public" }).click()
  const refusal = answered(page, "POST", `/resources/${webId}/domains`)
  await dialog.getByRole("button", { name: "Add domain" }).click()
  const refused = await refusal
  expect(refused.status()).toBe(422)
  expect(await refused.json()).toMatchObject({ code: "invalid_input", errors: [{ field: "access", code: "tailscale_mixed_access" }] })
  await expect(dialog.getByText("Every path of a domain needs the same access.", { exact: false }).first()).toBeVisible()
  await dialog.getByRole("button", { name: "Cancel" }).click()

  // The server stops reporting Tailscale as usable: the name says so.
  sql(`UPDATE server_tailscale SET state = 'logged_out' WHERE server_id = '${serverId}'`)
  await open(page, `/resources/${webId}/domains`)
  await expect(table.getByRole("row", { name: /ops\.larchwood-ts\.dev/ })).toContainText("Can’t be reached now")
  await expect(page.locator("[data-notice]", { hasText: `Tailscale isn’t running on ${serverName}` })).toBeVisible()
  sql(`UPDATE server_tailscale SET state = 'ready' WHERE server_id = '${serverId}'`)
  await open(page, `/servers/${serverId}`)
  await expect(page.getByRole("region", { name: "Tailscale", exact: true })).toContainText("Ready, version 1.98.1")
})

test("the project's switch: a real blocker, cleared on the page it links to, on, and off again", async ({ page }) => {
  await open(page, `/projects/${projectId}/settings`)
  const section = page.getByRole("region", { name: "Who can open it" })
  const toggle = section.getByRole("switch", { name: "Tailscale only" })
  await toggle.click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog.getByRole("list", { name: "No longer on the internet" })).toHaveText("www.larchwood-ts.dev")
  const refusal = answered(page, "PATCH", `/projects/${projectId}`)
  await dialog.getByRole("button", { name: "Turn on Tailscale only" }).click()
  const refused = await refusal
  expect(refused.status()).toBe(409)
  expect(refused.headers()["content-type"]).toContain("application/problem+json")
  expect(await refused.json()).toMatchObject({
    code: "conflict",
    reason: "project_has_public_access",
    blockers: [{ resource_id: apiId, resource_name: "worker", kind: "port", detail: "It publishes port 8080/tcp on the server." }],
  })
  await expect(dialog).toBeHidden()
  await expect(toggle).not.toBeChecked()
  const blockers = section.getByRole("list", { name: "Turn off first" })
  await expect(blockers.getByRole("listitem")).toHaveCount(1)
  await expect(blockers).toContainText("It publishes port 8080/tcp on the server.")

  // Cleared where the page sends you.
  await blockers.getByRole("link", { name: "worker" }).click()
  await expect(page).toHaveURL(new RegExp(`/resources/${apiId}/settings#ports-title$`))
  const ports = page.getByRole("region", { name: "Ports" })
  await ports.getByRole("checkbox", { name: "Open to the internet" }).click()
  const saved = answered(page, "PATCH", `/resources/${apiId}`)
  await ports.getByRole("button", { name: /^Save/ }).click()
  expect((await saved).status()).toBe(200)

  await open(page, `/projects/${projectId}/settings`)
  await toggle.click()
  const on = answered(page, "PATCH", `/projects/${projectId}`)
  await dialog.getByRole("button", { name: "Turn on Tailscale only" }).click()
  expect(await (await on).json()).toMatchObject({ tailscale_only: true })
  await expect(toggle).toBeChecked()
  await expect(blockers).toHaveCount(0)
  // The server has no agent, so nobody confirmed that it stopped answering the public name. Every page says so until
  // it does (here: in the database, what a confirmed push leaves there).
  await expect(section.locator('[data-notice][data-tone="danger"]')).toContainText("www.larchwood-ts.dev may still be open to the internet")
  await expect(section.locator('[data-notice][data-tone="danger"]')).toContainText(`${serverName} hasn’t confirmed the change yet`)
  await open(page, `/resources/${webId}/domains`)
  const www = page.getByRole("table", { name: "Domains of web" }).getByRole("row", { name: /www\.larchwood-ts\.dev/ })
  await expect(www).toContainText("May still be open to the internet")
  sql(`UPDATE server_routing SET applied_revision = revision, names_revision = revision, document_names = '{}', public_names = '{}' WHERE server_id = '${serverId}'`)
  // The page asks again by itself.
  await expect(www).not.toContainText("May still be open", { timeout: 20_000 })

  // Every name is private by the project, and opening something is refused the way the docs say.
  await open(page, `/resources/${webId}/domains`)
  await expect(page.getByRole("table", { name: "Domains of web" }).getByRole("row", { name: /www\.larchwood-ts\.dev/ })).toContainText("Tailscale only")
  const owner = Api.forPage(page)
  const list = await owner.get<{ domains: { hostname: string; access: string; effective_access: string; access_source: string }[] }>(`/resources/${webId}/domains`)
  expect(list.domains.find((item) => item.hostname === "www.larchwood-ts.dev")).toMatchObject({ access: "public", effective_access: "tailscale", access_source: "project" })
  const { status, body } = await page.evaluate(
    async ({ env, spec }) => {
      const csrf = document.cookie.split("; ").find((part) => part.includes("kubeify_csrf="))?.split("=")[1] ?? ""
      const response = await fetch(`/api/v1/environments/${env}/resources`, { method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrf }, body: JSON.stringify(spec) })
      return { status: response.status, body: (await response.json()) as object }
    },
    { env: production, spec: { kind: "app", name: "opened", placement: { server_id: serverId }, spec: { source: { type: "image", image }, ports: [{ container_port: 80, publish: {} }] } } },
  )
  expect(status).toBe(409)
  expect(body).toMatchObject({ code: "conflict", reason: "project_tailscale_only", kind: "port" })
  await open(page, `/resources/${apiId}/settings`)
  await expect(ports.getByRole("checkbox", { name: "Open to the internet" })).toBeDisabled()

  // Off: says which name becomes public, and which one stays by its own choice.
  await open(page, `/projects/${projectId}/settings`)
  await toggle.click()
  await expect(dialog.getByRole("list", { name: "Becomes public" })).toHaveText("www.larchwood-ts.dev")
  await expect(dialog).toContainText("ops.larchwood-ts.dev stays Tailscale only by its own setting.")
  const off = answered(page, "PATCH", `/projects/${projectId}`)
  await dialog.getByRole("button", { name: "Make 1 name public" }).click()
  expect(await (await off).json()).toMatchObject({ tailscale_only: false })
  await expect(toggle).not.toBeChecked()
  const after = await owner.get<{ domains: { hostname: string; effective_access: string }[] }>(`/resources/${webId}/domains`)
  expect(Object.fromEntries(after.domains.map((item) => [item.hostname, item.effective_access]))).toEqual({ "ops.larchwood-ts.dev": "tailscale", "www.larchwood-ts.dev": "public" })
})
