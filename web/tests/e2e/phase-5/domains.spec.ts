import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Domains (Phase 5) against the real API: the resource Domains tab, the instance Domains settings (panel domain,
// installer’s address, generated addresses), an environment's generated domains and a server's edge routing. There is no
// agent in this suite, so routing pushes stay pending ("Applying") or fail honestly.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-5")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-p5-host")
let projectId = ""
let production = ""
let webId = ""

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("storefront"), environments: ["production"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  production = detail.environments.find((env) => env.slug === "production")!.id
  webId = (
    await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
      kind: "app",
      name: "web",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 80 }, { container_port: 9090 }] },
    })
  ).id
  // One domain with every option, straight through the API.
  await owner.send("POST", `/resources/${webId}/domains`, {
    hostname: "shop.larchwood.dev",
    www_redirect: "none",
    ip_allowlist: ["203.0.113.0/24"],
    rate_limit: { average: 20, burst: 50 },
    basic_auth: [{ username: "ops", password: "quiet meadow pebble" }],
    response_headers: { "X-Frame-Options": "DENY" },
  })
  await owner.dispose()
})

test("Domains tab: list, add with options, field errors, edit and remove", async ({ page }) => {
  await open(page, `/resources/${webId}/domains`)
  const table = page.getByRole("table", { name: "Domains of web" })
  await expect(table.getByRole("row", { name: /shop\.larchwood\.dev/ })).toContainText("password prompt (1)")
  await expect(table.getByRole("row", { name: /shop\.larchwood\.dev/ })).toContainText("1 allowed range")
  await review(page, "domains-tab", shots)

  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  await dialog.getByLabel("Domain", { exact: true }).fill("larchwood.dev")
  await dialog.getByLabel("Path prefix").fill("/api")
  await dialog.getByRole("switch", { name: "Remove the prefix" }).click()
  await dialog.getByLabel("Port in the app").click()
  await page.getByRole("option", { name: "9090" }).click()
  await dialog.getByText("Passwords, IP addresses and limits", { exact: true }).click()
  await dialog.getByLabel("Allowed IP addresses").fill("not-an-address")
  await review(page, "domains-add-dialog", shots)
  await dialog.getByRole("button", { name: "Add domain" }).click()
  await expect(dialog.getByText(/Enter an IP address or range/)).toBeVisible()
  await dialog.getByLabel("Allowed IP addresses").fill("")
  await dialog.getByRole("button", { name: "Add domain" }).click()
  await expect(dialog).toBeHidden()
  const added = table.getByRole("row", { name: /larchwood\.dev\/api/ })
  await expect(added).toContainText("9090")
  await expect(added).toContainText("prefix removed")

  // The same name and path again is refused with the reason on the field.
  await page.getByRole("button", { name: "Add domain" }).click()
  const again = page.getByRole("dialog", { name: "Add domain" })
  await again.getByLabel("Domain", { exact: true }).fill("shop.larchwood.dev")
  await again.getByRole("button", { name: "Add domain" }).click()
  await expect(again.getByText(/already in use/)).toBeVisible()
  await again.getByRole("button", { name: "Cancel" }).click()

  // Edit: basic auth users keep their password unless a new one is typed.
  await table.getByRole("row", { name: /shop\.larchwood\.dev/ }).getByRole("button", { name: /Actions for shop\.larchwood\.dev/ }).click()
  await page.getByRole("menuitem", { name: "Edit…" }).click()
  const edit = page.getByRole("dialog", { name: "Edit shop.larchwood.dev" })
  await expect(edit.getByLabel("Password for ops")).toHaveAttribute("placeholder", "Unchanged")
  await review(page, "domains-edit-dialog", shots)
  await edit.getByRole("button", { name: "Cancel" }).click()

  await added.getByRole("button", { name: /Actions for larchwood\.dev\/api/ }).click()
  await page.getByRole("menuitem", { name: "Remove…" }).click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove domain" }).click()
  await expect(added).toBeHidden()
})

test("Kubeify settings: dashboard address, installer’s address guard and generated addresses", async ({ page }) => {
  await open(page, "/settings/instance/domains")
  await expect(page.getByRole("heading", { level: 1, name: "Addresses" })).toBeVisible()
  await page.getByLabel("Address", { exact: true }).fill("kubeify.larchwood.dev")
  await page.getByRole("button", { name: "Save dashboard address" }).click()
  await page.getByText("Installer’s address", { exact: true }).click()
  await expect(page.getByText("The installer’s address still serves the dashboard")).toBeVisible()
  // Turning off the installer’s address needs a passing check first.
  await expect(page.getByRole("button", { name: "Turn off installer’s address" })).toHaveAttribute("aria-disabled", "true")
  await page.getByLabel("Domain for generated addresses").fill("apps.larchwood.dev")
  // Apps other suites left waiting for a name (an environment that publishes every app) would be published by the
  // base: then saving asks first, naming how many.
  const owner = await Api.as(ownerStatePath, baseURL)
  const waiting = (await owner.get<{ preview_base_domain: string | null; would_publish: { base: { resources: number } } }>("/instance/routing")).would_publish.base.resources
  await owner.dispose()
  await page.getByRole("button", { name: "Save generated addresses" }).click()
  if (waiting > 0) await page.getByRole("alertdialog").getByRole("button", { name: "Save and publish" }).click()
  await expect(page.getByRole("button", { name: "Save generated addresses" })).toHaveCount(0)
  await review(page, "settings-domains", shots)
  // An app's domain cannot become the panel domain.
  await page.getByLabel("Address", { exact: true }).fill("shop.larchwood.dev")
  await page.getByRole("button", { name: "Save dashboard address" }).click()
  await expect(page.getByRole("region", { name: "Dashboard address" }).getByText(/An app uses “shop\.larchwood\.dev”/)).toBeVisible()
  // Clean up: no panel domain for later suites.
  await page.getByLabel("Address", { exact: true }).fill("")
  await page.getByRole("button", { name: "Save dashboard address" }).click()
  await expect(page.getByText("The installer’s address still serves the dashboard")).toBeHidden()
})

// Decision n56: every app is private until someone publishes it. Even an environment created after the wildcard
// base exists starts with generated names off; the empty Domains tab says the app is private, shows the address
// other resources use, and publishes it in one click. The projects list says honestly what runs.
test("Domains tab: a private app gets a generated name in one click", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const staging = (await owner.send<{ id: string }>("POST", `/projects/${projectId}/environments`, { name: "staging" })).id
  expect(await owner.get(`/environments/${staging}/routing`)).toEqual({ auto_domains: false, base_available: true })
  const appId = (
    await owner.send<{ id: string }>("POST", `/environments/${staging}/resources`, {
      kind: "app",
      name: "backoffice",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 8080 }] },
    })
  ).id
  await owner.dispose()
  await open(page, `/resources/${appId}/domains`)
  const domains = page.getByRole("region", { name: "Domains" })
  await expect(domains.getByText(/^Private\. Only other apps in staging can reach backoffice/)).toBeVisible()
  await expect(domains.getByText("backoffice:8080", { exact: true })).toBeVisible()
  // One row of actions, one primary; no edge status while the app has no names.
  const generate = domains.getByRole("button", { name: "Generate domain" })
  const custom = domains.getByRole("button", { name: "Add custom domain" })
  await expect(generate).toHaveClass(/primary/)
  await expect(custom).not.toHaveClass(/primary/)
  await expect(generate.locator("xpath=..").getByRole("button")).toHaveCount(2)
  await expect(domains.getByText("Applying", { exact: true })).toHaveCount(0)
  await review(page, "domains-private", shots)
  await domains.getByRole("button", { name: "Generate domain" }).click()
  const row = page.getByRole("table", { name: "Domains of backoffice" }).getByRole("row", { name: /^backoffice-staging-.*\.apps\.larchwood\.dev/ })
  await expect(row).toContainText("Generated name")
  // The page header shows the new public address in place of "Private".
  await expect(page.getByRole("link", { name: /^backoffice-staging-.*\.apps\.larchwood\.dev/ }).first()).toBeVisible()

  await open(page, "/projects")
  const projects = page.getByRole("table", { name: "Projects" })
  await expect(projects.getByRole("columnheader", { name: "Status" })).toBeVisible()
  await expect(projects.getByRole("row", { name: /storefront/ }).first()).toContainText("Not deployed yet")
})

test("environment settings: generated domains; server settings: edge routing", async ({ page }) => {
  await open(page, `/projects/${projectId}/environments/${production}?tab=domains`)
  const toggle = page.getByRole("switch", { name: "Publish every app under a generated name" })
  await expect(toggle).not.toBeChecked()
  await toggle.click()
  await expect(toggle).toBeChecked()
  await review(page, "environment-domains", shots)
  await toggle.click()
  await expect(toggle).not.toBeChecked()

  await open(page, `/servers/${serverId}/settings`)
  const section = page.getByRole("region", { name: "Web traffic" })
  await expect(section).toBeVisible()
  await section.getByLabel("Public address").fill("198.51.99.40")
  await section.getByRole("button", { name: "Save address" }).click()
  await expect(section.getByRole("button", { name: "Save address" })).toHaveCount(0)
  await review(page, "server-routing", shots)
})

// A published host port makes an app public at the server's address with no domain: the Domains tab, the page
// header and the Overview say so instead of "Private".
test("Domains tab: a published port is public, not private", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const hostPort = 20_000 + Math.floor(Math.random() * 9_000)
  const appId = (
    await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
      kind: "app",
      name: unique("relay"),
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 80, publish: { host_port: hostPort } }] },
    })
  ).id
  await owner.dispose()
  await open(page, `/resources/${appId}/domains`)
  const domains = page.getByRole("region", { name: "Domains" })
  await expect(domains.getByText(new RegExp(`^Public on port ${hostPort}\\. Anyone who can reach ${serverName}’s address`))).toBeVisible()
  await expect(domains.getByText(/Only other apps in/)).toHaveCount(0)
  await expect(page.getByText(`Public on port ${hostPort}`, { exact: true }).first()).toBeVisible()
  await open(page, `/resources/${appId}`)
  await expect(page.getByText(new RegExp(`^Public on port ${hostPort} \\(at ${serverName}’s address`))).toBeVisible()
})

// A compose stack whose service runs on the host's network is public at the server's address, though the stack's
// own spec says nothing about it: the server resolves it from the services (the runtime policy may allow it; the
// file is set directly here, as an org with host networking allowed would have it).
test("Domains tab: a compose service on the host's network is public", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const appId = (
    await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
      kind: "app",
      name: unique("monitor"),
      placement: { server_id: serverId },
      spec: { source: { type: "compose", inline: "services:\n  web:\n    image: nginx\n    ports: ['80']\n" } },
    })
  ).id
  sql(
    `UPDATE resources SET spec = jsonb_set(spec, '{source,inline}', to_jsonb('services:\n  web:\n    image: nginx\n  agent:\n    image: agent\n    network_mode: host\n'::text)) WHERE id = '${appId}'`,
  )
  expect((await owner.get<{ exposure: unknown }>(`/resources/${appId}`)).exposure).toEqual({ kind: "public-host-network", domain: null, ports: [], services: ["agent"] })
  await owner.dispose()
  await open(page, `/resources/${appId}/domains`)
  const domains = page.getByRole("region", { name: "Domains" })
  await expect(domains.getByText(new RegExp(`^Public \\(uses the server’s network\\)\\. The agent service shares the server’s network, so every port it listens on is open at ${serverName}’s address`))).toBeVisible()
  await expect(domains.getByText(/Only other apps in/)).toHaveCount(0)
  await expect(page.getByText("Public (uses the server’s network)", { exact: true }).first()).toBeVisible()
})

// Generating a name can be undone from its toast: the name is removed and the app is private again.
test("Domains tab: undo a generated name", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const appId = (
    await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
      kind: "app",
      name: "drafts",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 8080 }] },
    })
  ).id
  await open(page, `/resources/${appId}/domains`)
  const domains = page.getByRole("region", { name: "Domains" })
  await domains.getByRole("button", { name: "Generate domain" }).click()
  const table = page.getByRole("table", { name: "Domains of drafts" })
  await expect(table.getByRole("row", { name: /^drafts-production-/ })).toBeVisible()
  await page.getByRole("button", { name: "Undo" }).click()
  await expect(domains.getByText(/^Private\. Only other apps in production can reach drafts/)).toBeVisible()
  expect((await owner.get<{ domains: unknown[] }>(`/resources/${appId}/domains`)).domains).toEqual([])
  await owner.dispose()
})

// No base for generated names: an instance admin turns on sslip.io names right from the Domains tab, which makes
// "Generate domain" available (the server's public address was set above). It also names every app already waiting
// for one, here in an environment that publishes every app: the tab says so and asks first.
test("Domains tab: an instance admin turns on sslip.io names, after a plain confirm", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const before = await owner.get<{ preview_base_domain: string | null; sslip_enabled: boolean }>("/instance/routing")
  await owner.send("PUT", "/instance/routing", { preview_base_domain: "", sslip_enabled: false })
  try {
    // Another project whose environment publishes every app, switched on while there's no base: its app waits.
    const org = await defaultOrg(owner)
    const waitingProject = await owner.send<{ project: { id: string; slug: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("ledger"), environments: ["production"] })
    const waitingEnv = (await owner.get<{ environments: { id: string }[] }>(`/projects/${waitingProject.project.id}`)).environments[0]!.id
    await owner.send("PUT", `/environments/${waitingEnv}/routing`, { auto_domains: true })
    const waitingApp = await owner.send<{ id: string; slug: string }>("POST", `/environments/${waitingEnv}/resources`, {
      kind: "app",
      name: "ledger-api",
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 8080 }] },
    })
    const appId = (
      await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
        kind: "app",
        name: "notes",
        placement: { server_id: serverId },
        spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 3000 }] },
      })
    ).id
    await open(page, `/resources/${appId}/domains`)
    const domains = page.getByRole("region", { name: "Domains" })
    await expect(domains.getByText(/turning them on publishes \d+ apps? in \d+ environments? now\./)).toBeVisible()
    await expect(domains.getByRole("button", { name: "Generate domain" })).toHaveCount(0)
    // The example is the name this app would get: <resource>-<environment>-<project>.
    const storefront = (await owner.get<{ project: { slug: string } }>(`/projects/${projectId}`)).project.slug
    await expect(domains.getByText(`notes-production-${storefront}.203-0-113-7.sslip.io`, { exact: true })).toBeVisible()
    const useSslip = domains.getByRole("button", { name: "Use instant addresses (sslip.io)" })
    await expect(useSslip).toHaveClass(/primary/)
    await expect(domains.getByRole("button", { name: "Add custom domain" })).not.toHaveClass(/primary/)
    await expect(useSslip.locator("xpath=..").getByRole("button")).toHaveCount(2)
    await review(page, "domains-no-base-admin", shots)
    await domains.getByRole("button", { name: "Use instant addresses (sslip.io)" }).click()
    const confirm = page.getByRole("alertdialog")
    await expect(confirm.getByRole("heading", { name: /^Make \d+ apps? public now\?$/ })).toBeVisible()
    await expect(confirm).toContainText(`${waitingProject.project.slug} / production / ${waitingApp.slug}`)
    // Cancel changes nothing.
    await confirm.getByRole("button", { name: "Cancel" }).click()
    await expect(confirm).toBeHidden()
    expect((await owner.get<{ sslip_enabled: boolean }>("/instance/routing")).sslip_enabled).toBe(false)
    await domains.getByRole("button", { name: "Use instant addresses (sslip.io)" }).click()
    await page.getByRole("alertdialog").getByRole("button", { name: "Use instant addresses" }).click()
    await expect(domains.getByRole("button", { name: "Generate domain" })).toBeVisible()
    expect((await owner.get<{ sslip_enabled: boolean }>("/instance/routing")).sslip_enabled).toBe(true)
    // This app stays private; the waiting one gets its name within seconds.
    expect((await owner.get<{ domains: unknown[] }>(`/resources/${appId}/domains`)).domains).toEqual([])
    await expect
      .poll(async () => (await owner.get<{ domains: { hostname: string }[] }>(`/resources/${waitingApp.id}/domains`)).domains.map((d) => d.hostname), { timeout: 30_000 })
      .toEqual([expect.stringMatching(/^ledger-api-production-.*\.sslip\.io$/)])
  } finally {
    await owner.send("PUT", "/instance/routing", { preview_base_domain: before.preview_base_domain ?? "", sslip_enabled: before.sslip_enabled })
    await owner.dispose()
  }
})
