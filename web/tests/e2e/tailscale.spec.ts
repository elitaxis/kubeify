import { expect, test, type Page } from "@playwright/test"
import { sampleIds } from "./support/sample-api"
import { ADDRESSES, API, domain, installTailscaleApi, loggedOut, WEB } from "./support/tailscale-api"
import { expectAccessibleInBothThemes, settledPage } from "./support/ui"

// Tailscale-only names and projects (decision n94) over sample answers: who can open a name is said wherever the name is,
// a name only the tailnet opens is never called public, and the project's switch asks before it changes anything.

const project = `/projects/${sampleIds.project}`

async function open(page: Page, address: string) {
  await page.goto(address)
  await settledPage(page)
}

async function noSidewaysScroll(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0)
}

test("domain dialog: Tailscale only gives the server's addresses and hides Cloudflare's proxy", async ({ page }) => {
  const api = await installTailscaleApi(page)
  await open(page, `/resources/${API}/domains`)
  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  await dialog.getByLabel("Domain", { exact: true }).fill("ops.larchwood.example")
  const who = dialog.getByRole("radiogroup", { name: "Who can open it" })
  const open_ = who.getByRole("radio", { name: "Public" })
  await expect(open_).toBeChecked()
  await expect(dialog.getByText("HTTPS and Cloudflare", { exact: true })).toBeVisible()
  await expect(dialog.getByText(ADDRESSES[0]!)).toHaveCount(0)

  // With the keyboard alone.
  await open_.focus()
  await page.keyboard.press("ArrowDown")
  await expect(who.getByRole("radio", { name: "Tailscale only" })).toBeChecked()
  const needs = dialog.getByLabel("What a Tailscale-only name needs")
  for (const address of ADDRESSES) await expect(needs.getByText(address, { exact: true })).toBeVisible()
  await expect(needs).toContainText("HTTPS needs a DNS provider or your own certificate")
  await expect(dialog).toContainText("point the name at ams-1’s Tailscale addresses")
  await expect(dialog.getByText("HTTPS and Cloudflare", { exact: true })).toHaveCount(0)
  await dialog.getByText("HTTPS", { exact: true }).last().click()
  await expect(dialog.getByRole("switch", { name: "Redirect HTTP to HTTPS" })).toBeVisible()
  await expect(dialog.getByRole("combobox", { name: "Cloudflare" })).toHaveCount(0)
  await expectAccessibleInBothThemes(page)

  // The DNS check compares the name with the Tailscale addresses.
  await dialog.getByRole("button", { name: "Check DNS" }).click()
  await expect(dialog.getByText("Points to Kubeify")).toBeVisible()
  expect(api.sent.pop()).toEqual([`POST /resources/${API}/domains/dns-check`, { hostname: "ops.larchwood.example", access: "tailscale" }])

  await dialog.getByRole("button", { name: "Add domain" }).click()
  await expect(dialog).toBeHidden()
  expect(api.sent).toEqual([[`POST /resources/${API}/domains`, expect.objectContaining({ hostname: "ops.larchwood.example", access: "tailscale", cloudflare_proxy: "auto" })]])
})

test("domain dialog: an instant address can't be Tailscale only, and a refusal shows at the choice", async ({ page }) => {
  const sslip = "web.203-0-113-7.sslip.io"
  await installTailscaleApi(page, { names: { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" }), domain(API, "www.larchwood.example"), domain(API, sslip, { kind: "generated" })] } })
  await open(page, `/resources/${API}/domains`)
  await page.getByRole("button", { name: `Actions for ${sslip}` }).click()
  await page.getByRole("menuitem", { name: "Edit…" }).click()
  const edit = page.getByRole("dialog", { name: `Edit ${sslip}` })
  await expect(edit.getByRole("radio", { name: "Tailscale only" })).toBeDisabled()
  await expect(edit).toContainText("Instant addresses (sslip.io) are always public")
  await edit.getByRole("button", { name: "Cancel" }).click()
  await expect(edit).toBeHidden()
  await page.route(`**/api/v1/resources/${API}/domains`, (route) =>
    route.request().method() === "POST"
      ? route.fulfill({
          status: 422,
          contentType: "application/problem+json",
          json: { type: "about:blank", title: "Invalid", status: 422, code: "invalid_input", errors: [{ field: "access", code: "mixed_access", message: "Another path of this name is public." }] },
        })
      : route.fallback(),
  )
  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  const name = dialog.getByLabel("Domain", { exact: true })
  const tailscale = dialog.getByRole("radio", { name: "Tailscale only" })
  // Another path of a name starts from who can open that name already.
  await name.fill("api.larchwood.example")
  await expect(tailscale).toBeChecked()
  await expect(dialog).toContainText("Every path of api.larchwood.example opens for the same people.")
  await name.fill("www.larchwood.example")
  await expect(tailscale).not.toBeChecked()
  await tailscale.click()
  await dialog.getByRole("button", { name: "Add domain" }).click()
  await expect(dialog.getByText("Another path of this name is public.")).toBeVisible()
})

test("domains table and header: who can open each name, and what to do when nobody can", async ({ page }) => {
  await installTailscaleApi(page, { tailscale: loggedOut, names: { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" }), domain(API, "ops.larchwood.example", { access: "tailscale" })] } })
  await open(page, `/resources/${API}/domains`)
  const table = page.getByRole("table", { name: "Domains of api" })
  const row = table.getByRole("row", { name: /api\.larchwood\.example/ })
  await expect(row).toContainText("Tailscale only")
  await expect(row).toContainText("Can’t be reached now")
  // Said once, with the names it is about: one server is behind them all.
  const notice = page.locator("[data-notice]", { hasText: "Tailscale isn’t running on ams-1" })
  await expect(notice).toHaveCount(1)
  await expect(notice).toContainText("Run tailscale up there.")
  await expect(notice).toContainText("api.larchwood.example, ops.larchwood.example")
  await expect(page.getByText("· Tailscale only, can’t be reached now")).toBeVisible()
  await expect(page.locator("main").getByText(/\bPublic\b/)).toHaveCount(0)

  await open(page, `/resources/${API}`)
  const access = page.getByRole("region", { name: "Connections" })
  await expect(access).toContainText("Tailscale only (only devices on your Tailscale network can open it)")
  await expect(access).toContainText("Tailscale isn’t running on ams-1. Run tailscale up there.")
  await expect(access).not.toContainText("Public")
  await expectAccessibleInBothThemes(page)
})

test("the canvas tile says a name is Tailscale only; a public name wins", async ({ page }) => {
  await installTailscaleApi(page, { names: { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" })], [WEB]: [domain(WEB, "ops.larchwood.example", { access: "tailscale" }), domain(WEB, "larchwood.example")] } })
  await open(page, `${project}?environment=production`)
  const tile = page.locator(`[data-node-id="${API}"]`)
  await expect(tile).toContainText("api.larchwood.example")
  await expect(tile.getByText("Tailscale only", { exact: true })).toBeVisible()
  const web = page.locator(`[data-node-id="${WEB}"]`)
  await expect(web).toContainText("larchwood.example")
  await expect(web).not.toContainText("Tailscale")
})

test("a Tailscale-only project says why nothing in it can be public", async ({ page }) => {
  const api = await installTailscaleApi(page, { projectOnly: true })
  await open(page, `/resources/${API}/domains`)
  await expect(page.getByRole("region", { name: "Customer domains" })).toContainText("can’t be used while this project is Tailscale only")
  await page.getByRole("button", { name: "Actions for www.larchwood.example" }).click()
  await page.getByRole("menuitem", { name: "Edit…" }).click()
  const dialog = page.getByRole("dialog", { name: "Edit www.larchwood.example" })
  await expect(dialog).toContainText("Tailscale only, set by the project")
  await expect(dialog.getByRole("radiogroup", { name: "Who can open it" })).toHaveCount(0)
  await expect(dialog.getByRole("link", { name: "Project settings" })).toHaveAttribute("href", `${project}/settings#project-access-title`)
  await dialog.getByRole("button", { name: "Save domain" }).click()
  await expect(dialog).toBeHidden()
  // The name's own choice is left as it is, for when the project's switch is off again.
  expect(api.sent[0]?.[0]).toBe("PUT /domains/d-www.larchwood.example")
  expect(api.sent[0]?.[1]).not.toHaveProperty("access")

  await open(page, `/resources/${API}/settings`)
  const ports = page.getByRole("region", { name: "Ports" })
  await expect(ports.getByRole("checkbox", { name: "Open to the internet" })).toBeDisabled()
  await expect(ports).toContainText("Ports can’t be opened to the internet while this project is Tailscale only.")

  // No names yet: instant addresses are always public, so they aren't offered.
  await open(page, `/resources/${WEB}/domains`)
  const domains = page.getByRole("region", { name: "Domains", exact: true })
  await expect(domains).toContainText("a domain here opens only from devices on your Tailscale network")
  await expect(domains.getByRole("button", { name: /sslip\.io/ })).toHaveCount(0)
})

test("a database can't be opened to the internet in a Tailscale-only project, only closed", async ({ page }) => {
  const api = await installTailscaleApi(page, { projectOnly: true })
  const address = `/resources/${sampleIds.res.postgres}`
  await open(page, address)
  const access = page.getByRole("region", { name: "Internet access" })
  const toggle = access.getByRole("switch", { name: "Reachable from the internet" })
  await expect(toggle).toBeDisabled()
  await expect(access).toContainText("Databases can’t be opened to the internet while this project is Tailscale only.")
  await expect(access.getByRole("link", { name: "Project settings" })).toHaveAttribute("href", `${project}/settings#project-access-title`)
  await expectAccessibleInBothThemes(page)
  api.options.publicDatabase = true
  await open(page, address)
  await expect(toggle).toBeChecked()
  await expect(toggle).toBeEnabled()
})

test("environment settings: generated names in a Tailscale-only project are never called public", async ({ page }) => {
  await installTailscaleApi(page, { projectOnly: true })
  await open(page, `${project}/environments/${sampleIds.env.staging}?tab=domains`)
  const section = page.getByRole("region", { name: "Generated domains" })
  await expect(section.getByRole("switch", { name: "Give every app a generated name" })).toBeVisible()
  await expect(section).toContainText("only devices on your Tailscale network can open")
  await expect(section).not.toContainText("reachable from the internet")
})

test("a port that is open already can still be closed in a Tailscale-only project", async ({ page }) => {
  await installTailscaleApi(page, { projectOnly: true, publishedPort: true })
  await open(page, `/resources/${API}/settings`)
  const publish = page.getByRole("region", { name: "Ports" }).getByRole("checkbox", { name: "Open to the internet" })
  await expect(publish).toBeChecked()
  await publish.click()
  await expect(publish).not.toBeChecked()
  await expect(publish).toBeDisabled()
})

test("project settings: turning it on says what changes, and lists what is in the way", async ({ page }) => {
  const api = await installTailscaleApi(page, {
    blockers: [
      { resource_id: API, resource_name: "api", kind: "port", detail: "It publishes port 8080/tcp on the server." },
      { resource_id: sampleIds.res.postgres, resource_name: "postgres", kind: "database", detail: "" },
      { resource_id: WEB, resource_name: "web", kind: "customer_domain", detail: "Customer domains are on. Turn them off." },
    ],
  })
  await open(page, `${project}/settings`)
  const section = page.getByRole("region", { name: "Who can open it" })
  const toggle = section.getByRole("switch", { name: "Tailscale only" })
  await expect(toggle).not.toBeChecked()
  await toggle.click()
  const dialog = page.getByRole("alertdialog", { name: "Make larchwood Tailscale only?" })
  await expect(dialog.getByRole("list", { name: "No longer on the internet" })).toHaveText("www.larchwood.example")
  await expect(dialog).toContainText("Published ports, public databases, customer domains")
  await dialog.getByRole("button", { name: "Turn on Tailscale only" }).click()
  await expect(dialog).toBeHidden()
  await expect(toggle).not.toBeChecked()
  const list = section.getByRole("list", { name: "Turn off first" })
  await expect(list.getByRole("listitem")).toHaveCount(3)
  await expect(list.getByRole("listitem").first()).toContainText("It publishes port 8080/tcp on the server.")
  await expect(list.getByRole("link", { name: "api" })).toHaveAttribute("href", `/resources/${API}/settings#ports-title`)
  await expect(list.getByRole("link", { name: "postgres" })).toHaveAttribute("href", `/resources/${sampleIds.res.postgres}#public-access-title`)
  await expect(list.getByRole("link", { name: "web" })).toHaveAttribute("href", `/resources/${WEB}/domains#customer-domains-title`)
  await expectAccessibleInBothThemes(page)

  // Nothing in the way any more.
  api.options.blockers = undefined
  await toggle.click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Turn on Tailscale only" }).click()
  await expect(toggle).toBeChecked()
  await expect(section.getByRole("list", { name: "Turn off first" })).toHaveCount(0)
  expect(api.sent.map(([, body]) => body)).toEqual([{ tailscale_only: true }, { tailscale_only: true }])
})

test("project settings: turning it off lists every name that becomes public, and Cancel changes nothing", async ({ page }) => {
  const api = await installTailscaleApi(page, { projectOnly: true })
  await open(page, `${project}/settings`)
  const toggle = page.getByRole("switch", { name: "Tailscale only" })
  await toggle.focus()
  await page.keyboard.press("Space")
  const dialog = page.getByRole("alertdialog", { name: "Open larchwood to the internet?" })
  await expect(dialog.getByRole("list", { name: "Becomes public" })).toHaveText("www.larchwood.example")
  await expect(dialog).toContainText("api.larchwood.example stays Tailscale only by its own setting.")
  await expectAccessibleInBothThemes(page)
  await page.keyboard.press("Escape")
  await expect(dialog).toBeHidden()
  await expect(toggle).toBeFocused()
  await expect(toggle).toBeChecked()
  expect(api.sent).toEqual([])
  await toggle.click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Make 1 name public" }).click()
  await expect(toggle).not.toBeChecked()
  expect(api.sent).toEqual([[`PATCH ${project}`, { tailscale_only: false }]])
})

test("project settings: it can't be turned off without knowing which names become public", async ({ page }) => {
  await installTailscaleApi(page, { projectOnly: true })
  await page.route(`**/api/v1/resources/${API}/domains`, (route) => route.fulfill({ status: 500, contentType: "application/problem+json", json: { type: "about:blank", title: "Internal", status: 500, code: "internal" } }))
  await open(page, `${project}/settings`)
  await page.getByRole("switch", { name: "Tailscale only" }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog).toContainText("Couldn’t read this project’s domains")
  await expect(dialog.getByRole("button", { name: "Turn off Tailscale only" })).toBeDisabled()
})

test("server page: Tailscale's state, addresses and what to do when it isn't ready", async ({ page }) => {
  const server = `/servers/${sampleIds.servers.ams1}`
  const api = await installTailscaleApi(page)
  await open(page, server)
  const section = page.getByRole("region", { name: "Tailscale", exact: true })
  await expect(section).toContainText("Ready, version 1.94.2")
  for (const value of [...ADDRESSES, "ams-1.tail1a2b3.ts.net"]) await expect(section.getByText(value, { exact: true })).toBeVisible()
  api.options.tailscale = loggedOut
  await installTailscaleApi(page, api.options)
  await open(page, server)
  await expect(section).toContainText("Not running")
  await expect(section).toContainText("Tailscale isn’t running on ams-1. Run tailscale up there.")
})

test("a name that may still be public is said louder than one nobody can open, wherever the name is", async ({ page }) => {
  const problem = { code: "not_applied", message: "ams-1 hasn’t confirmed the change yet, so this name may still be open to the internet. If this doesn’t go away within a minute, check that it’s online." }
  // Whatever Tailscale itself says there.
  const api = await installTailscaleApi(page, { problem, tailscale: loggedOut, names: { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" })] } })
  await open(page, `/resources/${API}/domains`)
  const row = page.getByRole("row", { name: /api\.larchwood\.example/ })
  await expect(row).toContainText("May still be open to the internet")
  await expect(row).not.toContainText("Can’t be reached")
  await expect(row.locator('[data-tone="danger"]', { hasText: "May still be open" })).toBeVisible()
  const notice = page.locator('[data-notice][data-tone="danger"]', { hasText: "api.larchwood.example may still be open to the internet" })
  await expect(notice).toHaveCount(1)
  await expect(notice).toContainText("ams-1 hasn’t confirmed the change yet")
  await expect(notice).not.toContainText("nobody can open")
  await expect(page.getByText("· Tailscale only, may still be open to the internet")).toBeVisible()
  await expectAccessibleInBothThemes(page)

  await open(page, `/resources/${API}`)
  const access = page.getByRole("region", { name: "Connections" })
  await expect(access).toContainText("May still be open to the internet. ams-1 hasn’t confirmed the change yet")

  // The project's switch: a name that was public with it.
  api.options.names = undefined
  api.options.projectOnly = true
  await open(page, `${project}/settings`)
  await expect(page.getByRole("region", { name: "Who can open it" }).locator('[data-notice][data-tone="danger"]')).toContainText("2 names may still be open to the internet")
  await expectAccessibleInBothThemes(page)

  // Once the server confirms, the pages notice by themselves.
  await open(page, `/resources/${API}/domains`)
  await expect(row).toContainText("May still be open to the internet")
  api.options.problem = undefined
  await installTailscaleApi(page, { ...api.options, tailscale: undefined })
  await expect(row).not.toContainText("May still be open to the internet", { timeout: 20_000 })
  await expect(page.locator('[data-notice][data-tone="danger"]')).toHaveCount(0)
})

test("the canvas tile says when a Tailscale-only name may still be public, and the switch promises nothing for an offline server", async ({ page }) => {
  await installTailscaleApi(page, { problem: { code: "not_applied", message: "ams-1 hasn’t confirmed the change yet." }, names: { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" })] } })
  await open(page, `${project}?environment=production`)
  const tile = page.locator(`[data-node-id="${API}"]`)
  const maybe = tile.getByText("Maybe public")
  await expect(maybe).toBeVisible()
  // Not cut short on the narrow tile.
  expect(await maybe.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0)
  await expect(tile.getByText("Tailscale only", { exact: true })).toHaveCount(0)
  await expectAccessibleInBothThemes(page)

  await installTailscaleApi(page)
  await open(page, `${project}/settings`)
  await page.getByRole("region", { name: "Who can open it" }).getByRole("switch", { name: "Tailscale only" }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog).toContainText("once every server has confirmed it, usually within seconds. A server that is offline may go on answering it on the internet until it’s back")
  await expect(dialog).not.toContainText("Within seconds,")
})

test("a conflict on the server is told in the server's own words", async ({ page }) => {
  const message = "Port 8453/tcp (held by another program) on 127.0.0.1 is busy. Move the program using it to another port. `tailscale serve status` shows it."
  await installTailscaleApi(page, { tailscale: { ...loggedOut, state: "conflict", message } })
  await open(page, `/resources/${API}/domains`)
  const notice = page.locator("[data-notice]", { hasText: "Port 8453/tcp" })
  await expect(notice).toContainText("Move the program using it to another port. tailscale serve status shows it.")
  await expect(notice).not.toContainText("80 or 443")
  await expect(notice.locator(".mono", { hasText: "tailscale serve status" })).toBeVisible()
  await open(page, `/servers/${sampleIds.servers.ams1}`)
  await expect(page.getByRole("region", { name: "Tailscale", exact: true })).toContainText("Port 8453/tcp")
})

test("domain dialog: a DNS answer never outlives the choice it was asked for", async ({ page }) => {
  await installTailscaleApi(page, { dnsDelays: [0, 1500, 0] })
  await open(page, `/resources/${API}/domains`)
  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  await dialog.getByLabel("Domain", { exact: true }).fill("ops.larchwood.example")
  const check = dialog.getByRole("button", { name: "Check DNS" })
  await check.click()
  await expect(dialog.getByText("It points to the server’s public address.")).toBeVisible()
  await dialog.getByRole("radio", { name: "Tailscale only" }).click()
  await expect(dialog.getByText("It points to the server’s public address.")).toHaveCount(0)

  // A slow answer for the earlier choice arrives after the next one was asked.
  const late = page.waitForResponse((response) => response.url().endsWith("/domains/dns-check") && (response.request().postDataJSON() as { access?: string }).access === "tailscale")
  await check.click()
  await dialog.getByRole("radio", { name: "Public" }).click()
  await expect(check).toBeEnabled()
  await check.click()
  await expect(dialog.getByText("It points to the server’s public address.")).toBeVisible()
  await late
  await page.waitForTimeout(200)
  await expect(dialog.getByText("It points to the server’s Tailscale addresses.")).toHaveCount(0)
  await expect(dialog.getByText("It points to the server’s public address.")).toBeVisible()
})

test("generating a name nobody can open says so instead of promising it works", async ({ page }) => {
  await installTailscaleApi(page, { projectOnly: true, tailscale: loggedOut, generates: "web.apps.larchwood.example", names: {} })
  await open(page, `/resources/${WEB}/domains`)
  await page.getByRole("region", { name: "Domains", exact: true }).getByRole("button", { name: /Generate/ }).click()
  const toast = page.getByRole("status").or(page.getByRole("alert")).filter({ hasText: "Added web.apps.larchwood.example" })
  await expect(toast.first()).toContainText("Can’t be reached now")
  await expect(page.getByText("within seconds", { exact: false }).filter({ hasText: "can open it" })).toHaveCount(0)
})

test("on a phone: the dialog, the table and the project's switch fit and stay usable", async ({ page }) => {
  await installTailscaleApi(page, { tailscale: loggedOut })
  await page.setViewportSize({ width: 375, height: 812 })
  await open(page, `/resources/${API}/domains`)
  await expect(page.getByRole("row", { name: /api\.larchwood\.example/ })).toContainText("Can’t be reached now")
  await noSidewaysScroll(page)
  await expectAccessibleInBothThemes(page)
  await page.getByRole("button", { name: "Add domain" }).click()
  const dialog = page.getByRole("dialog", { name: "Add domain" })
  await dialog.getByText("Tailscale only", { exact: true }).click()
  await expect(dialog.getByRole("radio", { name: "Tailscale only" })).toBeChecked()
  await expect(dialog).toContainText("Tailscale isn’t running on ams-1.")
  expect(await dialog.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0)
  await dialog.getByRole("button", { name: "Cancel" }).click()

  await open(page, `${project}/settings`)
  await page.getByRole("switch", { name: "Tailscale only" }).click()
  await expect(page.getByRole("alertdialog").getByRole("button", { name: "Turn on Tailscale only" })).toBeInViewport()
  await page.getByRole("alertdialog").getByRole("button", { name: "Cancel" }).click()
  await noSidewaysScroll(page)
})
