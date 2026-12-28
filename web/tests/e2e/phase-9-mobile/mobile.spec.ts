import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { axeWithStaticChrome, settledPage } from "../support/ui"

// Phones (Phase 9): every main screen at 375 px wide (and the drawer at 360) with touch. Each screen must not
// scroll sideways, keep every control at least 44 px tall and wide (inline text links are exempt, WCAG 2.5.8),
// pass axe in both themes and is captured to docs/screenshots/phase-9/mobile/.
// Independent tests: each worker seeds its own project (beforeAll), so one failing screen doesn’t hide the rest.

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-9/mobile")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("pocket")
let projectId = ""
let production = ""
let webId = ""

test.use({ viewport: { width: 375, height: 812 }, hasTouch: true, isMobile: true })

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now()) ON CONFLICT (id) DO NOTHING`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("pocket"), environments: ["production", "staging"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  production = detail.environments.find((env) => env.slug === "production")!.id
  const image = { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.27" } }
  webId = (await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, { kind: "app", name: "storefront-web", placement: { server_id: serverId }, spec: image })).id
  await owner.send("POST", `/resources/${webId}/variables`, { name: "LOG_LEVEL", value: "info", secret: false })
  await owner.dispose()
  // A few events Kubeify itself records (deploy results, backups) so the feed has more than creations.
  const events: [string, string, string][] = [
    ["deployment.failed", "resource", `{"number": 2, "error_code": "health_check_failed", "kept_previous": true}`],
    ["deployment.succeeded", "resource", `{"number": 1}`],
    ["backup.missed", "resource", `{"reason": "server_offline"}`],
  ]
  for (const [action, type, metadata] of events) {
    sql(
      `INSERT INTO audit_log (id, org_id, project_id, environment_id, actor_type, actor_label, action, target_type, target_id, target_label, metadata) VALUES ('${randomUUID()}', '${org.id}', '${projectId}', '${production}', 'system', 'system', '${action}', '${type}', '${webId}', 'storefront-web', '${metadata}'::jsonb)`,
    )
  }
})

interface Small {
  what: string
  width: number
  height: number
}

// Controls under 44×44. Inline links inside a sentence are exempt; a covering row link counts its row.
async function smallTargets(page: Page): Promise<Small[]> {
  return page.evaluate(() => {
    const union = (a: DOMRect, b: DOMRect) => {
      const left = Math.min(a.left, b.left)
      const top = Math.min(a.top, b.top)
      return { width: Math.max(a.right, b.right) - left, height: Math.max(a.bottom, b.bottom) - top }
    }
    const selector = 'button, a[href], input:not([type="hidden"]), select, textarea, [role="tab"], [role="switch"], [role="combobox"], [role="checkbox"], [role="radio"], [role="menuitem"], [role="option"]'
    const out: { what: string; width: number; height: number }[] = []
    for (const element of Array.from(document.querySelectorAll<HTMLElement>(selector))) {
      const style = getComputedStyle(element)
      if (style.visibility === "hidden" || style.display === "none") continue
      if (element.closest("[inert], [aria-hidden='true'], .visually-hidden")) continue
      const box = element.getBoundingClientRect()
      if (box.width === 0 || box.height === 0) continue
      // Off screen until focused (the skip link).
      if (box.right <= 0 || box.bottom <= 0 || box.left >= window.innerWidth) continue
      // Native checkboxes and radios sit inside a label row that is the hit target.
      // Switches and checkboxes are toggled by their label too: the hit target is the label row.
      const labelledBy = element.getAttribute("aria-labelledby")
      const named = labelledBy ? document.getElementById(labelledBy.split(" ")[0] ?? "") : null
      const label = element.closest("label") ?? (named?.tagName === "LABEL" ? named : null) ?? (element.id ? document.querySelector<HTMLElement>(`label[for="${CSS.escape(element.id)}"]`) : null)
      const toggle = /^(switch|checkbox|radio)$/.test(element.getAttribute("role") ?? "") || /checkbox|radio/.test((element as HTMLInputElement).type ?? "")
      // A control can grow its hit area past its box with an absolutely placed ::after (the top bar's switchers:
      // 28px tall, `inset: -8px 0`), which moves nothing; count what it adds.
      const after = getComputedStyle(element, "::after")
      const grows = after.content !== "none" && after.position === "absolute"
      const out_ = (value: string) => (grows ? Math.max(0, -(parseFloat(value) || 0)) : 0)
      const grown = { width: box.width + out_(after.left) + out_(after.right), height: box.height + out_(after.top) + out_(after.bottom) }
      const target = label && toggle ? union(label.getBoundingClientRect(), box) : grown
      if (element.tagName === "A" && style.display === "inline") {
        const block = element.parentElement
        const sentence = block && (block.textContent ?? "").trim().length > (element.textContent ?? "").trim().length + 1
        if (sentence) continue
      }
      // Row links stretch over their row with a pseudo-element.
      const row = element.closest("tr")
      const hit = element.hasAttribute("data-row-link") && row ? row.getBoundingClientRect() : target
      if (hit.height < 43.5 || hit.width < 43.5) {
        const name = element.getAttribute("aria-label") || (element.textContent ?? "").trim().slice(0, 40) || element.getAttribute("name") || element.tagName
        out.push({ what: `${element.tagName.toLowerCase()} “${name}”`, width: Math.round(hit.width), height: Math.round(hit.height) })
      }
    }
    return out
  })
}

async function phone(page: Page, name: string, fullPage = true) {
  await settledPage(page)
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect.soft(overflow, `${name} scrolls sideways`).toBeLessThanOrEqual(0)
  expect.soft(await smallTargets(page), `${name}: touch targets under 44 px`).toEqual([])
  await page.evaluate(() => (document.activeElement instanceof HTMLElement && !document.activeElement.closest("dialog, [role='dialog']") ? document.activeElement.blur() : undefined))
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme })
    await page.waitForTimeout(250)
    const results = await axeWithStaticChrome(page)
    expect.soft(
      results.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(" ")) })),
      `${name} in ${colorScheme}`,
    ).toEqual([])
    await page.screenshot({ path: `${shots}${name}-${colorScheme}-375.png`, fullPage, animations: "disabled" })
  }
  await page.emulateMedia({ colorScheme: "light" })
}

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

test("the tab bar navigates at 360 px", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 })
  await open(page, "/projects")
  const tabs = page.getByRole("navigation", { name: "Main" })
  await expect(tabs.getByRole("link")).toHaveText(["Overview", "Projects", "Servers", "Builds", "Backups", "AI chat", "Settings"])
  const box = await tabs.boundingBox()
  expect(box?.width ?? 0).toBeLessThanOrEqual(360)
  expect.soft(await smallTargets(page), "tab bar targets").toEqual([])
  await page.screenshot({ path: `${shots}tab-bar-light-360.png`, animations: "disabled" })
  await tabs.getByRole("link", { name: "Servers" }).tap()
  await expect(page).toHaveURL(/\/servers$/)
  await expect(tabs.getByRole("link", { name: "Servers" })).toHaveAttribute("aria-current", "page")
})

test("projects, a project and its activity", async ({ page }) => {
  await open(page, "/projects")
  await phone(page, "projects")
  await open(page, `/projects/${projectId}`)
  await expect(page.getByRole("heading", { name: "Activity" })).toBeVisible()
  await phone(page, "project")
  await page.getByRole("link", { name: "View all" }).tap()
  await expect(page).toHaveURL(new RegExp(`/projects/${projectId}/activity$`))
  await expect(page.getByText("couldn’t deploy")).toBeVisible()
  await phone(page, "activity")
  await page.getByRole("combobox", { name: "Who" }).tap()
  await page.getByRole("option", { name: "Kubeify" }).tap()
  await expect(page).toHaveURL(/actor=system/)
  await expect(page.getByText("created", { exact: false })).toHaveCount(0)
  await phone(page, "activity-filtered")
})

test("a resource: overview, deployments, logs, terminal, environment, domains, settings", async ({ page }) => {
  for (const [tab, file] of [
    ["", "resource"],
    ["deployments", "resource-deployments"],
    ["logs", "resource-logs"],
    ["terminal", "resource-terminal"],
    ["environment", "resource-environment"],
    ["domains", "resource-domains"],
    ["settings", "resource-settings"],
  ] as const) {
    await open(page, `/resources/${webId}${tab ? `/${tab}` : ""}`)
    await phone(page, file)
  }
  // Even the last resource tab is in view without a sideways swipe.
  const strip = page.getByRole("tablist").first()
  await expect(strip.getByRole("tab")).toHaveCount(6)
  expect(await strip.evaluate((list) => list.scrollWidth <= list.clientWidth)).toBe(true)
})

test("dialogs open as full-width sheets", async ({ page }) => {
  await open(page, `/projects/${projectId}/settings`)
  await page.getByRole("button", { name: "New environment" }).tap()
  const dialog = page.getByRole("dialog", { name: "New environment" })
  await expect(dialog).toBeVisible()
  // Edge to edge and top to bottom, wherever the screen renders the dialog.
  // (after the short open transition)
  await expect.poll(async () => (await dialog.boundingBox())?.y ?? 1).toBeLessThanOrEqual(0.5)
  const box = await dialog.boundingBox()
  expect(box?.x ?? 1).toBeLessThanOrEqual(0.5)
  expect(box?.width ?? 0).toBeGreaterThanOrEqual(374)
  await expect(dialog.getByRole("button", { name: "Create environment" })).toBeInViewport()
  const bottom = await dialog.boundingBox()
  expect((bottom?.y ?? 0) + (bottom?.height ?? 0)).toBeGreaterThanOrEqual(811)
  await phone(page, "dialog-sheet", false)
  await page.keyboard.press("Escape")
  await expect(dialog).toBeHidden()
})

test("servers, backups, approvals, settings and account", async ({ page }) => {
  for (const [url, file] of [
    ["/servers", "servers"],
    [`/servers/${serverId}`, "server"],
    [`/servers/${serverId}/workloads`, "server-workloads"],
    ["/backups", "backups"],
    ["/projects/approvals", "approvals"],
    ["/settings", "settings"],
    ["/settings/members", "settings-members"],
    ["/settings/audit", "settings-audit"],
    ["/settings/notifications", "settings-notifications"],
    ["/account", "account"],
  ] as const) {
    await open(page, url)
    await phone(page, file)
  }
})

// The notification pickers are checkboxes and radios: their label rows are the 44 px targets on phones.
test("notification channel and rule dialogs, and personal notifications", async ({ page }) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const name = unique("pocket-hook")
  const channel = await owner.send<{ channel: { id: string } }>("POST", `/orgs/${org.id}/notification-channels`, {
    kind: "webhook",
    name,
    settings: { url: "https://192.0.2.10/kubeify" },
  })
  try {
    await open(page, "/settings/notifications")
    await page.getByRole("button", { name: "Add channel" }).first().tap()
    const add = page.getByRole("dialog", { name: "Add channel" })
    await expect(add).toBeVisible()
    await phone(page, "notifications-channel-dialog", false)
    await page.keyboard.press("Escape")
    await expect(add).toBeHidden()

    await page.getByRole("button", { name: new RegExp(`events for ${name}$`) }).tap()
    const rule = page.getByRole("dialog", { name: `Events for ${name}` })
    await expect(rule).toBeVisible()
    // The label toggles its checkbox.
    const deploys = rule.getByRole("checkbox", { name: "Deploy failed" })
    const before = await deploys.getAttribute("aria-checked")
    await rule.getByText("Deploy failed", { exact: true }).tap()
    await expect(deploys).not.toHaveAttribute("aria-checked", before ?? "")
    await phone(page, "notifications-rule-dialog", false)
    await page.keyboard.press("Escape")
    await expect(rule).toBeHidden()

    await open(page, "/account/notifications")
    await expect(page.getByRole("checkbox").first()).toBeVisible()
    await phone(page, "account-notifications")
    // A one-character label (a project named “x” under muted projects) is still a 44 px wide target.
    const shortened = await page.evaluate(() => {
      const box = document.querySelector<HTMLElement>('[role="checkbox"]')
      if (!box) return false
      const labelledBy = box.getAttribute("aria-labelledby")
      const named = labelledBy ? document.getElementById(labelledBy.split(" ")[0] ?? "") : null
      const label = box.closest("label") ?? (named?.tagName === "LABEL" ? named : null) ?? (box.id ? document.querySelector<HTMLElement>(`label[for="${CSS.escape(box.id)}"]`) : null)
      if (!label) return false
      label.textContent = "x"
      return true
    })
    expect(shortened).toBe(true)
    expect.soft(await smallTargets(page), "a short checkbox label: touch targets under 44 px").toEqual([])
  } finally {
    await owner.send("DELETE", `/notification-channels/${channel.channel.id}`)
    await owner.dispose()
  }
})
