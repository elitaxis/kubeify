import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"
import { settledPage } from "./support/ui"

// Settings: an overview of the organization's pages, related pages as tabs, the instance's pages in the same
// list for instance admins, and personal preferences under Account. Every old address still opens its page.

test("the overview lists the organization's pages with what's in them; each row opens its page", async ({ page }) => {
  await page.goto("/settings")
  await settledPage(page)
  const rows = page.getByRole("list", { name: "Organization settings" }).getByRole("link")
  await expect(rows).toHaveText([/^Organization/, /^Members\s*\d+ (person|people)/, /^GitHub/, /^Notifications/, /^Security\s*Safety rules/, /^Domains and certificates/, /^Cloudflare/, /^Image registry and Git/, /^Kubeify\s*Kubeify/])
  // The top bar names the org only: the page title is right below.
  await expect(page.getByRole("banner").getByText("Settings", { exact: true })).toBeHidden()
  await rows.filter({ hasText: /^Security/ }).click()
  await expect(page).toHaveURL(/\/settings\/runtime-policy$/)
  const tabs = page.getByRole("tablist", { name: "Security" })
  await expect(tabs.getByRole("tab")).toHaveText(["Safety rules", "Audit log", "Terminal sessions"])
  await tabs.getByRole("tab", { name: "Audit log" }).click()
  await expect(page).toHaveURL(/\/settings\/audit$/)
  await expect(page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Security", exact: true })).toHaveAttribute("aria-current", "page")
  await page.goBack()
  await expect(page).toHaveURL(/\/settings\/runtime-policy$/)
})

test("switching between settings sections and tabs keeps the left nav and heading steady", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto("/settings")
  await settledPage(page)
  const nav = page.getByRole("navigation", { name: "Settings" })
  const baseNav = (await nav.boundingBox())!
  const baseHeading = (await page.getByRole("heading", { level: 1 }).boundingBox())!

  for (const path of ["/settings/members", "/settings/roles", "/settings/runtime-policy", "/settings/audit", "/settings/certificates", "/settings/instance/overview", "/settings/instance/mail", "/settings/instance/audit"]) {
    await page.goto(path)
    await settledPage(page)
    const nextNav = (await nav.boundingBox())!
    const nextHeading = (await page.getByRole("heading", { level: 1 }).boundingBox())!
    expect(Math.abs(nextNav.x - baseNav.x), `${path} nav x`).toBeLessThanOrEqual(1)
    expect(Math.abs(nextNav.y - baseNav.y), `${path} nav y`).toBeLessThanOrEqual(1)
    expect(Math.abs(nextNav.width - baseNav.width), `${path} nav width`).toBeLessThanOrEqual(1)
    expect(Math.abs(nextHeading.x - baseHeading.x), `${path} h1 x`).toBeLessThanOrEqual(1)
    expect(Math.abs(nextHeading.y - baseHeading.y), `${path} h1 y`).toBeLessThanOrEqual(1)
  }
})

test("old addresses keep working and mark their new place", async ({ page }) => {
  // Pages that are tabs of one entry take its name as their title; the selected tab says which one.
  for (const [path, heading, entry, tab] of [
    ["/settings/roles", "Members", "Members", "Roles"],
    ["/settings/terminal-sessions", "Security", "Security", "Terminal sessions"],
    ["/settings/certificates", "Domains and certificates", "Domains and certificates", null],
    ["/settings/instance/security-updates", "Updates", "Updates", "Security updates"],
    ["/settings/org", "Organization", "Overview", null],
  ] as const) {
    await page.goto(path)
    await hydrated(page)
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible()
    if (tab) await expect(page.getByRole("tablist", { name: heading }).getByRole("tab", { name: tab })).toHaveAttribute("aria-selected", "true")
    const group = path.startsWith("/settings/instance") ? "Kubeify" : "Organization"
    const list = page.getByRole("navigation", { name: "Settings" }).getByRole("list", { name: group })
    await expect(list.getByRole("link", { name: entry, exact: true })).toHaveAttribute("aria-current", "page")
  }
})

test("Kubeify settings are a second group in the same list, on every settings page", async ({ page }) => {
  await page.goto("/settings")
  await hydrated(page)
  const nav = page.getByRole("navigation", { name: "Settings" })
  await expect(page.getByRole("navigation", { name: "Kubeify settings" })).toHaveCount(0)
  const org = nav.getByRole("list", { name: "Organization" })
  const instance = nav.getByRole("list", { name: "Kubeify" })
  await expect(org.getByRole("link", { name: "Email" })).toHaveCount(0)
  // Ordered by how often people need them.
  await expect(instance.getByRole("link")).toHaveText(["Overview", "Sign-in and sign-up", "Sign-in providers", "Organizations", "Email", "Addresses", "Certificates", "Cloudflare", "Image registry", "Private network", "Terminals and logs", "Encryption keys", "Updates", "Audit log"])
  await instance.getByRole("link", { name: "Overview" }).click()
  await expect(page).toHaveURL(/\/settings\/instance\/overview$/)
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible()
  await expect(page.getByRole("definition").filter({ hasText: /^\d+\.\d+/ }).first()).toBeVisible()
  await expect(instance.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page")
  // The organization's list stays put on instance pages, so going back is one click.
  await expect(org.getByRole("link", { name: "Members" })).toBeVisible()
  await instance.getByRole("link", { name: "Email" }).click()
  await expect(page).toHaveURL(/\/settings\/instance\/mail$/)
  await expect(instance.getByRole("link", { name: "Email" })).toHaveAttribute("aria-current", "page")
  await expect(nav.locator('[aria-current="page"]')).toHaveCount(1)
  await org.getByRole("link", { name: "Members" }).click()
  await expect(page).toHaveURL(/\/settings\/members$/)
  await expect(org.getByRole("link", { name: "Members" })).toHaveAttribute("aria-current", "page")
  await expect(instance.getByRole("link", { name: "Email" })).toBeVisible()
})

test("preferences live under Account, and the avatar marks Account pages", async ({ page }) => {
  await page.goto("/account/preferences")
  await hydrated(page)
  await expect(page.getByRole("radiogroup", { name: "Theme" })).toBeVisible()
  await expect(page.getByRole("switch", { name: "Single-key shortcuts" })).toBeVisible()
  const account = page.getByRole("complementary", { name: "Sidebar" }).getByRole("button", { name: /^Account:/ })
  await expect(account).toHaveAccessibleName(/\(current section\)$/)
  await expect(page.getByRole("navigation", { name: "Main" }).locator('[aria-current="page"]')).toHaveCount(0)
  await account.click()
  await expect(page.getByRole("menuitem", { name: "Preferences" })).toBeVisible()
  await expect(page.getByRole("menuitem", { name: /^Kubeify \d/ })).toBeDisabled()
  await page.keyboard.press("Escape")
  await page.goto("/projects")
  await hydrated(page)
  await expect(page.getByRole("complementary", { name: "Sidebar" }).getByRole("button", { name: /^Account:/ })).not.toHaveAccessibleName(/current/)
})

test.describe("phones", () => {
  test.use({ viewport: { width: 390, height: 844 } })

  test("the Settings index is the overview, not a second list of links", async ({ page }) => {
    await page.goto("/settings")
    await settledPage(page)
    await expect(page.getByRole("list", { name: "Organization settings" })).toBeVisible()
    await expect(page.getByRole("navigation", { name: "Settings" })).toBeHidden()
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)
  })

  test("the overview's Kubeify row opens Kubeify's own list of pages", async ({ page }) => {
    await page.goto("/settings")
    await settledPage(page)
    await page.getByRole("list", { name: "Organization settings" }).getByRole("link", { name: /^Kubeify/ }).click()
    await expect(page).toHaveURL(/\/settings\/instance\/overview$/)
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible()
    const nav = page.getByRole("navigation", { name: "Settings" })
    await expect(nav.getByRole("list", { name: "Organization" })).toBeHidden()
    const instance = nav.getByRole("list", { name: "Kubeify" })
    await expect(instance.getByRole("link", { name: "Email" })).toBeVisible()
    await expect(instance.getByRole("link", { name: "Updates", exact: true })).toBeVisible()
    await instance.getByRole("link", { name: "Private network" }).click()
    await expect(page).toHaveURL(/\/settings\/instance\/network$/)
    await expect(page.getByRole("navigation", { name: "Settings" })).toBeHidden()
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)
  })
})
