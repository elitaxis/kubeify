import { expect, test } from "@playwright/test"
import { hydrated, sections } from "./helpers"

test("the root redirects to Projects", async ({ page }) => {
  await page.goto("/")
  await expect(page).toHaveURL(/\/projects$/)
  await expect(page.getByRole("heading", { level: 1, name: "Projects" })).toBeVisible()
})

test("the sidebar holds exactly the four sections, in order", async ({ page }) => {
  await page.goto("/projects")
  const nav = page.getByRole("navigation", { name: "Main" })
  await expect(nav.getByRole("link")).toHaveText(sections.map((s) => s.label))
})

test("each section is reachable from the sidebar and marked current", async ({ page }) => {
  await page.goto("/projects")
  await hydrated(page)
  const nav = page.getByRole("navigation", { name: "Main" })
  for (const section of sections) {
    await nav.getByRole("link", { name: section.label }).click()
    await expect(page).toHaveURL(new RegExp(`${section.path}$`))
    await expect(page.getByRole("heading", { level: 1, name: section.heading })).toBeVisible()
    await expect(nav.getByRole("link", { name: section.label })).toHaveAttribute("aria-current", "page")
    await expect(nav.locator('[aria-current="page"]')).toHaveCount(1)
    await expect(page).toHaveTitle(`${section.heading} · Kubeify`)
  }
})

test("the skip link is the first stop and moves focus to the content", async ({ page }) => {
  await page.goto("/servers")
  await hydrated(page)
  await page.keyboard.press("Tab")
  const skip = page.getByRole("link", { name: "Skip to content" })
  await expect(skip).toBeFocused()
  await expect(skip).toBeInViewport()
  await page.keyboard.press("Enter")
  await expect(page.locator("main#main")).toBeFocused()
})

test("the page has one main and a named navigation; phones add one banner", async ({ page }) => {
  await page.goto("/backups")
  await expect(page.getByRole("main")).toHaveCount(1)
  await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(1)
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByRole("banner")).toHaveCount(1)
  await expect(page.getByRole("main")).toHaveCount(1)
})

test("empty states offer one unavailable primary action and say why", async ({ page }) => {
  for (const [path, action] of [
    ["/projects", "New project"],
    ["/servers", "Add server"],
    ["/backups", "Add destination"],
  ] as const) {
    await page.goto(path)
    const button = page.getByRole("button", { name: action })
    await expect(button).toHaveCount(1)
    await expect(button).toHaveAttribute("aria-disabled", "true")
    await expect(button).toHaveAccessibleDescription(/later release|once accounts/)
  }
})

test("unknown routes show a not-found page with a way back", async ({ page }) => {
  const response = await page.goto("/nope")
  expect(response?.status()).toBe(404)
  await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible()
  await page.getByRole("link", { name: "Go to Projects" }).click()
  await expect(page).toHaveURL(/\/projects$/)
})
