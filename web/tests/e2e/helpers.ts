import type { Page } from "@playwright/test"

export const THEME_KEY = "kubeify-color-scheme"

export const sections = [
  { path: "/projects", label: "Projects", heading: "Projects" },
  { path: "/servers", label: "Servers", heading: "Servers" },
  { path: "/backups", label: "Backups", heading: "Backups" },
  { path: "/settings", label: "Settings", heading: "Settings" },
] as const

export const themeBackgrounds = { light: "rgb(250, 250, 249)", dark: "rgb(19, 21, 24)" } as const

export async function useSavedTheme(page: Page, theme: "light" | "dark" | "system", path = "/projects") {
  await page.goto(path)
  await page.evaluate(([key, value]) => localStorage.setItem(key, value), [THEME_KEY, theme] as const)
  await page.reload()
}

export async function hydrated(page: Page) {
  await page.waitForFunction(() => document.querySelector('[data-slot="dialog-trigger"]')?.hasAttribute("aria-keyshortcuts"))
}

export function palette(page: Page) {
  return page.getByRole("dialog", { name: "Command palette" })
}
