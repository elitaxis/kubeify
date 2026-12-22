import type { Page } from "@playwright/test"

export const THEME_KEY = "kubeify-color-scheme"

export const sections = [
  { path: "/overview", label: "Overview", heading: "Overview" },
  { path: "/projects", label: "Projects", heading: "Projects" },
  { path: "/servers", label: "Servers", heading: "Servers" },
  { path: "/builds", label: "Builds", heading: "Builds" },
  { path: "/backups", label: "Backups", heading: "Backups" },
  { path: "/chat", label: "AI chat", heading: "AI chat" },
  { path: "/settings", label: "Settings", heading: "Settings" },
] as const

export const themeBackgrounds = { light: "rgb(252, 252, 251)", dark: "rgb(15, 15, 14)" } as const
export const themeColors = { light: "#fcfcfb", dark: "#0f0f0e" } as const

export const galleryPages = [
  { path: "/_gallery", label: "Design kit", slug: "gallery-kit" },
  { path: "/_gallery/screens/setup", label: "First-run setup mock", slug: "mock-setup" },
  { path: "/_gallery/screens/sign-in", label: "Sign-in mock", slug: "mock-sign-in" },
  { path: "/_gallery/screens/overview", label: "Overview sample", slug: "sample-overview" },
  { path: "/_gallery/screens/projects", label: "Projects list mock", slug: "mock-projects" },
  { path: "/_gallery/screens/project", label: "Project overview mock", slug: "mock-project" },
  { path: "/_gallery/screens/create", label: "Add a resource mock", slug: "mock-create" },
  { path: "/_gallery/screens/app", label: "App resource mock", slug: "mock-app" },
  { path: "/_gallery/screens/deploy-log", label: "Deploy log mock", slug: "mock-deploy-log" },
  { path: "/_gallery/screens/servers", label: "Servers list mock", slug: "mock-servers" },
  { path: "/_gallery/screens/server", label: "Server overview mock", slug: "mock-server" },
  { path: "/_gallery/screens/server-pool", label: "Servers sample", slug: "sample-servers" },
  { path: "/_gallery/screens/server-host", label: "Server sample", slug: "sample-server" },
  { path: "/_gallery/screens/resource-sample", label: "Resource sample", slug: "sample-resource" },
  { path: "/_gallery/screens/deployment-sample", label: "Deploy sample", slug: "sample-deployment" },
] as const

// Pages outside the app shell have no palette trigger to wait on.
export async function settled(page: Page) {
  await page.waitForFunction(() => document.readyState === "complete" && document.documentElement.hasAttribute("data-hydrated"))
  await page.evaluate(() => document.fonts.ready)
}

export async function useSavedTheme(page: Page, theme: "light" | "dark" | "system", path = "/projects") {
  await page.goto(path)
  await page.evaluate(([key, value]) => localStorage.setItem(key, value), [THEME_KEY, theme] as const)
  await page.reload()
}

// Hydrated, and past the session check (the app shows a busy placeholder until it knows who you are).
export async function hydrated(page: Page) {
  await page.waitForFunction(() => document.documentElement.hasAttribute("data-hydrated") && !document.querySelector('main[aria-busy="true"]'))
}

export function palette(page: Page) {
  return page.getByRole("dialog", { name: "Search or jump to" })
}
