import { createColorScheme, createLocalStorage, preferencesScript } from "@ui-sdk/core"
import { singleKeyShortcuts } from "./shortcut-keys"
import { sidebarLayout } from "./sidebar-layout"

export const THEME_STORAGE_KEY = "kubeify-color-scheme"

export const themeColors = { light: "#fcfcfb", dark: "#0f0f0e" } as const

export const colorScheme = createColorScheme({
  global: true,
  storage: createLocalStorage(THEME_STORAGE_KEY),
})

export type ColorSchemeChoice = "system" | "light" | "dark"

export const colorSchemeChoices: readonly { value: ColorSchemeChoice; label: string }[] = [
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
  { value: "system", label: "System" },
]

export function isColorSchemeChoice(value: unknown): value is ColorSchemeChoice {
  return value === "system" || value === "light" || value === "dark"
}

// Runs in <head> before first paint: sets data-color-scheme on <html> from storage,
// then points the theme-color metas at the explicit choice so browser chrome matches.
export function themeBootScript(): string {
  const applyScheme = preferencesScript([colorScheme, singleKeyShortcuts, sidebarLayout]) ?? ""
  const syncMeta = `(function(){try{var v=document.documentElement.getAttribute("data-color-scheme");var c=${JSON.stringify(
    themeColors,
  )};if(v==="light"||v==="dark"){var m=document.querySelectorAll('meta[name="theme-color"]');for(var i=0;i<m.length;i++)m[i].setAttribute("content",c[v])}}catch(e){}})();`
  return `${applyScheme};${syncMeta}`
}
