"use client"

import { Preferences } from "@ui-sdk/react/preferences"
import { useEffect, type ReactNode } from "react"
import { colorScheme, themeColors } from "./color-scheme"

function syncThemeColorMeta(choice: string) {
  const metas = document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')
  for (const meta of metas) {
    const media = meta.getAttribute("media") ?? ""
    const fallback = media.includes("dark") ? themeColors.dark : themeColors.light
    meta.content = choice === "light" || choice === "dark" ? themeColors[choice] : fallback
  }
}

export function ThemePreferences({ children }: { children: ReactNode }) {
  useEffect(() => colorScheme.subscribe(({ value }) => syncThemeColorMeta(value)), [])
  return <Preferences preferences={[colorScheme]}>{children}</Preferences>
}
