"use client"

import { Monitor, Moon, Palette, Sun } from "lucide-react"
import { useMemo } from "react"
import { navItems } from "@/components/shell/nav-items"
import { colorScheme } from "@/components/theme/color-scheme"
import { useRegisterCommands, type PaletteGroup } from "./registry"

const themeIcons = { light: Sun, dark: Moon, system: Monitor } as const

export function BaseCommands() {
  const navigation = useMemo<PaletteGroup>(
    () => ({
      id: "navigation",
      label: "Go to",
      order: 0,
      commands: navItems.map((item) => ({
        kind: "link",
        id: `nav:${item.href}`,
        label: item.label,
        href: item.href,
        icon: item.icon,
        keywords: item.keywords,
      })),
    }),
    [],
  )

  const preferences = useMemo<PaletteGroup>(
    () => ({
      id: "preferences",
      label: "Preferences",
      order: 100,
      catalog: true,
      commands: [
        {
          kind: "page",
          id: "theme",
          label: "Change theme…",
          icon: Palette,
          keywords: ["appearance", "dark mode", "light mode", "color scheme"],
          commands: (["light", "dark", "system"] as const).map((choice) => ({
            kind: "action",
            id: `theme:${choice}`,
            label: choice === "system" ? "Use system theme" : `Use ${choice} theme`,
            icon: themeIcons[choice],
            run: () => {
              colorScheme.set(choice)
            },
          })),
        },
      ],
    }),
    [],
  )

  useRegisterCommands(navigation)
  useRegisterCommands(preferences)
  return null
}
