import { Monitor, Moon, Palette, PanelLeftClose, PanelLeftOpen, Sun } from "lucide-react"
import { useMemo } from "react"
import { navItems } from "@/components/shell/nav-items"
import { SIDEBAR_KEY, toggleSidebar, useSidebarCollapsed } from "@/components/shell/sidebar-state"
import { colorScheme } from "@/components/theme/color-scheme"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { useIsPhone } from "@/lib/media"
import { linkTo } from "@/lib/links"
import { useRegisterCommands, type PaletteGroup } from "./registry"

const themeIcons = { light: Sun, dark: Moon, system: Monitor } as const

export function BaseCommands() {
  const keys = useSingleKeyShortcuts()
  const collapsed = useSidebarCollapsed()
  const phone = useIsPhone()
  const navigation = useMemo<PaletteGroup>(
    () => ({
      id: "navigation",
      label: "Go to",
      order: 0,
      commands: navItems.map((item) => ({
        kind: "link",
        id: `nav:${item.to}`,
        label: item.label,
        link: linkTo({ to: item.to }),
        icon: item.icon,
        keywords: item.keywords,
        keys: keys ? ["G", item.chord === "," ? "," : item.chord.toUpperCase()] : undefined,
      })),
    }),
    [keys],
  )

  const preferences = useMemo<PaletteGroup>(
    () => ({
      id: "preferences",
      label: "Preferences",
      order: 100,
      catalog: true,
      commands: [
        // Phones have no sidebar.
        ...(phone
          ? []
          : [
              {
                kind: "action" as const,
                id: "sidebar:toggle",
                label: collapsed ? "Expand sidebar" : "Collapse sidebar",
                icon: collapsed ? PanelLeftOpen : PanelLeftClose,
                keywords: ["sidebar", "rail", "collapse", "expand", "navigation", "labels"],
                keys: keys ? [SIDEBAR_KEY] : undefined,
                run: () => toggleSidebar(),
              },
            ]),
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
    [collapsed, keys, phone],
  )

  useRegisterCommands(navigation)
  useRegisterCommands(preferences)
  return null
}
