"use client"

import { createDialogController } from "@ui-sdk/react/dialog"
import type { Route } from "next"
import type { LucideIcon } from "lucide-react"
import { createContext, use, useCallback, useEffect, useMemo, useState, type ReactNode } from "react"

export interface PaletteContext {
  navigate: (href: Route) => void
}

interface PaletteCommandBase {
  id: string
  label: string
  keywords?: string[]
  icon?: LucideIcon
  shortcut?: string
  // Keys shown for a shortcut that works outside the palette ("A", or "G" then "P").
  keys?: string[]
  // A quieter word after the label: where the command acts ("larchwood · production").
  hint?: string
  disabled?: boolean
  // Hidden while a command with this id is registered: the page's own "open api" replaces the shell's
  // "api" link to the same resource.
  yieldsTo?: string
}

export type PaletteCommand =
  | (PaletteCommandBase & { kind: "link"; href: Route })
  | (PaletteCommandBase & { kind: "action"; run: (context: PaletteContext) => void | Promise<void> })
  | (PaletteCommandBase & { kind: "page"; commands: PaletteCommand[] })

export interface PaletteGroup {
  id: string
  label: string
  order: number
  commands: PaletteCommand[]
  // Searched, not browsed: hidden until something is typed. Everything the shell registers (projects,
  // servers, resources, settings pages) is; the current page's own commands and Go to are not.
  catalog?: boolean
}

type Registry = ReadonlyMap<string, { group: PaletteGroup; catalog: boolean }>
type Register = (group: PaletteGroup, catalog: boolean) => () => void

type PaletteController = ReturnType<typeof createDialogController<unknown, unknown>>

const RegisterContext = createContext<Register | null>(null)
const PaletteContext = createContext<PaletteController | null>(null)
const GroupsContext = createContext<PaletteGroup[] | null>(null)
const OpenContext = createContext<readonly [boolean, (open: boolean) => void] | null>(null)
const CatalogContext = createContext(false)

// Commands registered inside are catalog commands (see `PaletteGroup.catalog`).
export function CatalogCommands({ children }: { children: ReactNode }) {
  return <CatalogContext value={true}>{children}</CatalogContext>
}

export function CommandRegistryProvider({ children }: { children: ReactNode }) {
  const [registry, setRegistry] = useState<Registry>(() => new Map())
  const [palette] = useState(() => createDialogController<unknown, unknown>())
  const [open, setOpen] = useState(false)
  const openState = useMemo(() => [open, setOpen] as const, [open])

  const register = useCallback<Register>((group, catalog) => {
    setRegistry((current) => new Map(current).set(group.id, { group, catalog }))
    return () =>
      setRegistry((current) => {
        if (current.get(group.id)?.group !== group) return current
        const next = new Map(current)
        next.delete(group.id)
        return next
      })
  }, [])

  const groups = useMemo(
    () =>
      [...registry.values()]
        .map(({ group, catalog }) => (catalog && !group.catalog ? { ...group, catalog } : group))
        .sort((a, b) => a.order - b.order || a.label.localeCompare(b.label)),
    [registry],
  )

  return (
    <PaletteContext value={palette}>
      <OpenContext value={openState}>
        <RegisterContext value={register}>
          <GroupsContext value={groups}>{children}</GroupsContext>
        </RegisterContext>
      </OpenContext>
    </PaletteContext>
  )
}

function useRequired<T>(value: T | null): T {
  if (value === null) throw new Error("Command palette hooks need a CommandRegistryProvider above them.")
  return value
}

// Pages and features add their own commands (projects, apps, servers, actions) with this hook.
// Pass a memoized group: a new object on every render re-registers it.
export function useRegisterCommands(group: PaletteGroup | null): void {
  const register = useRequired(use(RegisterContext))
  const catalog = use(CatalogContext)
  useEffect(() => (group ? register(group, catalog) : undefined), [group, register, catalog])
}

export function useCommandGroups(): PaletteGroup[] {
  return useRequired(use(GroupsContext))
}

// One palette, opened from the sidebar search, the phone bar, or code.
export function usePaletteController(): PaletteController {
  return useRequired(use(PaletteContext))
}

// Whether the palette is open, for commands that load what they list only once someone looks.
export function usePaletteOpen(): boolean {
  return useRequired(use(OpenContext))[0]
}

export function usePaletteOpenState(): readonly [boolean, (open: boolean) => void] {
  return useRequired(use(OpenContext))
}
