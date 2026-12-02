"use client"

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
  disabled?: boolean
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
}

type Registry = ReadonlyMap<string, PaletteGroup>
type Register = (group: PaletteGroup) => () => void

const RegisterContext = createContext<Register | null>(null)
const GroupsContext = createContext<PaletteGroup[] | null>(null)

export function CommandRegistryProvider({ children }: { children: ReactNode }) {
  const [registry, setRegistry] = useState<Registry>(() => new Map())

  const register = useCallback<Register>((group) => {
    setRegistry((current) => new Map(current).set(group.id, group))
    return () =>
      setRegistry((current) => {
        if (current.get(group.id) !== group) return current
        const next = new Map(current)
        next.delete(group.id)
        return next
      })
  }, [])

  const groups = useMemo(
    () => [...registry.values()].sort((a, b) => a.order - b.order || a.label.localeCompare(b.label)),
    [registry],
  )

  return (
    <RegisterContext value={register}>
      <GroupsContext value={groups}>{children}</GroupsContext>
    </RegisterContext>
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
  useEffect(() => (group ? register(group) : undefined), [group, register])
}

export function useCommandGroups(): PaletteGroup[] {
  return useRequired(use(GroupsContext))
}
