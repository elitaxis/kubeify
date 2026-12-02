"use client"

import type { Route } from "next"
import { useMemo, type ReactNode } from "react"
import { SubnavBody } from "@/features/shared/subnav"
import { useWorkspace } from "@/lib/workspace"
import { accountNav, instanceSettings, orgSettings, personalSettings, type SubnavGroup } from "./nav"

export function SettingsBody({ children }: { children: ReactNode }) {
  const { permissions, instanceAdmin } = useWorkspace()
  const groups = useMemo<SubnavGroup[]>(() => {
    const org = { ...orgSettings, items: orgSettings.items.filter((item) => !item.permission || permissions.can(item.permission)) }
    return [org, ...(instanceAdmin ? [instanceSettings] : []), personalSettings]
  }, [permissions, instanceAdmin])
  return (
    <SubnavBody label="Settings" groups={groups} indexHref={"/settings" as Route}>
      {children}
    </SubnavBody>
  )
}

export function AccountBody({ children }: { children: ReactNode }) {
  return (
    <SubnavBody label="Account" groups={[accountNav]} indexHref={"/account" as Route}>
      {children}
    </SubnavBody>
  )
}
