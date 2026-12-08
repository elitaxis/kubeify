"use client"

import type { Route } from "next"
import { usePathname } from "next/navigation"
import { useMemo, type ReactNode } from "react"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { SubnavBody, SubnavStep } from "@/features/shared/subnav"
import { useWorkspace } from "@/lib/workspace"
import { accountNav, currentItem, instanceHome, instanceSettings, isInstancePath, orgSettings, visibleItems } from "./nav"
import styles from "./settings.module.css"

// Every settings page renders inside this. Organization pages get the organization's list (and, for instance
// admins, a step into the instance's own list); pages grouped under one entry (Members and Roles; Security's
// runtime policy, audit log and terminal sessions) get their siblings as tabs above the content.
export function SettingsBody({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const { instanceAdmin } = useWorkspace()
  return instanceAdmin && isInstancePath(pathname) ? <InstanceBody>{children}</InstanceBody> : <OrgBody pathname={pathname}>{children}</OrgBody>
}

function OrgBody({ pathname, children }: { pathname: string; children: ReactNode }) {
  const { permissions, instanceAdmin } = useWorkspace()
  const items = useMemo(() => visibleItems(orgSettings.items, permissions.can), [permissions])
  const current = currentItem(items, pathname)
  const tabs = current?.tabs && current.tabs.length > 1 ? current.tabs : null
  const tab = tabs ? currentItem(tabs, pathname) : undefined
  return (
    <SubnavBody
      label="Settings"
      groups={[{ label: orgSettings.label, items }]}
      indexHref={"/settings" as Route}
      // The overview lists the same places, with what's in them, so phones don't get the list twice.
      phoneIndexNav={false}
      after={instanceAdmin ? <SubnavStep href={instanceHome} label="Instance" direction="into" /> : null}
    >
      {tabs && tab ? (
        <ResourceTabs label={current?.label ?? "Settings"} tabs={tabs.map((item) => ({ value: item.href, label: item.label, href: item.href }))} value={tab.href}>
          {(value) => (value === tab.href ? <div className={styles.tabContent}>{children}</div> : null)}
        </ResourceTabs>
      ) : (
        children
      )}
    </SubnavBody>
  )
}

function InstanceBody({ children }: { children: ReactNode }) {
  return (
    <SubnavBody label="Instance settings" groups={[instanceSettings]} indexHref={instanceHome} before={<SubnavStep href={"/settings" as Route} label="Settings" direction="up" />}>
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
