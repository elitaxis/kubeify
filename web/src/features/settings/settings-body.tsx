"use client"

import type { Route } from "next"
import { usePathname } from "next/navigation"
import { createContext, use, useMemo, type ReactNode } from "react"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { SubnavBody, SubnavStep } from "@/features/shared/subnav"
import { useWorkspace } from "@/lib/workspace"
import { accountNav, currentItem, instanceHome, instanceSettings, isInstancePath, orgSettings, visibleItems } from "./nav"
import styles from "./settings.module.css"

// True when a persistent Next.js layout (SettingsShell / AccountShell) already renders the left subnav.
const InsideSubnavContext = createContext(false)

// Persistent layout for all /settings/* and /settings/instance/* pages: keeps the left navigation column
// mounted and motionless across every route and tab switch.
export function SettingsShell({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const { permissions, instanceAdmin } = useWorkspace()
  const items = useMemo(() => visibleItems(orgSettings.items, permissions.can), [permissions])
  const inInstance = instanceAdmin && isInstancePath(pathname)
  return (
    <InsideSubnavContext value={true}>
      {inInstance ? (
        <SubnavBody
          label="Instance settings"
          groups={[instanceSettings]}
          indexHref={instanceHome}
          before={<SubnavStep href={"/settings" as Route} label="Settings" direction="up" />}
        >
          {children}
        </SubnavBody>
      ) : (
        <SubnavBody
          label="Settings"
          groups={[{ label: orgSettings.label, items }]}
          indexHref={"/settings" as Route}
          // The overview lists the same places, with what's in them, so phones don't get the list twice.
          phoneIndexNav={false}
          after={instanceAdmin ? <SubnavStep href={instanceHome} label="Instance" direction="into" /> : null}
        >
          {children}
        </SubnavBody>
      )}
    </InsideSubnavContext>
  )
}

// Persistent layout for all /account/* pages.
export function AccountShell({ children }: { children: ReactNode }) {
  return (
    <InsideSubnavContext value={true}>
      <SubnavBody label="Account" groups={[accountNav]} indexHref={"/account" as Route}>
        {children}
      </SubnavBody>
    </InsideSubnavContext>
  )
}

// Every settings page renders inside this. Inside SettingsShell it renders only the section's tabs (if any)
// and body content; outside the shell it falls back to rendering the full SubnavBody.
export function SettingsBody({ children }: { children: ReactNode }) {
  const insideShell = use(InsideSubnavContext)
  const pathname = usePathname()
  const { permissions, instanceAdmin } = useWorkspace()
  const items = useMemo(() => visibleItems(orgSettings.items, permissions.can), [permissions])
  const inInstance = instanceAdmin && isInstancePath(pathname)

  if (insideShell) {
    if (inInstance) return <div className={styles.bodyContent}>{children}</div>
    const current = currentItem(items, pathname)
    const tabs = current?.tabs && current.tabs.length > 1 ? current.tabs : null
    const tab = tabs ? currentItem(tabs, pathname) : undefined
    if (tabs && tab) {
      return (
        <ResourceTabs label={current?.label ?? "Settings"} tabs={tabs.map((item) => ({ value: item.href, label: item.label, href: item.href }))} value={tab.href}>
          {(value) => (value === tab.href ? <div className={styles.tabContent}>{children}</div> : null)}
        </ResourceTabs>
      )
    }
    return <div className={styles.bodyContent}>{children}</div>
  }

  return inInstance ? (
    <SubnavBody label="Instance settings" groups={[instanceSettings]} indexHref={instanceHome} before={<SubnavStep href={"/settings" as Route} label="Settings" direction="up" />}>
      {children}
    </SubnavBody>
  ) : (
    <OrgBodyFallback pathname={pathname} items={items} instanceAdmin={instanceAdmin}>
      {children}
    </OrgBodyFallback>
  )
}

function OrgBodyFallback({
  pathname,
  items,
  instanceAdmin,
  children,
}: {
  pathname: string
  items: ReturnType<typeof visibleItems>
  instanceAdmin: boolean
  children: ReactNode
}) {
  const current = currentItem(items, pathname)
  const tabs = current?.tabs && current.tabs.length > 1 ? current.tabs : null
  const tab = tabs ? currentItem(tabs, pathname) : undefined
  return (
    <SubnavBody
      label="Settings"
      groups={[{ label: orgSettings.label, items }]}
      indexHref={"/settings" as Route}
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

export function AccountBody({ children }: { children: ReactNode }) {
  const insideShell = use(InsideSubnavContext)
  if (insideShell) return <div className={styles.bodyContent}>{children}</div>
  return (
    <SubnavBody label="Account" groups={[accountNav]} indexHref={"/account" as Route}>
      {children}
    </SubnavBody>
  )
}
