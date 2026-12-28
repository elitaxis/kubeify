import { useLocation } from "@tanstack/react-router"
import { createContext, use, useMemo, type ReactNode } from "react"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { SubnavBody } from "@/features/shared/subnav"
import { useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import { accountNav, currentItem, instanceSettings, orgSettings, visibleItems, type SubnavGroup } from "./nav"
import styles from "./settings.module.css"

// True when a layout route (SettingsShell / AccountShell) already renders the left subnav.
const InsideSubnavContext = createContext(false)

// One list for every settings page: the organization's group, then the instance's for instance admins.
function useSettingsGroups(): SubnavGroup[] {
  const { permissions, instanceAdmin } = useWorkspace()
  return useMemo(
    () => [{ ...orgSettings, items: visibleItems(orgSettings.items, permissions.can) }, ...(instanceAdmin ? [instanceSettings] : [])],
    [permissions, instanceAdmin],
  )
}

// Persistent layout for all /settings/* pages, the instance's included: keeps the left navigation column
// mounted and motionless across every route and tab switch.
export function SettingsShell({ children }: { children: ReactNode }) {
  const groups = useSettingsGroups()
  return (
    <InsideSubnavContext value={true}>
      <SubnavBody label="Settings" groups={groups}>
        {children}
      </SubnavBody>
    </InsideSubnavContext>
  )
}

// Persistent layout for all /account/* pages.
export function AccountShell({ children }: { children: ReactNode }) {
  return (
    <InsideSubnavContext value={true}>
      <SubnavBody label="Account" groups={[accountNav]}>
        {children}
      </SubnavBody>
    </InsideSubnavContext>
  )
}

// The page's item tabs (Members and Roles, Security's three) around its content, when its item has them.
function ItemTabs({ groups, children }: { groups: readonly SubnavGroup[]; children: ReactNode }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const current = currentItem(
    groups.flatMap((group) => group.items),
    pathname,
  )
  const tabs = current?.tabs && current.tabs.length > 1 ? current.tabs : null
  const tab = tabs ? currentItem(tabs, pathname) : undefined
  if (!tabs || !tab) return <div className={styles.bodyContent}>{children}</div>
  return (
    <ResourceTabs label={current?.label ?? "Settings"} tabs={tabs.map((item) => ({ value: item.to, label: item.label, link: linkTo({ to: item.to }) }))} value={tab.to}>
      {(value) => (value === tab.to ? <div className={styles.tabContent}>{children}</div> : null)}
    </ResourceTabs>
  )
}

// Every settings page renders inside this. Inside SettingsShell it renders only the item's tabs (if any) and
// body content; outside the shell it falls back to rendering the full SubnavBody.
export function SettingsBody({ children }: { children: ReactNode }) {
  const insideShell = use(InsideSubnavContext)
  const groups = useSettingsGroups()
  const body = <ItemTabs groups={groups}>{children}</ItemTabs>
  if (insideShell) return body
  return (
    <SubnavBody label="Settings" groups={groups}>
      {body}
    </SubnavBody>
  )
}

export function AccountBody({ children }: { children: ReactNode }) {
  const insideShell = use(InsideSubnavContext)
  if (insideShell) return <div className={styles.bodyContent}>{children}</div>
  return (
    <SubnavBody label="Account" groups={[accountNav]}>
      {children}
    </SubnavBody>
  )
}
