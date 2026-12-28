import { useLocation } from "@tanstack/react-router"
import { Tooltip, TooltipContent, TooltipTrigger } from "@ui-sdk/react/tooltip"
import { PanelLeftClose, PanelLeftOpen } from "lucide-react"
import { cloneElement, type ReactElement, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { useSingleKeyShortcuts } from "@/components/theme/shortcut-keys-switch"
import { attentionLabel, sectionMark, type AttentionMark } from "./attention"
import { chordLabel, isCurrentPath, navItems } from "./nav-items"
import { SIDEBAR_KEY, toggleSidebar, useSidebarCollapsed } from "./sidebar-state"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

// A section's mark: amber when something should be looked at, red when something is broken. Decorative; the
// link's name says it ("Settings — 2 items need attention").
export function AttentionDot({ mark, className }: { mark: AttentionMark | null; className?: string }) {
  if (!mark) return null
  return <span className={className ? `${styles.attentionDot} ${className}` : styles.attentionDot} data-tone={mark.tone} data-attention-dot="" aria-hidden="true" />
}

function Keys({ keys }: { keys: readonly string[] }) {
  return (
    <span className={styles.tipKeys} aria-hidden="true" data-shortcut-hint="">
      {keys.map((key) => (
        <kbd key={key}>{key}</kbd>
      ))}
    </span>
  )
}

// A sidebar control (`trigger`, rendered with `children` inside) and its tooltip: its name while the sidebar is a
// rail (the label is hidden then), and its keys while single-key shortcuts are on. Nothing to say: no tooltip.
export function SidebarTip({ label, keys, keysLabel, collapsed, trigger, children }: { label: string; keys?: readonly string[]; keysLabel?: string; collapsed: boolean; trigger: ReactElement; children: ReactNode }) {
  const shortcuts = useSingleKeyShortcuts()
  const showKeys = shortcuts && keys && keys.length > 0
  if (!collapsed && !showKeys) return cloneElement(trigger, undefined, children)
  return (
    <Tooltip delay={collapsed ? 150 : 300} type="description">
      <TooltipTrigger render={trigger}>{children}</TooltipTrigger>
      <TooltipContent className={styles.tip} side="right" sideOffset={8}>
        {collapsed ? <span aria-hidden="true">{label}</span> : null}
        {showKeys ? (
          <>
            <Keys keys={keys} />
            {keysLabel ? (
              <span className="visually-hidden" data-shortcut-hint="">
                Shortcut: {keysLabel}
              </span>
            ) : null}
          </>
        ) : null}
      </TooltipContent>
    </Tooltip>
  )
}

// The sections, Overview first: icon and name in a row, or just the icon while the sidebar is a rail. The current
// one is filled and set in full weight. A dot marks a section with something to look at.
export function RailNav({ workspace }: { workspace?: Workspace }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const collapsed = useSidebarCollapsed()
  return (
    <nav aria-label="Main" className={styles.railNav}>
      <ul className={styles.railList}>
        {navItems.map((item) => {
          const current = isCurrentPath(pathname, item.to)
          const Icon = item.icon
          const found = sectionMark(workspace?.attention, item.to)
          return (
            <li key={item.to}>
              <SidebarTip
                label={attentionLabel(item.label, found)}
                keys={["G", item.chord === "," ? "," : item.chord.toUpperCase()]}
                keysLabel={`G then ${chordLabel(item.chord)}`}
                collapsed={collapsed}
                trigger={<Link to={item.to} className={styles.railItem} current={current ? "page" : undefined} aria-label={found ? attentionLabel(item.label, found) : undefined} data-nav={item.to.slice(1)} />}
              >
                <span className={styles.railIcon}>
                  <Icon aria-hidden="true" />
                  <AttentionDot mark={found} className={styles.railIconDot} />
                </span>
                <span className={styles.railLabel}>{item.label}</span>
                <AttentionDot mark={found} className={styles.railLabelDot} />
              </SidebarTip>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}

// Collapses the sidebar to its icon rail and back ([ with single-key shortcuts on, or the palette).
export function SidebarToggle() {
  const collapsed = useSidebarCollapsed()
  const label = collapsed ? "Expand sidebar" : "Collapse sidebar"
  const shortcuts = useSingleKeyShortcuts()
  return (
    <SidebarTip
      label={label}
      keys={[SIDEBAR_KEY]}
      keysLabel={SIDEBAR_KEY}
      collapsed={collapsed}
      trigger={<button type="button" className={styles.sidebarToggle} onClick={toggleSidebar} aria-label={label} aria-expanded={!collapsed} aria-controls="sidebar" aria-keyshortcuts={shortcuts ? SIDEBAR_KEY : undefined} data-sidebar-toggle="" />}
    >
      {collapsed ? <PanelLeftOpen aria-hidden="true" /> : <PanelLeftClose aria-hidden="true" />}
    </SidebarTip>
  )
}

// Phones: the same destinations as a tab bar at the bottom.
export function TabBar({ workspace }: { workspace?: Workspace }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  return (
    <nav aria-label="Main" className={styles.tabBar} data-shell-chrome="">
      {navItems.map((item) => {
        const current = isCurrentPath(pathname, item.to)
        const Icon = item.icon
        const found = sectionMark(workspace?.attention, item.to)
        return (
          <Link key={item.to} to={item.to} className={styles.tabItem} current={current ? "page" : undefined} aria-label={found ? attentionLabel(item.label, found) : undefined}>
            <Icon aria-hidden="true" />
            <AttentionDot mark={found} className={styles.tabDot} />
            {item.label}
          </Link>
        )
      })}
    </nav>
  )
}
