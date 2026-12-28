import { Tabs, TabsIndicator, TabsList, TabsPanel, TabsTab } from "@ui-sdk/react/tabs"
import { useLayoutEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react"
import { Link } from "@/components/ui/link"
import { marksByHref } from "@/components/shell/attention"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { AttentionDot } from "@/components/shell/sidebar-nav"
import { addressOf, type AppLink } from "@/lib/links"
import styles from "./resource-tabs.module.css"

export interface ResourceTab {
  value: string
  label: string
  link?: AppLink
  // The page whose attention entries mark this tab, when `link` is somewhere else (a canvas panel's tab links
  // into the canvas, but its entries point at the resource's own page).
  attentionLink?: AppLink
  // Other pages reached through this tab also mark it.
  also?: readonly AppLink[]
  count?: number
}

export const RESOURCE_TABS = ["Overview", "Deployments", "Domains", "Troubleshoot", "Security", "Settings"] as const
export const SERVER_TABS = ["Overview", "Apps", "Updates", "Terminal", "Settings"] as const

// The address of a tab whose name isn't its address (Variables lives at /environment, Apps at /workloads).
const TAB_VALUES: Record<string, string> = { Troubleshoot: "logs", General: "settings", Variables: "environment", Apps: "workloads" }

export function tabValue(label: string): string {
  return TAB_VALUES[label] ?? label.toLowerCase()
}

// With `linkFor`, each tab is a page of its own.
export function tabsFrom(labels: readonly string[], linkFor?: (value: string) => AppLink): ResourceTab[] {
  return labels.map((label) => {
    const value = tabValue(label)
    return linkFor ? { value, label, link: linkFor(value) } : { value, label }
  })
}

export interface ResourceTabsProps {
  label: string
  tabs: readonly ResourceTab[]
  value?: string
  defaultValue?: string
  onValueChange?: (value: string) => void
  // With links, each tab is a link: pass the route's tab as `value` and render only its panel.
  children: (value: string) => ReactNode
  // In a panel the strip is flush with the panel's edges and the content scrolls under it.
  variant?: "page" | "panel" | "subsection"
  wrapOnNarrow?: boolean
}

// Scrolls only the tab strip (never the page) so the selected tab is in view, when the selection or the tabs
// change and on resize (not on every render: each pass measures layout and sets up an observer).
function useSelectedTabInView(list: RefObject<HTMLDivElement | null>, selected: string | undefined, tabsKey: string) {
  useLayoutEffect(() => {
    const strip = list.current
    if (!strip) return
    const reveal = () => {
      const tab = strip.querySelector<HTMLElement>('[aria-selected="true"]')
      if (!tab) return
      const t = tab.getBoundingClientRect()
      const l = strip.getBoundingClientRect()
      if (t.left < l.left) strip.scrollBy({ left: -(l.left - t.left + 16) })
      else if (t.right > l.right) strip.scrollBy({ left: t.right - l.right + 16 })
    }
    reveal()
    const observer = new ResizeObserver(reveal)
    observer.observe(strip)
    return () => observer.disconnect()
  }, [list, selected, tabsKey])
}

export function ResourceTabs({ label, tabs, value, defaultValue, onValueChange, children, variant = "page", wrapOnNarrow }: ResourceTabsProps) {
  const list = useRef<HTMLDivElement>(null)
  // Uncontrolled tabs: follow the selection here too, so the strip scrolls when it changes.
  const [chosen, setChosen] = useState(defaultValue ?? tabs[0]?.value)
  useSelectedTabInView(list, value ?? chosen, tabs.map((tab) => `${tab.value}:${tab.count ?? ""}`).join("|"))
  // A tab whose page shows something that needs attention carries the sidebar's dot.
  const entries = useAttentionEntries()
  const markOf = (tab: ResourceTab) => tab.attentionLink ?? tab.link
  const hrefs = tabs.flatMap((tab) => {
    const link = markOf(tab)
    return link ? [link, ...(tab.also ?? [])].map(addressOf) : []
  })
  const hrefsKey = hrefs.join("|")
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `hrefsKey` stands for `hrefs`
  const marks = useMemo(() => marksByHref(entries, hrefs), [entries, hrefsKey])
  function tabMark(tab: ResourceTab) {
    const link = markOf(tab)
    const matches = (link ? [link, ...(tab.also ?? [])] : []).map((item) => marks.get(addressOf(item)))
    return matches.find((mark) => mark && mark.tone === "danger") ?? matches.find(Boolean)
  }
  return (
    <Tabs
      {...(value === undefined ? { defaultValue: defaultValue ?? tabs[0]?.value } : { value })}
      onValueChange={(next) => {
        if (typeof next !== "string") return
        setChosen(next)
        onValueChange?.(next)
      }}
      className={styles.tabs}
      data-variant={variant}
      data-wrap={wrapOnNarrow || undefined}
    >
      <TabsList ref={list} aria-label={label} className={styles.list}>
        {tabs.map((tab) => (
          <TabsTab
            key={tab.value}
            value={tab.value}
            className={styles.tab}
            render={tab.link ? <Link {...tab.link} /> : undefined}
          >
            {tab.label}
            {tab.count !== undefined ? <span className={styles.count}>{tab.count}</span> : null}
            {tabMark(tab) ? (
              <>
                <AttentionDot mark={tabMark(tab) ?? null} className={styles.attention} />
                <span className="visually-hidden"> — needs attention</span>
              </>
            ) : null}
          </TabsTab>
        ))}
        <TabsIndicator className={styles.indicator} />
      </TabsList>
      {tabs.map((tab) => (
        <TabsPanel key={tab.value} value={tab.value} className={styles.panel}>
          {children(tab.value)}
        </TabsPanel>
      ))}
    </Tabs>
  )
}
