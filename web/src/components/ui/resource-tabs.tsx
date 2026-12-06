"use client"

import { Tabs, TabsIndicator, TabsList, TabsPanel, TabsTab } from "@ui-sdk/react/tabs"
import type { Route } from "next"
import Link from "next/link"
import { useLayoutEffect, useRef, type ReactNode, type RefObject } from "react"
import styles from "./resource-tabs.module.css"

export interface ResourceTab {
  value: string
  label: string
  href?: Route
  count?: number
}

export const RESOURCE_TABS = ["Overview", "Deployments", "Logs", "Terminal", "Environment", "Domains", "Settings"] as const
export const SERVER_TABS = ["Overview", "Workloads", "Updates", "Terminal", "Settings"] as const

export function tabsFrom(labels: readonly string[], base?: string): ResourceTab[] {
  return labels.map((label) => {
    const value = label.toLowerCase()
    return base ? { value, label, href: `${base}/${value === "overview" ? "" : value}`.replace(/\/$/, "") as Route } : { value, label }
  })
}

export interface ResourceTabsProps {
  label: string
  tabs: readonly ResourceTab[]
  value?: string
  defaultValue?: string
  onValueChange?: (value: string) => void
  // With hrefs, each tab is a link: pass the route's tab as `value` and render only its panel.
  children: (value: string) => ReactNode
  // In a panel the strip is flush with the panel's edges and the content scrolls under it.
  variant?: "page" | "panel"
}

// Scrolls only the tab strip (never the page) so the selected tab is in view, after every render and resize.
function useSelectedTabInView(list: RefObject<HTMLDivElement | null>) {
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
  })
}

export function ResourceTabs({ label, tabs, value, defaultValue, onValueChange, children, variant = "page" }: ResourceTabsProps) {
  const list = useRef<HTMLDivElement>(null)
  useSelectedTabInView(list)
  return (
    <Tabs
      {...(value === undefined ? { defaultValue: defaultValue ?? tabs[0]?.value } : { value })}
      onValueChange={(next) => {
        if (typeof next === "string") onValueChange?.(next)
      }}
      className={styles.tabs}
      data-variant={variant}
    >
      <TabsList ref={list} aria-label={label} className={styles.list}>
        {tabs.map((tab) => (
          <TabsTab
            key={tab.value}
            value={tab.value}
            className={styles.tab}
            // In the canvas's panel the panel is one history entry: switching tabs replaces it.
            render={tab.href ? <Link href={tab.href} replace={variant === "panel"} scroll={variant === "panel" ? false : undefined} /> : undefined}
          >
            {tab.label}
            {tab.count !== undefined ? <span className={styles.count}>{tab.count}</span> : null}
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
