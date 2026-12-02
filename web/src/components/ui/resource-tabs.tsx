"use client"

import { Tabs, TabsIndicator, TabsList, TabsPanel, TabsTab } from "@ui-sdk/react/tabs"
import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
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
}

export function ResourceTabs({ label, tabs, value, defaultValue, onValueChange, children }: ResourceTabsProps) {
  return (
    <Tabs
      {...(value === undefined ? { defaultValue: defaultValue ?? tabs[0]?.value } : { value })}
      onValueChange={(next) => {
        if (typeof next === "string") onValueChange?.(next)
      }}
      className={styles.tabs}
    >
      <TabsList aria-label={label} className={styles.list}>
        {tabs.map((tab) => (
          <TabsTab
            key={tab.value}
            value={tab.value}
            className={styles.tab}
            render={tab.href ? <Link href={tab.href} /> : undefined}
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
