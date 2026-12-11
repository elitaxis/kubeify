"use client"

import { usePreference } from "@ui-sdk/react/preferences"
import { useSyncExternalStore } from "react"
import { sidebarLayout } from "@/components/theme/sidebar-layout"

const noSubscribe = () => () => {}

// Expanded until hydration, like the static HTML (the attribute on <html> already has the saved width, so the
// CSS is right from first paint; only labels and tooltips wait for this).
export function useSidebarCollapsed(): boolean {
  const collapsed = usePreference(sidebarLayout).value === "collapsed"
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false)
  return hydrated && collapsed
}

export function toggleSidebar(): void {
  sidebarLayout.set(sidebarLayout.get().value === "collapsed" ? "expanded" : "collapsed")
}

// The toggle's single-key shortcut (while single-key shortcuts are on), shown in its tooltip and the palette.
export const SIDEBAR_KEY = "["
