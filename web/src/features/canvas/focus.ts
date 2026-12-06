"use client"

import type { RefObject } from "react"

// Focus that has to wait for something to render: the panel heading after opening (the panel loads its
// resource first), a tile after closing, a button a palette command pointed at.
export type PendingFocus = { kind: "heading" } | { kind: "node"; id: string } | { kind: "selector"; selector: string } | { kind: "element"; element: HTMLElement } | null

export function visible(element: Element | null): element is HTMLElement {
  return element instanceof HTMLElement && element.getClientRects().length > 0 && !element.closest("[inert]")
}

export function findVisible(selector: string): HTMLElement | null {
  for (const element of document.querySelectorAll(selector)) if (visible(element)) return element
  return null
}

// Tries the pending focus; keeps it while only a placeholder (the loading panel's heading) is there.
export function applyPendingFocus(pending: RefObject<PendingFocus>): void {
  const want = pending.current
  if (!want) return
  let target: HTMLElement | null = null
  let final = true
  if (want.kind === "heading") {
    // A resource's heading: the add panel places its own focus and may still be on its way out.
    target = findVisible("[data-canvas-panel]:not([data-kind='add']) [data-panel-heading]")
    final = target?.dataset.panelHeading !== "loading"
  } else if (want.kind === "element") {
    if (!want.element.isConnected) {
      pending.current = null
      return
    }
    // Still behind a closing dialog's inert: try again once it's lifted. Hidden for good: give up.
    if (want.element.closest("[inert]")) return
    if (!visible(want.element)) {
      pending.current = null
      return
    }
    target = want.element
  } else if (want.kind === "node") {
    target = findVisible(`[data-node-id="${CSS.escape(want.id)}"], [data-row-key="${CSS.escape(want.id)}"]`)
  } else {
    target = findVisible(want.selector)
    // A button inside the panel may still be loading: hold the heading meanwhile.
    if (!target && want.selector.includes("[data-canvas-panel]")) {
      target = findVisible("[data-canvas-panel] [data-panel-heading]")
      final = false
    }
  }
  if (!target) return
  target.focus({ preventScroll: Boolean(target.closest("[data-canvas-world]")) })
  if (final) pending.current = null
}
