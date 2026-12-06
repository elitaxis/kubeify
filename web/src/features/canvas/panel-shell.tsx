"use client"

import { forwardRef, type KeyboardEvent, type ReactNode } from "react"
import { useReplacingLinks } from "@/lib/navigation"
import styles from "./canvas.module.css"

const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]"

// The right-hand slot beside the canvas: a resource, or approvals and activity. On desktop it's a
// non-modal region and the canvas stays usable; on phones the resource panel is a full-screen modal
// dialog (the rest is inert, Tab wraps inside, Back closes it). The element stays the same across the
// breakpoint, so focus and state inside it survive a resize.
export const PanelShell = forwardRef<HTMLElement, { kind: "resource" | "activity"; labelledBy: string; modal: boolean; children: ReactNode }>(
  function PanelShell({ kind, labelledBy, modal, children }, ref) {
    // Links inside the panel that stay in it (tabs, deploys, "All deployments") replace the history entry.
    const onClickCapture = useReplacingLinks()
    const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
      if (!modal || event.key !== "Tab") return
      const panel = event.currentTarget
      const items = [...panel.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.tabIndex >= 0 && el.getClientRects().length > 0 && !el.closest("[inert], [hidden]"))
      if (items.length === 0) return
      const index = items.indexOf(document.activeElement as HTMLElement)
      const last = items.length - 1
      if (event.shiftKey && (index <= 0)) {
        event.preventDefault()
        items[last]!.focus()
      } else if (!event.shiftKey && (index === last || index === -1)) {
        event.preventDefault()
        items[0]!.focus()
      }
    }
    return (
      <section
        ref={ref}
        id={kind === "resource" ? "resource-panel" : "activity-panel"}
        className={styles.panel}
        data-kind={kind}
        data-canvas-panel=""
        aria-labelledby={labelledBy}
        role={modal ? "dialog" : undefined}
        aria-modal={modal ? true : undefined}
        onKeyDown={onKeyDown}
        onClickCapture={onClickCapture}
      >
        {children}
      </section>
    )
  },
)
