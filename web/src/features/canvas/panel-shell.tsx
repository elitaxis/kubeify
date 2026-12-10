"use client"

import { forwardRef, type CSSProperties, type KeyboardEvent, type ReactNode } from "react"
import { useReplacingLinks } from "@/lib/navigation"
import type { PanelKind, PanelResizeState } from "./panel-resize"
import styles from "./canvas.module.css"

const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]"

// The right-hand slot beside the canvas: a resource, or approvals and activity. On desktop it's a
// non-modal region and the canvas stays usable; on phones the resource panel is a full-screen modal
// dialog (the rest is inert, Tab wraps inside, Back closes it). The element stays the same across the
// breakpoint, so focus and state inside it survive a resize.
export const PanelShell = forwardRef<
  HTMLElement,
  { kind: PanelKind; labelledBy: string; modal: boolean; resize?: PanelResizeState; children: ReactNode }
>(function PanelShell({ kind, labelledBy, modal, resize, children }, ref) {
  // Links inside the panel that stay in it (tabs, deploys, "All deployments") replace the history entry.
  const onClickCapture = useReplacingLinks()
  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (!modal || event.key !== "Tab") return
    const panel = event.currentTarget
    const items = [...panel.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.tabIndex >= 0 && el.getClientRects().length > 0 && !el.closest("[inert], [hidden]"))
    if (items.length === 0) return
    const index = items.indexOf(document.activeElement as HTMLElement)
    const last = items.length - 1
    if (event.shiftKey && index <= 0) {
      event.preventDefault()
      items[last]!.focus()
    } else if (!event.shiftKey && (index === last || index === -1)) {
      event.preventDefault()
      items[0]!.focus()
    }
  }
  const panelId = `${kind}-panel`
  const canResize = Boolean(resize && !modal && !resize.maximized)
  const style: CSSProperties | undefined = !modal && resize && !resize.maximized && resize.width !== null ? { width: `${resize.width}px` } : undefined
  return (
    <section
      ref={ref}
      id={panelId}
      className={styles.panel}
      style={style}
      data-kind={kind}
      data-canvas-panel=""
      data-maximized={!modal && resize?.maximized ? "" : undefined}
      data-resizing={!modal && resize?.resizing ? "" : undefined}
      aria-labelledby={labelledBy}
      role={modal ? "dialog" : undefined}
      aria-modal={modal ? true : undefined}
      onKeyDown={onKeyDown}
      onClickCapture={onClickCapture}
    >
      {canResize && resize ? (
        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize panel"
          aria-controls={panelId}
          aria-valuemin={resize.min}
          aria-valuemax={resize.max}
          aria-valuenow={resize.currentWidth}
          tabIndex={0}
          title="Drag to resize · double-click to reset"
          className={styles.resizeHandle}
          data-panel-resize-handle=""
          data-resizing={resize.resizing ? "" : undefined}
          {...resize.handleProps}
        />
      ) : null}
      {children}
    </section>
  )
})
