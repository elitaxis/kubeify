"use client"

import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type RefObject } from "react"
import {
  clampPanelWidth,
  PANEL_STEP,
  PANEL_STEP_LARGE,
  panelBounds,
  panelGroup,
  readStoredPanelWidth,
  writeStoredPanelWidth,
  type PanelGroup,
  type PanelKind,
} from "./panel-resize-model"

export type { PanelGroup, PanelKind } from "./panel-resize-model"

export interface PanelResizeState {
  // Custom width in px, or null to use the CSS responsive default.
  width: number | null
  stageWidth: number
  min: number
  max: number
  // Live measured width for aria-valuenow.
  currentWidth: number
  resizing: boolean
  maximized: boolean
  setMaximized: (next: boolean | ((current: boolean) => boolean)) => void
  resetWidth: () => void
  handleProps: {
    onPointerDown: (event: PointerEvent<HTMLDivElement>) => void
    onPointerMove: (event: PointerEvent<HTMLDivElement>) => void
    onPointerUp: (event: PointerEvent<HTMLDivElement>) => void
    onPointerCancel: (event: PointerEvent<HTMLDivElement>) => void
    onDoubleClick: () => void
    onKeyDown: (event: KeyboardEvent<HTMLDivElement>) => void
  }
}

// Manages drag-to-resize, keyboard resize, double-click reset, localStorage persistence, and in-place maximize
// for the canvas's right-hand panel.
export function usePanelResize({
  kind,
  enabled,
  stageRef,
  panelRef,
  measuredWidth,
}: {
  kind: PanelKind | null
  enabled: boolean
  stageRef: RefObject<HTMLElement | null>
  panelRef: RefObject<HTMLElement | null>
  measuredWidth: number
}): PanelResizeState {
  const [stageWidth, setStageWidth] = useState(0)
  const [widths, setWidths] = useState<Partial<Record<PanelGroup, number>>>({})
  const [resizing, setResizing] = useState(false)
  const [maximized, setMaximized] = useState(false)
  const dragRef = useRef<{ pointerId: number; startX: number; startWidth: number; kind: PanelKind; lastWidth: number } | null>(null)

  // Measure the canvas stage so max width adapts cleanly when the window resizes.
  useEffect(() => {
    const el = stageRef.current
    if (!el) return
    const update = () => setStageWidth(el.clientWidth)
    update()
    const observer = new ResizeObserver(update)
    observer.observe(el)
    return () => observer.disconnect()
  }, [stageRef])

  // Load saved widths once on the client (avoids SSR hydration mismatch).
  useLayoutEffect(() => {
    const detail = readStoredPanelWidth("resource")
    const activity = readStoredPanelWidth("activity")
    const next: Partial<Record<PanelGroup, number>> = {}
    if (detail !== null) next.detail = detail
    if (activity !== null) next.activity = activity
    // eslint-disable-next-line react-hooks/set-state-in-effect -- hydrate client-only persisted width once before paint
    if (Object.keys(next).length > 0) setWidths(next)
  }, [])

  // Reset maximize whenever the panel closes or switches to phone modal mode.
  const active = Boolean(kind && enabled)
  const [wasActive, setWasActive] = useState(active)
  if (wasActive !== active) {
    setWasActive(active)
    if (!active && maximized) setMaximized(false)
  }

  // Keep global cursor and selection locked only during an active pointer drag.
  useEffect(() => {
    if (!resizing) return
    const prevCursor = document.body.style.cursor
    const prevSelect = document.body.style.userSelect
    document.body.style.cursor = "col-resize"
    document.body.style.userSelect = "none"
    return () => {
      document.body.style.cursor = prevCursor
      document.body.style.userSelect = prevSelect
    }
  }, [resizing])

  const effectiveKind: PanelKind = kind ?? "resource"
  const { min, max } = panelBounds(effectiveKind, stageWidth)
  const stored = widths[panelGroup(effectiveKind)] ?? null
  const width = stored === null ? null : clampPanelWidth(stored, min, max)
  const currentWidth = width ?? (measuredWidth > 0 ? Math.round(measuredWidth) : min)

  const setGroupWidth = useCallback((targetKind: PanelKind, next: number | null, persist: boolean) => {
    const group = panelGroup(targetKind)
    setWidths((prev) => {
      if (next === null) {
        if (!(group in prev)) return prev
        const copy = { ...prev }
        delete copy[group]
        return copy
      }
      if (prev[group] === next) return prev
      return { ...prev, [group]: next }
    })
    if (persist) writeStoredPanelWidth(targetKind, next)
  }, [])

  const resetWidth = useCallback(() => {
    if (!kind) return
    setMaximized(false)
    setGroupWidth(kind, null, true)
  }, [kind, setGroupWidth])

  const onPointerDown = useCallback(
    (event: PointerEvent<HTMLDivElement>) => {
      if (!kind || !enabled || maximized || event.button !== 0) return
      const panelEl = panelRef.current
      if (!panelEl) return
      event.preventDefault()
      event.currentTarget.setPointerCapture(event.pointerId)
      const startWidth = panelEl.offsetWidth
      dragRef.current = { pointerId: event.pointerId, startX: event.clientX, startWidth, kind, lastWidth: startWidth }
      setResizing(true)
    },
    [kind, enabled, maximized, panelRef],
  )

  const onPointerMove = useCallback(
    (event: PointerEvent<HTMLDivElement>) => {
      const drag = dragRef.current
      if (!drag || drag.pointerId !== event.pointerId) return
      const bounds = panelBounds(drag.kind, stageRef.current?.clientWidth ?? stageWidth)
      const next = clampPanelWidth(drag.startWidth + (drag.startX - event.clientX), bounds.min, bounds.max)
      drag.lastWidth = next
      setGroupWidth(drag.kind, next, false)
    },
    [stageRef, stageWidth, setGroupWidth],
  )

  const finishDrag = useCallback((event: PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current
    if (!drag || drag.pointerId !== event.pointerId) return
    dragRef.current = null
    setResizing(false)
    writeStoredPanelWidth(drag.kind, drag.lastWidth)
  }, [])

  const onKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      if (!kind || !enabled || maximized) return
      const bounds = panelBounds(kind, stageRef.current?.clientWidth ?? stageWidth)
      const base = width ?? panelRef.current?.offsetWidth ?? bounds.min
      const step = event.shiftKey ? PANEL_STEP_LARGE : PANEL_STEP
      let next: number | null | undefined
      if (event.key === "ArrowLeft") next = clampPanelWidth(base + step, bounds.min, bounds.max)
      else if (event.key === "ArrowRight") next = clampPanelWidth(base - step, bounds.min, bounds.max)
      // The separator's value is the panel width, so Home and End go to aria-valuemin and aria-valuemax.
      else if (event.key === "Home") next = bounds.min
      else if (event.key === "End") next = bounds.max
      else if (event.key === "Enter" || event.key === "0") next = null
      else return
      event.preventDefault()
      setGroupWidth(kind, next, true)
    },
    [kind, enabled, maximized, stageRef, stageWidth, width, panelRef, setGroupWidth],
  )

  return {
    width: maximized ? null : width,
    stageWidth,
    min,
    max,
    currentWidth,
    resizing,
    maximized,
    setMaximized,
    resetWidth,
    handleProps: {
      onPointerDown,
      onPointerMove,
      onPointerUp: finishDrag,
      onPointerCancel: finishDrag,
      onDoubleClick: resetWidth,
      onKeyDown,
    },
  }
}
