"use client"

import { Maximize, Minus, Plus } from "lucide-react"
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react"
import type { GhostDraft } from "@/features/create/parts"
import { autoLayout, NODE_WIDTH, type CanvasNode, type Edge } from "./model"
import { GhostTile, Tile } from "./tile"
import styles from "./canvas.module.css"

const MIN_ZOOM = 0.4
const MAX_ZOOM = 1.5
// Room for the canvas header above and the zoom bar below when fitting.
const PAD_X = 48
const PAD_TOP = 64
const PAD_BOTTOM = 64

interface View {
  mode: "fit" | "manual"
  zoom: number
  x: number
  y: number
}

const fitView: View = { mode: "fit", zoom: 1, x: 0, y: 0 }

export interface ProjectCanvasProps {
  label: string
  nodes: readonly CanvasNode[]
  edges: readonly Edge[]
  openId?: string | null
  // How the tile was chosen: arrows move the selection and keep focus on the canvas.
  onOpen: (id: string, how: "pointer" | "keyboard" | "arrow") => void
  // Width the panel covers on the right; Fit uses what's left.
  insetRight: number
  // True while the user actively drags the panel edge: keeps canvas refit responsive without transition lag.
  resizing?: boolean
  // A new value (another environment) fits again.
  resetKey?: string
  // The resource being added, as a dashed tile right of the others. It's left out of the layout and of Fit, so
  // typing its name never moves or rescales the canvas.
  ghost?: GhostDraft | null
}

export function ProjectCanvas({ label, nodes, edges, openId, onOpen, insetRight, resizing = false, resetKey, ghost }: ProjectCanvasProps) {
  const area = useRef<HTMLDivElement>(null)
  const tiles = useRef(new Map<string, HTMLButtonElement>())
  const [heights, setHeights] = useState<Record<string, number>>({})
  const [size, setSize] = useState({ w: 0, h: 0 })
  const [view, setView] = useState<View>(fitView)
  const [animate, setAnimate] = useState(true)
  const drag = useRef<{ x: number; y: number; ox: number; oy: number; id: number } | null>(null)
  const [dragging, setDragging] = useState(false)

  const layout = useMemo(() => autoLayout(nodes, edges, heights), [nodes, edges, heights])

  // Tiles grow with an approval strip or a stage bar; their measured heights feed the layout.
  const ids = nodes.map((node) => node.id).join(",")
  useLayoutEffect(() => {
    const observer = new ResizeObserver((entries) => {
      setHeights((current) => {
        let next = current
        for (const entry of entries) {
          const el = entry.target as HTMLElement
          const id = el.dataset.nodeId
          if (id && current[id] !== el.offsetHeight) next = { ...next, [id]: el.offsetHeight }
        }
        return next
      })
    })
    for (const el of tiles.current.values()) observer.observe(el)
    return () => observer.disconnect()
  }, [ids])

  useEffect(() => {
    const el = area.current
    if (!el) return
    const observer = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }))
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  // Another environment: fit again.
  const [fittedFor, setFittedFor] = useState(resetKey)
  if (fittedFor !== resetKey) {
    setFittedFor(resetKey)
    setView(fitView)
  }

  const availW = Math.max(0, size.w - insetRight - PAD_X)
  const availH = Math.max(0, size.h - PAD_TOP - PAD_BOTTOM)
  const fitZoom = layout.width && layout.height ? Math.max(MIN_ZOOM, Math.min(1, availW / layout.width, availH / layout.height)) : 1
  const zoom = view.mode === "fit" ? fitZoom : view.zoom
  const offsetX = Math.round(PAD_X / 2 + (availW - layout.width * zoom) / 2 + view.x)
  const offsetY = Math.round(PAD_TOP - 8 + Math.max(0, (availH - layout.height * zoom) / 2 - 16) + view.y)

  const setZoom = (next: number) => {
    setAnimate(true)
    setView((current) => ({ ...current, mode: "manual", zoom: Math.round(Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, next)) * 100) / 100 }))
  }

  // Wheel pans; Ctrl or Command with the wheel (and trackpad pinch) zooms. Non-passive, so the page never scrolls.
  useEffect(() => {
    const el = area.current
    if (!el) return
    const onWheel = (event: WheelEvent) => {
      event.preventDefault()
      setAnimate(false)
      if (event.ctrlKey || event.metaKey) {
        setView((current) => {
          const base = current.mode === "fit" ? fitZoom : current.zoom
          return { ...current, mode: "manual", zoom: Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, base * (event.deltaY < 0 ? 1.08 : 0.92))) }
        })
      } else {
        setView((current) => ({ ...current, mode: current.mode === "fit" ? "manual" : current.mode, zoom: current.mode === "fit" ? fitZoom : current.zoom, x: current.x - event.deltaX, y: current.y - event.deltaY }))
      }
    }
    el.addEventListener("wheel", onWheel, { passive: false })
    return () => el.removeEventListener("wheel", onWheel)
  }, [fitZoom])

  const onPointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || (event.target as HTMLElement).closest("button")) return
    drag.current = { x: event.clientX, y: event.clientY, ox: view.x, oy: view.y, id: event.pointerId }
    event.currentTarget.setPointerCapture(event.pointerId)
    setAnimate(false)
    setDragging(true)
  }
  const onPointerMove = (event: PointerEvent<HTMLDivElement>) => {
    const start = drag.current
    if (!start || start.id !== event.pointerId) return
    setView((current) => ({ ...current, mode: current.mode === "fit" ? "manual" : current.mode, zoom: current.mode === "fit" ? fitZoom : current.zoom, x: start.ox + event.clientX - start.x, y: start.oy + event.clientY - start.y }))
  }
  const onPointerUp = (event: PointerEvent<HTMLDivElement>) => {
    if (drag.current?.id === event.pointerId) {
      drag.current = null
      setDragging(false)
    }
  }

  // Pans so a tile the keyboard moved to is inside the area the header, zoom bar and panel leave visible.
  // Worked out from the layout and the current transform, not the tile's on-screen box, which may still be
  // mid-transition.
  const reveal = useCallback(
    (id: string) => {
      const box = layout.boxes[id]
      if (!box) return
      const left = offsetX + box.x * zoom
      const top = offsetY + box.y * zoom
      const right = left + box.w * zoom
      const bottom = top + box.h * zoom
      const minX = PAD_X / 2
      const maxX = size.w - insetRight - PAD_X / 2
      const minY = PAD_TOP
      const maxY = size.h - PAD_BOTTOM
      const dx = left < minX ? minX - left : right > maxX ? Math.max(minX - left, maxX - right) : 0
      const dy = top < minY ? minY - top : bottom > maxY ? Math.max(minY - top, maxY - bottom) : 0
      if (dx === 0 && dy === 0) return
      setAnimate(true)
      setView((current) => ({ mode: "manual", zoom, x: current.x + dx, y: current.y + dy }))
    },
    [layout.boxes, offsetX, offsetY, zoom, size.w, size.h, insetRight],
  )

  // Arrows move the selection to the nearest tile in that direction, on screen.
  const move = useCallback(
    (key: string, from: HTMLElement | null) => {
      const dir = ({ ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] } as Record<string, [number, number]>)[key]
      if (!dir) return
      const current = from ?? (openId ? tiles.current.get(openId) : undefined) ?? null
      const list = layout.order.map((id) => tiles.current.get(id)).filter((el): el is HTMLButtonElement => Boolean(el))
      if (!current) {
        list[0]?.focus({ preventScroll: true })
        return
      }
      const r0 = current.getBoundingClientRect()
      const cx = r0.left + r0.width / 2
      const cy = r0.top + r0.height / 2
      let best = Infinity
      let next: HTMLButtonElement | undefined
      for (const el of list) {
        if (el === current) continue
        const r = el.getBoundingClientRect()
        const dx = r.left + r.width / 2 - cx
        const dy = r.top + r.height / 2 - cy
        const along = dx * dir[0] + dy * dir[1]
        const across = Math.abs(dx * dir[1] - dy * dir[0])
        if (along <= 4) continue
        const score = along + across * 2
        if (score < best) {
          best = score
          next = el
        }
      }
      if (!next) return
      next.focus({ preventScroll: true })
      const id = next.dataset.nodeId
      if (id) reveal(id)
      if (id && openId) onOpen(id, "arrow")
    },
    [layout.order, openId, onOpen, reveal],
  )

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (!event.key.startsWith("Arrow") || event.altKey || event.metaKey || event.ctrlKey) return
    const tile = (event.target as HTMLElement).closest<HTMLElement>("[data-node-id]")
    event.preventDefault()
    move(event.key, tile)
  }

  const hot = openId ?? null

  // Where the ghost tile goes: right of the tiles, else below them, wherever the current view already shows it.
  // The view itself never moves for it.
  const ghostAt = (() => {
    const h = 110
    const left = (PAD_X / 2 - offsetX) / zoom
    const right = (size.w - insetRight - PAD_X / 2 - offsetX) / zoom
    const top = (PAD_TOP - offsetY) / zoom
    const bottom = (size.h - PAD_BOTTOM - offsetY) / zoom
    const candidates = layout.width
      ? [
          { x: layout.width + 80, y: 0 },
          { x: 0, y: layout.height + 56 },
          { x: Math.max(0, layout.width - NODE_WIDTH), y: layout.height + 56 },
        ]
      : [{ x: 0, y: 0 }]
    const fits = (at: { x: number; y: number }) => at.x >= left && at.x + NODE_WIDTH <= right && at.y >= top && at.y + h <= bottom
    const found = candidates.find(fits)
    if (found) return found
    // Otherwise the first free spot in view that covers no tile and no edge, scanning row by row.
    const obstacles = [
      ...Object.values(layout.boxes),
      ...layout.paths.map(({ start, end }) => ({ x: Math.min(start[0], end[0]), y: Math.min(start[1], end[1]), w: Math.abs(end[0] - start[0]), h: Math.abs(end[1] - start[1]) })),
    ]
    const clear = (at: { x: number; y: number }) => obstacles.every((box) => at.x + NODE_WIDTH + 24 <= box.x || box.x + box.w + 24 <= at.x || at.y + h + 24 <= box.y || box.y + box.h + 24 <= at.y)
    for (let y = Math.ceil(top / 20) * 20; y + h <= bottom; y += 20) {
      for (let x = Math.ceil(left / 20) * 20; x + NODE_WIDTH <= right; x += 20) {
        if (clear({ x, y })) return { x, y }
      }
    }
    return candidates[1] ?? candidates[0]!
  })()

  return (
    <>
      <div
        ref={area}
        className={styles.canvas}
        role="group"
        aria-label={label}
        data-dragging={dragging ? "" : undefined}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        onKeyDown={onKeyDown}
      >
        <div
          className={styles.world}
          data-canvas-world=""
          data-animate={animate && !resizing ? "" : undefined}
          style={{ transform: `translate(${offsetX}px, ${offsetY}px) scale(${zoom})` }}
        >
          <svg className={styles.edges} width={Math.max(1, layout.width)} height={Math.max(1, layout.height)} aria-hidden="true" focusable="false">
            {layout.paths.map((path) => (
              <g key={`${path.from}>${path.to}`} data-hot={hot && (path.from === hot || path.to === hot) ? "" : undefined}>
                <path d={path.d} />
                <circle cx={path.start[0]} cy={path.start[1]} r={2.5} />
                <circle cx={path.end[0]} cy={path.end[1]} r={2.5} />
              </g>
            ))}
          </svg>
          {layout.order.map((id) => {
            const node = nodes.find((item) => item.id === id)
            const box = layout.boxes[id]
            if (!node || !box) return null
            return (
              <Tile
                key={id}
                ref={(el) => {
                  if (el) tiles.current.set(id, el)
                  else tiles.current.delete(id)
                }}
                node={node}
                open={id === openId}
                style={{ left: box.x, top: box.y }}
                onClick={(event) => onOpen(id, event.detail === 0 ? "keyboard" : "pointer")}
              />
            )
          })}
          {ghost ? <GhostTile draft={ghost} style={{ left: ghostAt.x, top: ghostAt.y, width: NODE_WIDTH }} /> : null}
        </div>
      </div>
      <div className={styles.zoom} role="toolbar" aria-label="Canvas zoom">
        <button type="button" aria-label="Zoom out" onClick={() => setZoom(zoom - 0.1)} disabled={zoom <= MIN_ZOOM}>
          <Minus aria-hidden="true" />
        </button>
        <span className={styles.zoomLevel} aria-live="polite">
          {Math.round(zoom * 100)}%
        </span>
        <button type="button" aria-label="Zoom in" onClick={() => setZoom(zoom + 0.1)} disabled={zoom >= MAX_ZOOM}>
          <Plus aria-hidden="true" />
        </button>
        <span className={styles.zoomSep} aria-hidden="true" />
        <button
          type="button"
          aria-label="Fit to screen"
          aria-pressed={view.mode === "fit"}
          onClick={() => {
            setAnimate(true)
            setView(fitView)
          }}
        >
          <Maximize aria-hidden="true" />
        </button>
      </div>
    </>
  )
}
