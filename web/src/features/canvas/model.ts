import type { Tone } from "@/components/ui/status"
import type { ResourceKind } from "@/lib/api/types"

// One tile on the canvas. Everything on it comes from the API; nothing is predicted.
export interface CanvasNode {
  id: string
  slug: string
  name: string
  kind: ResourceKind
  kindLabel: string
  // Image tag, commit or source: what's running, in mono.
  meta: string
  // "42 min ago": when the running release finished deploying.
  ago?: string
  // Where an app or service answers: its public host name, or private (the default, decision n56). Absent for
  // other kinds, and until its domains are known.
  address?: { kind: "public"; host: string } | { kind: "tailscale"; host: string; mayBePublic?: boolean } | { kind: "exposed"; label: string } | { kind: "private" }
  tone: Tone
  status: string
  // A compose stack's services, listed on its one tile.
  services?: string[]
  // A deploy request waits for approval ("7 min" since it was asked for).
  pending?: { age: string }
  // The running release's images have fixable critical or high vulnerabilities (the latest scan; n72).
  vulnerabilities?: { critical: number; high: number }
  // A deploy in flight: its ID drives the stage bar from the events stream; `progress` is a fixed
  // snapshot (the gallery) or the last known state until the stream answers.
  deploymentId?: string
  progress?: DeployProgress
}

export type StageKey = "queued" | "build" | "push" | "roll_out" | "healthy"

export const STAGES: readonly { key: StageKey; label: string }[] = [
  { key: "queued", label: "Waiting" },
  { key: "build", label: "Build" },
  { key: "push", label: "Upload" },
  { key: "roll_out", label: "Start" },
  { key: "healthy", label: "Healthy" },
]

export interface DeployProgress {
  number: number
  // Index into STAGES of the running stage.
  stage: number
  // Stages already done (succeeded or skipped).
  done: readonly boolean[]
  // Epoch ms the deploy started, for the elapsed clock.
  startedAt: number
}

export type Edge = readonly [from: string, to: string]

// `${{ postgres.DATABASE_URL }}` → "postgres". `${{ NAME }}` (own), `${{ environment.X }}` and
// `${{ shared.GROUP.X }}` don't point at another resource.
export function referencedSlug(reference: string): string | null {
  const match = /^\$\{\{\s*([^}]+?)\s*\}\}$/.exec(reference.trim())
  if (!match) return null
  const parts = match[1]!.split(".")
  if (parts.length !== 2) return null
  const [owner] = parts
  if (!owner || owner === "environment" || owner === "shared") return null
  return owner
}

// An edge A → B for each resource B whose variables A's values reference. Self-references and
// references to resources outside this environment draw nothing.
export function edgesFromReferences(nodes: readonly Pick<CanvasNode, "id" | "slug">[], references: Readonly<Record<string, readonly string[]>>): Edge[] {
  const bySlug = new Map(nodes.map((node) => [node.slug, node.id]))
  const seen = new Set<string>()
  const edges: Edge[] = []
  for (const node of nodes) {
    for (const reference of references[node.id] ?? []) {
      const slug = referencedSlug(reference)
      const target = slug ? bySlug.get(slug) : undefined
      if (!target || target === node.id) continue
      const key = `${node.id}>${target}`
      if (seen.has(key)) continue
      seen.add(key)
      edges.push([node.id, target])
    }
  }
  return edges
}

export function dependsOn(id: string, edges: readonly Edge[]): string[] {
  return edges.filter(([from]) => from === id).map(([, to]) => to)
}

export const NODE_WIDTH = 240
const COL_GAP = 80
const ROW_GAP = 56
const STACK_GAP = 100
const GRID_COLUMNS = 3

const kindRank: Record<string, number> = { app: 0, service: 0, cron: 1, database: 2, volume: 3 }

const isData = (kind: ResourceKind) => kind === "database" || kind === "volume"

export interface Box {
  x: number
  y: number
  w: number
  h: number
}

export interface Layout {
  boxes: Record<string, Box>
  columns: Record<string, number>
  // Tiles in reading order (column by column, top to bottom): the DOM and Tab order.
  order: string[]
  width: number
  height: number
  paths: { from: string; to: string; d: string; start: [number, number]; end: [number, number] }[]
}

// Deterministic auto-layout, no stored positions: apps and cron jobs in columns by dependency depth;
// a database (or volume) sits in the column of its right-most dependent, below the apps there, level with
// the average of its dependents. Without any edges the tiles form a plain grid.
export function autoLayout(nodes: readonly Pick<CanvasNode, "id" | "kind" | "name">[], edges: readonly Edge[], heights: Readonly<Record<string, number>>, fallbackHeight = 92): Layout {
  const byId = new Map(nodes.map((node) => [node.id, node]))
  const sorted = [...nodes].sort((a, b) => (kindRank[a.kind] ?? 9) - (kindRank[b.kind] ?? 9) || a.name.localeCompare(b.name))
  const height = (id: string) => heights[id] ?? fallbackHeight
  const columns: Record<string, number> = {}
  const boxes: Record<string, Box> = {}
  const valid = edges.filter(([a, b]) => byId.has(a) && byId.has(b))

  if (valid.length === 0) {
    const rowHeights: number[] = []
    sorted.forEach((node, index) => {
      const row = Math.floor(index / GRID_COLUMNS)
      rowHeights[row] = Math.max(rowHeights[row] ?? 0, height(node.id))
    })
    sorted.forEach((node, index) => {
      const col = index % GRID_COLUMNS
      const row = Math.floor(index / GRID_COLUMNS)
      const y = rowHeights.slice(0, row).reduce((sum, h) => sum + h + ROW_GAP, 0)
      columns[node.id] = col
      boxes[node.id] = { x: col * (NODE_WIDTH + COL_GAP), y, w: NODE_WIDTH, h: height(node.id) }
    })
  } else {
    for (const node of sorted) columns[node.id] = 0
    const appEdges = valid.filter(([a, b]) => !isData(byId.get(a)!.kind) && !isData(byId.get(b)!.kind))
    // Longest path from a source; capped at the node count, so a cycle can't loop forever.
    for (let i = 0; i < sorted.length; i++) {
      let changed = false
      for (const [a, b] of appEdges) {
        const next = Math.min(sorted.length - 1, columns[a]! + 1)
        if (next > columns[b]!) {
          columns[b] = next
          changed = true
        }
      }
      if (!changed) break
    }
    for (const node of sorted.filter((item) => isData(item.kind))) {
      const from = valid.filter(([, b]) => b === node.id).map(([a]) => columns[a]!)
      columns[node.id] = from.length ? Math.max(...from) : 0
    }
    const nextY: Record<number, number> = {}
    for (const node of sorted.filter((item) => !isData(item.kind))) {
      const col = columns[node.id]!
      const y = nextY[col] ?? 0
      boxes[node.id] = { x: col * (NODE_WIDTH + COL_GAP), y, w: NODE_WIDTH, h: height(node.id) }
      nextY[col] = y + height(node.id) + ROW_GAP
    }
    for (const node of sorted.filter((item) => isData(item.kind))) {
      const col = columns[node.id]!
      const h = height(node.id)
      const from = valid.filter(([, b]) => b === node.id).map(([a]) => boxes[a]).filter((box): box is Box => Boolean(box))
      const mean = from.length ? from.reduce((sum, box) => sum + box.y + box.h / 2, 0) / from.length - h / 2 : 0
      const below = nextY[col] !== undefined ? nextY[col]! - ROW_GAP + STACK_GAP : 0
      const y = Math.round(Math.max(below, mean))
      boxes[node.id] = { x: col * (NODE_WIDTH + COL_GAP), y, w: NODE_WIDTH, h }
      nextY[col] = y + h + ROW_GAP
    }
  }

  // Incoming edges from other columns spread along the target's left edge, top to bottom.
  const incoming: Record<string, string[]> = {}
  for (const [a, b] of valid) if (columns[a] !== columns[b]) (incoming[b] ??= []).push(a)
  for (const list of Object.values(incoming)) list.sort((p, q) => boxes[p]!.y - boxes[q]!.y)
  const paths = valid.map(([a, b]) => {
    const A = boxes[a]!
    const B = boxes[b]!
    if (columns[a] === columns[b]) {
      const above = A.y < B.y
      const x1 = A.x + A.w / 2
      const y1 = above ? A.y + A.h : A.y
      const x2 = B.x + B.w / 2
      const y2 = above ? B.y : B.y + B.h
      return { from: a, to: b, d: `M${x1},${y1} L${x2},${y2}`, start: [x1, y1] as [number, number], end: [x2, y2] as [number, number] }
    }
    const forward = A.x < B.x
    const ins = incoming[b]!
    const k = ins.indexOf(a)
    const x1 = forward ? A.x + A.w : A.x
    const y1 = A.y + 32
    const x2 = forward ? B.x : B.x + B.w
    const y2 = ins.length === 1 ? (Math.abs(A.y - B.y) < 2 ? B.y + 32 : B.y + B.h / 2) : B.y + (B.h * (k + 1)) / (ins.length + 1)
    const c = (x2 - x1) / 2
    return { from: a, to: b, d: `M${x1},${y1} C${x1 + c},${y1} ${x2 - c},${y2} ${x2},${y2}`, start: [x1, y1] as [number, number], end: [x2, y2] as [number, number] }
  })

  const order = Object.keys(boxes).sort((p, q) => boxes[p]!.x - boxes[q]!.x || boxes[p]!.y - boxes[q]!.y)
  const all = Object.values(boxes)
  return {
    boxes,
    columns,
    order,
    width: all.length ? Math.max(...all.map((box) => box.x + box.w)) : 0,
    height: all.length ? Math.max(...all.map((box) => box.y + box.h)) : 0,
    paths,
  }
}

// The image's last path segment ("ghcr.io/larchwood/api:4.12.1" → "api:4.12.1"); digests shortened.
export function shortImage(image: string): string {
  const at = image.indexOf("@sha256:")
  const base = at === -1 ? image : image.slice(0, at)
  const name = base.slice(base.lastIndexOf("/") + 1)
  return at === -1 ? name : `${name}@${image.slice(at + 8, at + 15)}`
}
