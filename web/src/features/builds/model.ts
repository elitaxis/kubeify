// Pure helpers of the build insights and shared build cache screens (decision n87). No runtime imports, so
// `pnpm test:unit` runs them directly.

export interface StepLike {
  component: string
  platform: string
  name: string
  duration_ms: number
  cached: boolean
  state: string
  index: number
  internal?: boolean
  saved_ms?: number | null
}

export interface StepGroup {
  key: string
  component: string
  platform: string
  steps: StepLike[]
  totalMs: number
  cached: number
  counted: number
  savedMs: number
}

// `850ms`, `12.4s`, `3m 05s`, `1h 02m`.
export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—"
  if (ms < 0) return "—"
  if (ms < 1000) return `${Math.round(ms)}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`
  const total = Math.round(ms / 1000)
  if (total < 3600) return `${Math.floor(total / 60)}m ${String(total % 60).padStart(2, "0")}s`
  return `${Math.floor(total / 3600)}h ${String(Math.floor((total % 3600) / 60)).padStart(2, "0")}m`
}

// A 0–1 rate as a percentage ("—" without data).
export function formatRate(rate: number | null | undefined): string {
  if (rate === null || rate === undefined || !Number.isFinite(rate)) return "—"
  const pct = Math.max(0, Math.min(1, rate)) * 100
  return `${pct >= 10 || pct === 0 ? Math.round(pct) : pct.toFixed(1)}%`
}

const units = ["B", "KB", "MB", "GB", "TB"]

export function formatBytes(bytes: number | null | undefined): string {
  if (!bytes || bytes <= 0) return "—"
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value >= 100 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`
}

// Steps per image and platform, in build order. BuildKit's own steps (loading the definition, exporting) stay
// listed but do not count as build steps.
export function groupSteps(steps: readonly StepLike[]): StepGroup[] {
  const groups = new Map<string, StepGroup>()
  for (const step of [...steps].sort((a, b) => a.index - b.index)) {
    const key = `${step.component}\u0000${step.platform}`
    let group = groups.get(key)
    if (!group) {
      group = { key, component: step.component, platform: step.platform, steps: [], totalMs: 0, cached: 0, counted: 0, savedMs: 0 }
      groups.set(key, group)
    }
    group.steps.push(step)
    group.totalMs += step.duration_ms
    if (!step.internal) {
      group.counted += 1
      if (step.cached) group.cached += 1
    }
    group.savedMs += step.saved_ms ?? 0
  }
  return [...groups.values()]
}

// The bar of a step, as a share (0–100) of the longest step in its group, so short steps stay visible.
export function barWidth(step: StepLike, group: StepGroup): number {
  const longest = Math.max(...group.steps.map((s) => Math.max(s.duration_ms, s.saved_ms ?? 0)), 1)
  const value = step.cached ? (step.saved_ms ?? 0) : step.duration_ms
  if (value <= 0) return 0
  return Math.max(1.5, Math.min(100, (value / longest) * 100))
}

// The slowest uncached build steps, for "what to optimize".
export function slowest(steps: readonly StepLike[], count = 3): StepLike[] {
  return steps
    .filter((step) => !step.internal && !step.cached && step.state === "done" && step.duration_ms > 0)
    .sort((a, b) => b.duration_ms - a.duration_ms || a.index - b.index)
    .slice(0, count)
}

// What a step's state reads as.
export function stepState(step: StepLike): { tone: "success" | "idle" | "danger" | "warning" | "pending"; label: string } {
  switch (step.state) {
    case "cached":
      return { tone: "idle", label: "Cached" }
    case "done":
      return { tone: "success", label: "Ran" }
    case "error":
      return { tone: "danger", label: "Failed" }
    case "canceled":
      return { tone: "warning", label: "Cancelled" }
    default:
      return { tone: "pending", label: "Unfinished" }
  }
}

export function backendLabel(backend: string): string {
  switch (backend) {
    case "registry":
      return "Shared (image registry)"
    case "local":
      return "On the build server"
    case "none":
      return "Off"
    default:
      return backend
  }
}

export function buildState(state: string): { tone: "success" | "idle" | "danger" | "progress"; label: string } {
  switch (state) {
    case "succeeded":
      return { tone: "success", label: "Built" }
    case "failed":
      return { tone: "danger", label: "Failed" }
    case "cancelled":
      return { tone: "idle", label: "Cancelled" }
    default:
      return { tone: "progress", label: "Building" }
  }
}

export interface CacheEntryLike {
  branch: string
  size_bytes: number
  last_used_at: string
}

// Cache entries grouped by branch (what "Clear branch" clears), most recently used first.
export function branches<T extends CacheEntryLike>(entries: readonly T[]): { branch: string; entries: T[]; sizeBytes: number; lastUsed: string }[] {
  const byBranch = new Map<string, T[]>()
  for (const entry of entries) {
    const list = byBranch.get(entry.branch) ?? []
    list.push(entry)
    byBranch.set(entry.branch, list)
  }
  return [...byBranch.entries()]
    .map(([branch, list]) => ({
      branch,
      entries: list,
      sizeBytes: list.reduce((sum, entry) => sum + (entry.size_bytes > 0 ? entry.size_bytes : 0), 0),
      lastUsed: list.map((entry) => entry.last_used_at).sort().at(-1) ?? "",
    }))
    .sort((a, b) => b.lastUsed.localeCompare(a.lastUsed) || a.branch.localeCompare(b.branch))
}

// A short Git ref ("refs/heads/main" → "main").
export function branchName(ref: string): string {
  return ref.replace(/^refs\/heads\//, "")
}

// Further pages of the build history, tied to the query they were loaded for (org, days, filters).
export interface MorePages<T> {
  key: string
  pages: T[][]
  next: string | null
}

// The further pages to show for the current query: none when they were loaded for another one.
export function pagesFor<T>(more: MorePages<T> | null, key: string): T[][] {
  return more && more.key === key ? more.pages : []
}

// Adds a page loaded for `key`, starting over when the pages so far belong to another query.
export function addPage<T>(prev: MorePages<T> | null, key: string, items: T[], next: string | null): MorePages<T> {
  return { key, pages: prev && prev.key === key ? [...prev.pages, items] : [items], next }
}
