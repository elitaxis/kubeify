export type PanelKind = "resource" | "activity" | "add"
export type PanelGroup = "detail" | "activity"

export const PANEL_WIDTH_STORAGE_KEY = "kubeify-canvas-panel-widths"
export const PANEL_STEP = 24
export const PANEL_STEP_LARGE = 64

// Minimum widths keep tabs, forms and logs legible; max leaves room for the canvas beside the panel.
export function panelBounds(kind: PanelKind, stageWidth: number): { min: number; max: number } {
  const min = kind === "activity" ? 320 : 380
  if (!Number.isFinite(stageWidth) || stageWidth <= 0) return { min, max: Math.max(min, 960) }
  const max = Math.max(min, Math.min(Math.round(stageWidth - 200), Math.round(stageWidth * 0.85)))
  return { min, max }
}

export function clampPanelWidth(width: number, min: number, max: number): number {
  if (!Number.isFinite(width)) return min
  return Math.round(Math.min(max, Math.max(min, width)))
}

// Resource and add panels share one preferred width so creating a resource and opening it feel continuous.
export function panelGroup(kind: PanelKind): PanelGroup {
  return kind === "activity" ? "activity" : "detail"
}

export function readStoredPanelWidth(kind: PanelKind, storage?: Pick<Storage, "getItem"> | null): number | null {
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null)
    if (!store) return null
    const raw = store.getItem(PANEL_WIDTH_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const value = parsed?.[panelGroup(kind)]
    return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.round(value) : null
  } catch {
    return null
  }
}

export function writeStoredPanelWidth(kind: PanelKind, width: number | null, storage?: Pick<Storage, "getItem" | "setItem" | "removeItem"> | null): void {
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null)
    if (!store) return
    const raw = store.getItem(PANEL_WIDTH_STORAGE_KEY)
    const next: Record<string, number> = {}
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, unknown>
      if (parsed && typeof parsed === "object") {
        for (const [key, value] of Object.entries(parsed)) {
          if (typeof value === "number" && Number.isFinite(value) && value > 0) next[key] = Math.round(value)
        }
      }
    }
    const group = panelGroup(kind)
    if (width === null) delete next[group]
    else next[group] = Math.round(width)
    if (Object.keys(next).length === 0) store.removeItem(PANEL_WIDTH_STORAGE_KEY)
    else store.setItem(PANEL_WIDTH_STORAGE_KEY, JSON.stringify(next))
  } catch {
    // Ignore storage failures (private browsing, quota, disabled storage).
  }
}
