import { announce } from "./announce"
import { notify } from "./toast"

// How the last save of a form went, said on its own save row (SaveBar) instead of in a toast. A row is known by where
// it is on the page, so its result survives the form being drawn again with the saved values.
export type SaveResult = { kind: "saved"; note?: string } | { kind: "failed"; message: string }

const results = new Map<string, { result: SaveResult; at: number }>()
// The form submitted last: the one a result is about.
let submitted: string | null = null
const listeners = new Set<() => void>()
const changed = () => listeners.forEach((listener) => listener())

export function subscribeToSaves(listener: () => void) {
  listeners.add(listener)
  return () => void listeners.delete(listener)
}

export const saveResultOf = (place: string | null): SaveResult | null => (place ? (results.get(place)?.result ?? null) : null)

export function clearSaveResult(place: string) {
  if (results.delete(place)) changed()
}

// A form drawn again right after its save keeps the result; one opened later starts clean.
export function forgetOldSaveResult(place: string) {
  const entry = results.get(place)
  if (entry && Date.now() - entry.at > 5000) clearSaveResult(place)
}

export function markSubmitted(place: string) {
  submitted = place
  clearSaveResult(place)
}

function settle(result: SaveResult): boolean {
  if (!submitted) return false
  results.set(submitted, { result, at: Date.now() })
  changed()
  return true
}

// The form just submitted was saved. `note` is what the page can't show: when it takes effect.
export function saved(note?: string) {
  if (settle({ kind: "saved", note })) announce(note ? `Saved. ${note}` : "Saved")
  else notify.success("Saved", note ? { description: note } : undefined)
}

// The form just submitted couldn't be saved, for a reason that belongs to no one field.
export function saveFailed(message: string) {
  if (!settle({ kind: "failed", message })) notify.error("Couldn’t save", { description: message })
}
