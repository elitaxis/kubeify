import type { FormEvent } from "react"
import { announce } from "./announce"
import { notify } from "./toast"

// How a save went, said on the save row (SaveBar) of the form it came from instead of in a toast. A row is known by its
// place on the page, so its result survives the form being drawn again with the saved values.
export type SaveResult = { kind: "saved"; note?: string } | { kind: "failed"; message: string }

const results = new Map<string, { result: SaveResult; at: number }>()
// The rows on the page now. A result whose row is gone is a toast instead.
const rows = new Map<string, number>()
// The newest save of each row: an older one that answers later no longer speaks for it.
const newest = new Map<string, symbol>()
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

// Puts a row on the page. A form drawn again right after its save keeps the result; one opened later starts clean.
export function registerSaveRow(place: string) {
  const entry = results.get(place)
  if (entry && Date.now() - entry.at > 5000) clearSaveResult(place)
  rows.set(place, (rows.get(place) ?? 0) + 1)
  return () => {
    const left = (rows.get(place) ?? 1) - 1
    if (left > 0) rows.set(place, left)
    else rows.delete(place)
  }
}

// Sent to the form when its save went through and nobody has touched it since: the draft is what was stored, even where
// the server tidied it (a trailing space, a default filled in).
export const DRAFT_SAVED = "kubeify:draft-saved"

// What a person does to a form: anything that may change it.
export const EDIT_EVENTS = ["input", "change", "keydown", "pointerdown", "paste", "drop"] as const
export const isEdit = (event: Event) =>
  !(event instanceof KeyboardEvent && ["Tab", "Shift", "Control", "Alt", "Meta", "Escape"].includes(event.key)) &&
  !(event.target instanceof Element && event.target.closest("[data-save-bar]"))

export interface Save {
  // It was saved. `note` is what the page can't show: when it takes effect.
  saved(note?: string): void
  // It wasn't. `shown` is what the form says about it itself: its field errors, or one message of its own. While they
  // stand in the form the row adds nothing; an error for a field the form doesn't have is said on the row.
  failed(message: string, shown?: Readonly<Record<string, string>> | string): void
}

// The name of what is being saved, for a toast once its page is gone: "Copies and limits", on "api".
function nameOf(form: HTMLFormElement | null): { what: string; page: string } {
  const text = (element: Element | null | undefined) => element?.textContent?.trim() ?? ""
  const page = text(form?.closest("[data-canvas-panel]")?.querySelector("h2") ?? document.querySelector("h1"))
  // A form around several sections is the page's own.
  const section = form && form.querySelectorAll("section").length > 1 ? null : (form?.closest("section") ?? form?.querySelector("section"))
  const titleId = section?.getAttribute("aria-labelledby")
  const what = text(titleId ? document.getElementById(titleId) : null) || form?.getAttribute("aria-label") || page
  return { what, page: page === what ? "" : page }
}

// Call it first thing in a submit handler, with the submit event (or the form, when a confirmation comes between), and
// settle the save it returns: the result then belongs to that submit, however many others run beside it.
export function startSave(source: FormEvent<HTMLFormElement> | HTMLFormElement | null): Save {
  const form = source instanceof HTMLFormElement ? source : (source?.currentTarget ?? null)
  const place = form?.querySelector("[data-save-place]")?.getAttribute("data-save-place") || null
  const { what, page } = nameOf(form)
  const token = Symbol(what)
  if (place) {
    newest.set(place, token)
    clearSaveResult(place)
  }
  // Edits made while the save runs aren't part of it.
  let edited = false
  const onEdit = (event: Event) => {
    if (isEdit(event)) edited = true
  }
  for (const type of EDIT_EVENTS) form?.addEventListener(type, onEdit, true)
  const done = () => {
    for (const type of EDIT_EVENTS) form?.removeEventListener(type, onEdit, true)
  }
  const about = (rest: string) => [page, rest].filter(Boolean).join(": ") || undefined
  const settle = (result: SaveResult): boolean => {
    if (!place || newest.get(place) !== token || !rows.has(place)) return false
    results.set(place, { result, at: Date.now() })
    changed()
    return true
  }
  return {
    saved(note) {
      done()
      if (!edited) form?.dispatchEvent(new Event(DRAFT_SAVED))
      if (settle({ kind: "saved", note })) announce(note ? `Saved. ${note}` : "Saved")
      else notify.success(`Saved “${what}”`, { description: about(note ?? "") })
    },
    failed(message, shown = {}) {
      done()
      const own = typeof shown === "string" ? [shown] : Object.values(shown)
      const say = () => {
        // Every error the form shows is said already; one of them doesn't speak for the others.
        const unsaid = form?.isConnected ? own.filter((words) => !form.textContent.includes(words)) : own
        if (own.length > 0 && unsaid.length === 0) return
        const words = unsaid[0] ?? message
        if (!settle({ kind: "failed", message: words })) notify.error(`Couldn’t save “${what}”`, { description: about(words) })
      }
      // The form draws its own errors first.
      if (own.length > 0) window.setTimeout(say, 100)
      else say()
    },
  }
}
