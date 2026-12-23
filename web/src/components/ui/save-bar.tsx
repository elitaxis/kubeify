"use client"

import { Check } from "lucide-react"
import { useContext, useId, useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react"
import { Button } from "./button"
import { DraftContext } from "./keep-draft"
import { clearSaveResult, DRAFT_SAVED, EDIT_EVENTS, isEdit, registerSaveRow, saveResultOf, subscribeToSaves } from "./save-result"
import styles from "./save-bar.module.css"

export interface SaveBarProps {
  // Something in the section changed. The Save and Discard buttons appear only then (and while saving).
  dirty: boolean
  // The save is running: Save shows the pending bar and nothing can be pressed twice.
  pending?: boolean
  // Resets the draft to what is saved. Leave it out where a reset isn't trivial: the row shows Save only.
  onDiscard?: () => void
  // Without permission to edit the row is not shown at all (extra actions included).
  canEdit?: boolean
  saveLabel?: string
  // The settings page's own primary (a screen with no other primary action): Save is solid ink.
  primary?: boolean
  // Something stops it from being saved yet (an invalid value, an unticked acknowledgement).
  saveDisabled?: boolean
  discardLabel?: string
  // Other actions of the section (Clear build cache, Remove sign-in). They are always shown, after Save.
  children?: ReactNode
}

// Where this row is: the page (its address says which resource a panel shows), the section or form around it, and which of its rows it is.
function placeOf(mark: HTMLElement): string {
  const around = mark.closest("section, form[aria-label], form[aria-labelledby], [id]") ?? document.body
  const name = around.getAttribute("aria-labelledby") ?? around.getAttribute("aria-label") ?? around.id
  return `${window.location.pathname}${window.location.search} ${name} ${[...around.querySelectorAll("[data-save-place]")].indexOf(mark)}`
}

// The row under a settings form's fields. It appears only once something changed, with Save and a ghost Discard;
// it submits the form around it (put it inside the <form>). How the save went is said here, where the person is looking:
// "Saved" takes the buttons' place until the next change, and a failure stands under them (`startSave` in
// save-result.ts). It adds no space of its own: the form's 16px gap separates it from the fields.
export function SaveBar({ dirty, pending = false, onDiscard, canEdit = true, saveLabel = "Save", primary = false, saveDisabled = false, discardLabel = "Discard", children }: SaveBarProps) {
  const mark = useRef<HTMLSpanElement>(null)
  const [place, setPlace] = useState<string | null>(null)
  const result = useSyncExternalStore(subscribeToSaves, () => saveResultOf(place), () => null)
  // Saved and untouched since: nothing is left to save, even where the draft and what the server stored are written
  // differently (a trailing space).
  const [settled, setSettled] = useState(false)
  const unsaved = dirty && !settled
  const wasUnsaved = useRef(unsaved)
  const drafts = useContext(DraftContext)
  const row = useId()

  useLayoutEffect(() => {
    if (!mark.current || !canEdit) return
    const next = placeOf(mark.current)
    setPlace(next)
    return registerSaveRow(next)
  }, [canEdit])
  useLayoutEffect(() => {
    const form = mark.current?.closest("form")
    if (!form) return
    const onSaved = () => setSettled(true)
    const onEdit = (event: Event) => {
      if (isEdit(event)) setSettled(false)
    }
    form.addEventListener(DRAFT_SAVED, onSaved)
    for (const type of EDIT_EVENTS) form.addEventListener(type, onEdit, true)
    return () => {
      form.removeEventListener(DRAFT_SAVED, onSaved)
      for (const type of EDIT_EVENTS) form.removeEventListener(type, onEdit, true)
    }
  }, [canEdit])
  useLayoutEffect(() => {
    if (canEdit) drafts?.report(row, unsaved, settled)
  }, [canEdit, drafts, row, settled, unsaved])
  useLayoutEffect(() => () => drafts?.report(row, false), [drafts, row])
  // A new change, or giving one up, ends what was said about the last save.
  useLayoutEffect(() => {
    if (place && unsaved !== wasUnsaved.current && (unsaved || saveResultOf(place)?.kind === "failed")) clearSaveResult(place)
    wasUnsaved.current = unsaved
  }, [place, unsaved])

  if (!canEdit) return null
  const showing = unsaved || pending
  const done = !showing && result?.kind === "saved" ? result : null
  const failed = !pending && result?.kind === "failed" ? result : null
  return (
    <>
      <span ref={mark} hidden data-save-place={place ?? ""} />
      {showing || done || failed || children ? (
        <div className={styles.bar} data-save-bar="" data-toast-clear="">
          {showing ? (
            <>
              <Button type="submit" variant={primary ? "primary" : "secondary"} pending={pending} disabled={saveDisabled}>
                {saveLabel}
              </Button>
              {onDiscard ? (
                <Button variant="ghost" onClick={onDiscard} disabled={pending}>
                  {discardLabel}
                </Button>
              ) : null}
            </>
          ) : null}
          {done ? (
            <p className={styles.saved}>
              <Check aria-hidden="true" />
              <span>
                Saved{done.note ? <span className={styles.note}>. {done.note}</span> : null}
              </span>
            </p>
          ) : null}
          {children}
          {failed ? (
            <p className={styles.failed} role="alert">
              Couldn’t save. {failed.message}
            </p>
          ) : null}
        </div>
      ) : null}
    </>
  )
}
