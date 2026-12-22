"use client"

import { Check } from "lucide-react"
import { useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react"
import { Button } from "./button"
import { clearSaveResult, forgetOldSaveResult, markSubmitted, saveResultOf, subscribeToSaves } from "./save-result"
import styles from "./save-bar.module.css"

export interface SaveBarProps {
  // Something in the section changed. The Save and Discard buttons appear only then (and while saving).
  dirty: boolean
  // The save is running: Save shows its spinner and nothing can be pressed twice.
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

// Where this row is: the page, the section or form around it, and which of its rows it is.
function placeOf(mark: HTMLElement): string {
  const around = mark.closest("section, form[aria-label], form[aria-labelledby], [id]") ?? document.body
  const name = around.getAttribute("aria-labelledby") ?? around.getAttribute("aria-label") ?? around.id
  return `${window.location.pathname} ${name} ${[...around.querySelectorAll("[data-save-place]")].indexOf(mark)}`
}

// The row under a settings form's fields. It appears only once something changed, with Save and a ghost Discard;
// it submits the form around it (put it inside the <form>). How the save went is said here, where the person is looking:
// "Saved" takes the buttons' place until the next change, and a failure stands under them (`saved` and `saveFailed` in
// save-result.ts). It adds no space of its own: the form's 16px gap separates it from the fields.
export function SaveBar({ dirty, pending = false, onDiscard, canEdit = true, saveLabel = "Save", primary = false, saveDisabled = false, discardLabel = "Discard", children }: SaveBarProps) {
  const mark = useRef<HTMLSpanElement>(null)
  const [place, setPlace] = useState<string | null>(null)
  const result = useSyncExternalStore(subscribeToSaves, () => saveResultOf(place), () => null)
  const wasDirty = useRef(dirty)

  useLayoutEffect(() => {
    if (!mark.current) return
    const next = placeOf(mark.current)
    forgetOldSaveResult(next)
    setPlace(next)
  }, [])
  useLayoutEffect(() => {
    const form = mark.current?.closest("form")
    if (!place || !form) return
    const submit = () => markSubmitted(place)
    form.addEventListener("submit", submit)
    return () => form.removeEventListener("submit", submit)
  }, [place])
  // A new change, or giving one up, ends what was said about the last save.
  useLayoutEffect(() => {
    if (place && dirty !== wasDirty.current && (dirty || saveResultOf(place)?.kind === "failed")) clearSaveResult(place)
    wasDirty.current = dirty
  }, [place, dirty])

  if (!canEdit) return null
  const showing = dirty || pending
  const done = !showing && result?.kind === "saved" ? result : null
  return (
    <>
      <span ref={mark} hidden data-save-place="" />
      {showing || done || children ? (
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
          {result?.kind === "failed" && !pending ? (
            <p className={styles.failed} role="alert">
              Couldn’t save. {result.message}
            </p>
          ) : null}
        </div>
      ) : null}
    </>
  )
}
