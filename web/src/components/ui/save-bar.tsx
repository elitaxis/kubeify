"use client"

import type { ReactNode } from "react"
import { Button } from "./button"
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

// The row under a settings form's fields. It appears only once something changed, with Save and a ghost Discard;
// it submits the form around it (put it inside the <form>). It adds no space of its own: the form's 16px gap
// separates it from the fields.
export function SaveBar({ dirty, pending = false, onDiscard, canEdit = true, saveLabel = "Save", primary = false, saveDisabled = false, discardLabel = "Discard", children }: SaveBarProps) {
  if (!canEdit) return null
  const showing = dirty || pending
  if (!showing && !children) return null
  return (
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
      {children}
    </div>
  )
}
