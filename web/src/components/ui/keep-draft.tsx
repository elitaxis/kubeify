"use client"

import { createContext, Fragment, useContext, useMemo, useState, type ReactNode } from "react"

export interface DraftReport {
  // `settled`: the draft became clean because it was saved, so what the server stored can replace it.
  report(row: string, dirty: boolean, settled?: boolean): void
}

export const DraftContext = createContext<DraftReport | null>(null)

const typing = () => document.activeElement?.matches("input, textarea, [contenteditable='true']") ?? false

// Draws the form inside again, with the stored values, when `version` changes (what a `key` does), but never over
// edits the person hasn't saved: saving one section of a page leaves the drafts of the others alone, and typing on
// while a save runs keeps what was typed. The save rows inside say whether there are edits (SaveBar).
export function KeepDraft({ version, children }: { version: string; children: ReactNode }) {
  const parent = useContext(DraftContext)
  const [seen, setSeen] = useState(version)
  const [shown, setShown] = useState(version)
  const [dirty, setDirty] = useState<ReadonlySet<string>>(new Set())
  // The drafts are gone, and drawing the form again would take nobody’s focus.
  const [free, setFree] = useState(false)
  if (version !== seen) {
    setSeen(version)
    if (dirty.size === 0) setShown(version)
  } else if (shown !== version && dirty.size === 0 && free) setShown(version)

  const context = useMemo<DraftReport>(
    () => ({
      report(row, isDirty, settled = false) {
        setDirty((current) => {
          if (current.has(row) === isDirty) return current
          const next = new Set(current)
          if (isDirty) next.add(row)
          else next.delete(row)
          return next
        })
        // Typed back to what is stored: the same values, so the field being typed in is left alone.
        setFree(!isDirty && (settled || !typing()))
        parent?.report(row, isDirty, settled)
      },
    }),
    [parent],
  )
  return (
    <DraftContext value={context}>
      <Fragment key={shown}>{children}</Fragment>
    </DraftContext>
  )
}
