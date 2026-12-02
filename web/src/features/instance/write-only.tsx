"use client"

import type { ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Status } from "@/components/ui/status"
import styles from "./instance.module.css"

// A stored secret is never shown: "Set" with a Replace button until the person chooses to type a new one.
export function WriteOnly({ label, isSet, editing, onEdit, children }: { label: string; isSet: boolean; editing: boolean; onEdit: () => void; children: ReactNode }) {
  if (editing || !isSet) return <>{children}</>
  return (
    <div className={styles.secret}>
      <span className={styles.secretLabel}>{label}</span>
      <span className={styles.secretValue}>
        <Status tone="success" label="Set" />
        <Button size="sm" onClick={onEdit} aria-label={`Replace ${label.toLowerCase()}`}>
          Replace
        </Button>
      </span>
    </div>
  )
}
