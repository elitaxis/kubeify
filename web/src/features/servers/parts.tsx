"use client"

import type { ReactNode } from "react"
import { Tag } from "@/components/ui/environment-band"
import { useNow } from "@/lib/data"
import { labelList, type Labels } from "./model"
import styles from "./servers.module.css"

export function ago(ms: number): string {
  const seconds = Math.max(0, Math.round(ms / 1000))
  if (seconds < 5) return "just now"
  if (seconds < 60) return `${seconds} s ago`
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `${minutes} min ago`
  return `${Math.round(minutes / 60)} h ago`
}

// "Updated 8 s ago": quiet proof that a polled view is live, and honest when a refresh failed.
export function UpdatedAgo({ at, failed = false }: { at: number | undefined; failed?: boolean }) {
  const now = useNow(5000)
  if (!at) return null
  return (
    <span className={failed ? styles.stale : styles.updated}>
      Updated {ago(now - at)}
      {failed ? ", couldn’t refresh" : null}
    </span>
  )
}

export function LabelTags({ labels, empty = null }: { labels: Labels; empty?: ReactNode }) {
  const list = labelList(labels)
  if (list.length === 0) return <>{empty}</>
  return (
    <span className={styles.tags}>
      {list.map((label) => (
        <Tag key={label}>
          <span className="mono" translate="no">
            {label}
          </span>
        </Tag>
      ))}
    </span>
  )
}
