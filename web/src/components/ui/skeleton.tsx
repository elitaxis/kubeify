import type { CSSProperties } from "react"
import styles from "./skeleton.module.css"

export function Skeleton({ width = "100%", height, className }: { width?: string; height?: string; className?: string }) {
  const style: CSSProperties = { width, ...(height ? { height } : {}) }
  return <span aria-hidden="true" className={className ? `${styles.skeleton} ${className}` : styles.skeleton} style={style} />
}

// A loading placeholder with the shape of the content it stands in for. The label is for screen readers.
export function SkeletonLines({ lines = 3, label = "Loading…" }: { lines?: number; label?: string }) {
  const widths = ["92%", "76%", "84%", "58%", "70%"]
  return (
    <div className={styles.lines} role="status" aria-label={label}>
      {Array.from({ length: lines }, (_, index) => (
        <Skeleton key={`line-${index}`} width={widths[index % widths.length]} />
      ))}
    </div>
  )
}
