import styles from "./status.module.css"

export type Tone = "success" | "warning" | "danger" | "idle" | "progress" | "pending"
export type StatusTone = Tone

// A 6px dot. It only reinforces the words next to it; never use it without a label.
export function StatusDot({ tone, className }: { tone: Tone; className?: string }) {
  return <span aria-hidden="true" data-tone={tone} data-status-dot="" className={className ? `${styles.dot} ${className}` : styles.dot} />
}

export interface StatusProps {
  tone: Tone
  label: string
  detail?: string
  live?: boolean
  // Kept for API stability; every status uses the same dot.
  size?: "sm" | "md"
  className?: string
}

// "Running, 3 of 3 healthy": the sentence carries the meaning, the dot is a quiet cue.
export function Status({ tone, label, detail, live = false, className }: StatusProps) {
  return (
    <span className={className ? `${styles.status} ${className}` : styles.status} data-tone={tone} role={live ? "status" : undefined}>
      <StatusDot tone={tone} />
      <span className={styles.text}>
        {label}
        {detail ? `, ${detail}` : null}
      </span>
    </span>
  )
}
