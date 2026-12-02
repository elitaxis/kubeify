import { StatusSymbol, type Tone } from "./symbol"
import styles from "./status.module.css"

export type StatusTone = Tone

export interface StatusProps {
  tone: StatusTone
  label: string
  detail?: string
  live?: boolean
  size?: "sm" | "md"
  className?: string
}

// "Running, 3 of 3 healthy": the label carries the meaning; the symbol's shape and color reinforce it.
export function Status({ tone, label, detail, live = false, size = "sm", className }: StatusProps) {
  return (
    <span
      className={className ? `${styles.status} ${className}` : styles.status}
      data-tone={tone}
      data-size={size}
      role={live ? "status" : undefined}
    >
      <StatusSymbol tone={tone} size={size} />
      <span className={styles.text}>
        {label}
        {detail ? <span className={styles.detail}>, {detail}</span> : null}
      </span>
    </span>
  )
}
