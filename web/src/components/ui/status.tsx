import styles from "./status.module.css"

export type StatusTone = "success" | "warning" | "danger" | "idle"

export interface StatusProps {
  tone: StatusTone
  label: string
  detail?: string
  live?: boolean
  className?: string
}

// "Running, 3 of 3 healthy": the label carries the meaning; the dot only reinforces it.
export function Status({ tone, label, detail, live = false, className }: StatusProps) {
  return (
    <span
      className={className ? `${styles.status} ${className}` : styles.status}
      data-tone={tone}
      role={live ? "status" : undefined}
    >
      <span className={styles.dot} aria-hidden="true" />
      <span className={styles.text}>
        {label}
        {detail ? <span className={styles.detail}>, {detail}</span> : null}
      </span>
    </span>
  )
}
