import type { ReactNode } from "react"
import { StatusSymbol, type Tone } from "./symbol"
import styles from "./notice.module.css"

export interface NoticeProps {
  tone?: Extract<Tone, "success" | "warning" | "danger" | "idle" | "pending">
  title: string
  children?: ReactNode
  action?: ReactNode
  live?: boolean
}

// An inline, persistent message tied to the page it sits on. Use a toast for passing confirmations.
export function Notice({ tone = "idle", title, children, action, live = false }: NoticeProps) {
  return (
    <div className={styles.notice} data-tone={tone} role={live ? (tone === "danger" ? "alert" : "status") : undefined}>
      <span className={styles.mark}>
        <StatusSymbol tone={tone} size="md" />
      </span>
      <div className={styles.text}>
        <p className={styles.title}>{title}</p>
        {children ? <div className={styles.body}>{children}</div> : null}
      </div>
      {action ? <div className={styles.action}>{action}</div> : null}
    </div>
  )
}
