import type { ReactNode } from "react"
import { StatusDot, type Tone } from "./status"
import styles from "./notice.module.css"

export interface NoticeProps {
  tone?: Extract<Tone, "success" | "warning" | "danger" | "idle" | "pending" | "progress">
  title: string
  children?: ReactNode
  action?: ReactNode
  live?: boolean
}

// An inline, persistent message about the page it sits on: one framed line, dot, sentence, action.
export function Notice({ tone = "idle", title, children, action, live = false }: NoticeProps) {
  return (
    <div className={styles.notice} data-tone={tone} role={live ? (tone === "danger" ? "alert" : "status") : undefined}>
      <div className={styles.text}>
        <StatusDot tone={tone} className={styles.dot} />
        <span className={styles.title}>{title}</span>
        {children ? <span className={styles.body}>{children}</span> : null}
      </div>
      {action ? <div className={styles.action}>{action}</div> : null}
    </div>
  )
}
