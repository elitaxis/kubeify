import type { ReactNode } from "react"
import { StatusDot, type Tone } from "./status"
import styles from "./notice.module.css"

export interface NoticeProps {
  tone?: Extract<Tone, "success" | "warning" | "danger" | "idle" | "pending" | "progress">
  title: string
  children?: ReactNode
  action?: ReactNode
  live?: boolean
  // A caution that isn't a state (what a root shell can do) reads as a plain framed line, without a dot.
  dot?: boolean
}

// An inline, persistent message about the page it sits on: a framed block with dot and title, the detail
// under the title, and an action at the end.
export function Notice({ tone = "idle", title, children, action, live = false, dot = true }: NoticeProps) {
  return (
    <div className={styles.notice} data-notice="" data-tone={tone} role={live ? (tone === "danger" ? "alert" : "status") : undefined}>
      <div className={styles.text} data-plain={dot ? undefined : ""}>
        {dot ? <StatusDot tone={tone} className={styles.dot} /> : null}
        <span className={styles.title}>{title}</span>
        {children ? <span className={styles.body}>{children}</span> : null}
      </div>
      {action ? <div className={styles.action}>{action}</div> : null}
    </div>
  )
}
