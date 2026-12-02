import type { ReactNode } from "react"
import { StatusDot, type Tone } from "./status"
import styles from "./activity.module.css"

export interface ActivityEntry {
  id: string
  // Only events worth a second look (degraded, failed, in progress) show a dot; routine ones don't.
  tone?: Tone
  actor: string
  // The rest of the sentence after the actor: "deployed <b>api 4.12.1</b> to staging".
  action: ReactNode
  time: string
  timeLabel: string
  detail?: ReactNode
}

export interface ActivityDay {
  label: string
  entries: readonly ActivityEntry[]
}

const marked = new Set<Tone>(["warning", "danger", "progress"])

export function ActivityItem({ entry }: { entry: ActivityEntry }) {
  const dot = entry.tone && marked.has(entry.tone)
  return (
    <li className={styles.item}>
      <time className={styles.time} dateTime={entry.time}>
        {entry.timeLabel}
      </time>
      <div className={styles.body}>
        <p className={styles.line} data-marked={dot || undefined}>
          {dot && entry.tone ? <StatusDot tone={entry.tone} className={styles.dot} /> : null}
          <span>
            <b className={styles.actor}>{entry.actor}</b> {entry.action}
          </span>
        </p>
        {entry.detail ? <div className={styles.detail}>{entry.detail}</div> : null}
      </div>
    </li>
  )
}

// One feed per project: deploys, approvals and config changes, newest first, grouped by day.
export function ActivityFeed({ days }: { days: readonly ActivityDay[] }) {
  return (
    <div className={styles.feed}>
      {days.map((day) => (
        <div key={day.label} className={styles.day}>
          <h3 className={styles.dayLabel}>{day.label}</h3>
          <ol className={styles.items}>
            {day.entries.map((entry) => (
              <ActivityItem key={entry.id} entry={entry} />
            ))}
          </ol>
        </div>
      ))}
    </div>
  )
}
