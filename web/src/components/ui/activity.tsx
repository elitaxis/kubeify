import type { ReactNode } from "react"
import { StatusSymbol, type Tone } from "./symbol"
import styles from "./activity.module.css"

export interface ActivityEntry {
  id: string
  tone: Tone
  actor: string
  // The rest of the sentence after the actor: "deployed api to production".
  action: ReactNode
  time: string
  timeLabel: string
  detail?: ReactNode
}

export interface ActivityDay {
  label: string
  entries: readonly ActivityEntry[]
}

export function ActivityItem({ entry }: { entry: ActivityEntry }) {
  return (
    <li className={styles.item}>
      <span className={styles.mark}>
        <StatusSymbol tone={entry.tone} />
      </span>
      <div className={styles.body}>
        <p className={styles.line}>
          <span className={styles.actor}>{entry.actor}</span> {entry.action}
        </p>
        {entry.detail ? <div className={styles.detail}>{entry.detail}</div> : null}
      </div>
      <time className={styles.time} dateTime={entry.time}>
        {entry.timeLabel}
      </time>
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
