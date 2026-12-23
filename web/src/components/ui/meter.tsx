"use client"

import { Meter, MeterIndicator, MeterLabel, MeterTrack, MeterValue } from "@ui-sdk/react/meter"
import styles from "./meter.module.css"

export interface UsageMeterProps {
  label: string
  value: number
  max: number
  unit?: string
  // What 100% means when the reading is a percentage, like "1.5 cores".
  capacity?: string
  warnAt?: number
  dangerAt?: number
  note?: string
  // Compact: the reading and a short bar on one line, for table cells; the label is for screen readers.
  variant?: "row" | "compact"
}

// Usage against capacity: a 2px hairline track, filled in ink, or in the status color once it's high.
export function UsageMeter({ label, value, max, unit, capacity, warnAt = 0.75, dangerAt = 0.9, note, variant = "row" }: UsageMeterProps) {
  const ratio = max > 0 ? value / max : 0
  const band = ratio >= dangerAt ? "danger" : ratio >= warnAt ? "warn" : "ok"
  const percent = `${Math.round(ratio * 100)}%`
  const strong = unit ? String(value) : percent
  const rest = unit ? `of ${max} ${unit}` : capacity ? `of ${capacity}` : ""
  const spoken = `${[strong, rest].filter(Boolean).join(" ")}${band === "danger" ? ", nearly full" : band === "warn" ? ", getting full" : ""}`
  return (
    <Meter value={value} max={max} className={styles.meter} data-band={band} data-variant={variant} getValueLabel={() => spoken}>
      <MeterLabel className={variant === "compact" ? "visually-hidden" : styles.label}>{label}</MeterLabel>
      <MeterValue className={styles.value}>
        {() => (
          <>
            <span className={styles.strong}>{variant === "compact" ? percent : strong}</span>
            {rest && variant !== "compact" ? <span className={styles.rest}> {rest}</span> : null}
          </>
        )}
      </MeterValue>
      <MeterTrack className={styles.track}>
        <MeterIndicator className={styles.indicator} />
      </MeterTrack>
      {note && variant !== "compact" ? <span className={styles.note}>{note}</span> : null}
    </Meter>
  )
}
