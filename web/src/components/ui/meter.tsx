"use client"

import { Meter, MeterIndicator, MeterLabel, MeterTrack, MeterValue } from "@ui-sdk/react/meter"
import type { CSSProperties } from "react"
import styles from "./meter.module.css"

export interface UsageMeterProps {
  label: string
  value: number
  max: number
  unit?: string
  warnAt?: number
  dangerAt?: number
  note?: string
}

// Usage against capacity, with the warning and critical bands drawn on the track.
export function UsageMeter({ label, value, max, unit, warnAt = 0.75, dangerAt = 0.9, note }: UsageMeterProps) {
  const ratio = max > 0 ? value / max : 0
  const band = ratio >= dangerAt ? "danger" : ratio >= warnAt ? "warn" : "ok"
  const style = { "--warn-at": `${warnAt * 100}%`, "--danger-at": `${dangerAt * 100}%` } as CSSProperties
  const reading = unit ? `${value} of ${max} ${unit}` : `${Math.round(ratio * 100)}%`
  return (
    <Meter
      value={value}
      max={max}
      className={styles.meter}
      data-band={band}
      style={style}
      getValueLabel={() => `${reading}${band === "danger" ? ", critical" : band === "warn" ? ", high" : ""}`}
    >
      <MeterLabel className={styles.label}>{label}</MeterLabel>
      <MeterValue className={styles.value}>{() => reading}</MeterValue>
      <MeterTrack className={styles.track}>
        <MeterIndicator className={styles.indicator} />
      </MeterTrack>
      {note ? <span className={styles.note}>{note}</span> : null}
    </Meter>
  )
}
