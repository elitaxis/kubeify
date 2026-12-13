"use client"

import { useMemo, useState, type PointerEvent } from "react"
import styles from "./sparkline.module.css"

export interface SparkPoint {
  at: string
  value: number
}

export interface SparklineProps {
  // What the line shows, for the summary ("CPU over the last 24 hours").
  label: string
  points: readonly SparkPoint[]
  // The scale is fixed from 0 to max, so a quiet line looks quiet.
  max: number
  format: (value: number) => string
  formatWhen?: (at: string) => string
  height?: number
}

const WIDTH = 240
const time = new Intl.DateTimeFormat("en-US", { hour: "numeric", minute: "2-digit" })

// A history line under a reading: one series in ink, 0 to max, with a hover readout and a spoken summary.
export function Sparkline({ label, points, max, format, formatWhen, height = 32 }: SparklineProps) {
  const [hover, setHover] = useState<number | null>(null)
  const shape = useMemo(() => {
    if (points.length < 2) return null
    const first = new Date(points[0]!.at).getTime()
    const last = new Date(points.at(-1)!.at).getTime()
    const span = Math.max(1, last - first)
    const y = (value: number) => height - 1 - (Math.min(max, Math.max(0, value)) / (max || 1)) * (height - 2)
    const xy = points.map((point) => [((new Date(point.at).getTime() - first) / span) * WIDTH, y(point.value)] as const)
    const values = points.map((point) => point.value)
    return {
      xy,
      path: xy.map(([x, yy], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)} ${yy.toFixed(1)}`).join(" "),
      low: Math.min(...values),
      high: Math.max(...values),
    }
  }, [points, max, height])

  if (!shape) return null

  const onMove = (event: PointerEvent<SVGSVGElement>) => {
    const box = event.currentTarget.getBoundingClientRect()
    const x = ((event.clientX - box.left) / box.width) * WIDTH
    let nearest = 0
    for (let index = 1; index < shape.xy.length; index += 1) {
      if (Math.abs(shape.xy[index]![0] - x) < Math.abs(shape.xy[nearest]![0] - x)) nearest = index
    }
    setHover(nearest)
  }

  const point = hover === null ? null : points[hover]
  const mark = hover === null ? null : shape.xy[hover]
  const latest = points.at(-1)!

  return (
    <div className={styles.spark}>
      <svg
        className={styles.svg}
        viewBox={`0 0 ${WIDTH} ${height}`}
        preserveAspectRatio="none"
        height={height}
        aria-hidden="true"
        onPointerMove={onMove}
        onPointerLeave={() => setHover(null)}
      >
        <line className={styles.base} x1="0" x2={WIDTH} y1={height - 0.5} y2={height - 0.5} />
        <path className={styles.line} d={shape.path} vectorEffect="non-scaling-stroke" />
        {mark ? <line className={styles.cross} x1={mark[0]} x2={mark[0]} y1="0" y2={height} vectorEffect="non-scaling-stroke" /> : null}
      </svg>
      <p className={styles.caption}>
        {point ? (
          <>
            <span className={styles.value}>{format(point.value)}</span> {formatWhen ? formatWhen(point.at) : `at ${time.format(new Date(point.at))}`}
          </>
        ) : (
          <>
            Low {format(shape.low)}, high {format(shape.high)}
            <span className="visually-hidden">
              , now {format(latest.value)}, {label}
            </span>
          </>
        )}
      </p>
    </div>
  )
}
