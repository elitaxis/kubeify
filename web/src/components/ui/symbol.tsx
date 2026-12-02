import styles from "./symbol.module.css"

export type Tone = "success" | "warning" | "danger" | "idle" | "progress" | "pending"

// Survey symbology: every state has its own shape, so color is never the only signal.
// success = disc, warning = triangle, danger = diamond, idle = ring,
// progress = half disc (turning), pending = open diamond (waiting on a person).
export function StatusSymbol({ tone, size = "sm", className }: { tone: Tone; size?: "sm" | "md"; className?: string }) {
  return (
    <svg
      viewBox="0 0 10 10"
      aria-hidden="true"
      focusable="false"
      data-tone={tone}
      data-size={size}
      className={className ? `${styles.symbol} ${className}` : styles.symbol}
    >
      {tone === "success" ? <circle cx="5" cy="5" r="4.25" fill="currentColor" /> : null}
      {tone === "warning" ? <path d="M5 .6 9.6 9H.4Z" fill="currentColor" /> : null}
      {tone === "danger" ? <path d="M5 .2 9.8 5 5 9.8.2 5Z" fill="currentColor" /> : null}
      {tone === "idle" ? <circle cx="5" cy="5" r="3.6" fill="none" stroke="currentColor" strokeWidth="1.5" /> : null}
      {tone === "pending" ? <path d="M5 1.1 8.9 5 5 8.9 1.1 5Z" fill="none" stroke="currentColor" strokeWidth="1.5" /> : null}
      {tone === "progress" ? (
        <g className={styles.spin}>
          <circle cx="5" cy="5" r="3.9" fill="none" stroke="currentColor" strokeWidth="1.2" />
          <path d="M5 1.1a3.9 3.9 0 0 1 0 7.8Z" fill="currentColor" />
        </g>
      ) : null}
    </svg>
  )
}
