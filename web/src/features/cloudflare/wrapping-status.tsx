import { Status, type StatusProps } from "@/components/ui/status"
import styles from "./cloudflare.module.css"

// A status whose label and detail wrap inside a table cell or a narrow column instead of being cut off with "…"
// (Cloudflare's states carry a sentence of why). Same dot and words as `Status`.
export function WrappingStatus(props: Omit<StatusProps, "className">) {
  return <Status {...props} className={styles.wrapStatus} />
}

// A state in a few words with the reason under it, in full: for managed names, whose reasons are long sentences that
// often start with a host name (kept as written, never capitalized).
export function StatusWithReason({ tone, label, reason, live }: Pick<StatusProps, "tone" | "label" | "live"> & { reason?: string }) {
  return (
    <span className={styles.statusWithReason}>
      <WrappingStatus tone={tone} label={label} live={live} />
      {reason ? <span className={styles.reason}>{reason}</span> : null}
    </span>
  )
}
