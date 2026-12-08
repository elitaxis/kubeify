import styles from "./status.module.css"

export type Tone = "success" | "warning" | "danger" | "idle" | "progress" | "pending"
export type StatusTone = Tone

// A 6px dot. It only reinforces the words next to it; never use it without a label.
export function StatusDot({ tone, className }: { tone: Tone; className?: string }) {
  return <span aria-hidden="true" data-tone={tone} data-status-dot="" className={className ? `${styles.dot} ${className}` : styles.dot} />
}

export interface StatusProps {
  tone: Tone
  label: string
  // The quieter rest of the sentence: "3 of 3 healthy", "took 2m 4s", or a sentence of its own ("Add one below.").
  detail?: string
  live?: boolean
  // Kept for API stability; every status uses the same dot.
  size?: "sm" | "md"
  className?: string
}

// "Running, 3 of 3 healthy" continues the label. When either part is a full sentence (it ends with a period),
// they read as two sentences ("No destination is set. Add one below.") and the label's period never doubles up.
export function statusSentence(label: string, detail: string | undefined): { label: string; joint: string; detail: string } {
  if (!detail) return { label, joint: "", detail: "" }
  const sentences = /[.!?]$/.test(label.trim()) || /[.!?]$/.test(detail.trim())
  return {
    label: label.trim().replace(/[.,;:]+$/, ""),
    joint: sentences ? ". " : ", ",
    detail: sentences ? detail.charAt(0).toUpperCase() + detail.slice(1) : detail,
  }
}

// "Running, 3 of 3 healthy": the sentence carries the meaning, the dot is a quiet cue.
export function Status({ tone, label, detail, live = false, className }: StatusProps) {
  const sentence = statusSentence(label, detail)
  return (
    <span
      className={className ? `${styles.status} ${className}` : styles.status}
      data-tone={tone}
      // Two sentences wrap instead of running off a narrow screen; a short "Running, 3 of 3" stays on one line.
      data-sentences={sentence.joint === ". " || undefined}
      role={live ? "status" : undefined}
    >
      <StatusDot tone={tone} />
      <span className={styles.text}>
        {sentence.label}
        {detail ? (
          <span className={styles.detail}>
            {sentence.joint}
            {sentence.detail}
          </span>
        ) : null}
      </span>
    </span>
  )
}
