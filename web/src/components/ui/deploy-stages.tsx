import type { CSSProperties } from "react"
import { StatusSymbol, type Tone } from "./symbol"
import styles from "./deploy-stages.module.css"

export interface DeployStage {
  name: string
  tone: Extract<Tone, "success" | "progress" | "danger" | "idle" | "pending">
  duration?: string
}

const spoken: Record<DeployStage["tone"], string> = {
  success: "done",
  progress: "in progress",
  danger: "failed",
  idle: "not started",
  pending: "waiting for approval",
}

export function DeployStages({ stages, label }: { stages: readonly DeployStage[]; label: string }) {
  return (
    <ol className={styles.stages} aria-label={label} style={{ "--stage-count": stages.length } as CSSProperties}>
      {stages.map((stage) => (
        <li key={stage.name} className={styles.stage} data-tone={stage.tone}>
          <span className={styles.mark}>
            <StatusSymbol tone={stage.tone} size="md" />
          </span>
          <span className={styles.name}>
            {stage.name}
            <span className="visually-hidden">, {spoken[stage.tone]}</span>
          </span>
          <span className={styles.time}>{stage.duration ?? "—"}</span>
        </li>
      ))}
    </ol>
  )
}
