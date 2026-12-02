import { Check, X } from "lucide-react"
import type { CSSProperties } from "react"
import { StatusDot, type Tone } from "./status"
import styles from "./deploy-stages.module.css"

export interface DeployStage {
  name: string
  tone: Extract<Tone, "success" | "progress" | "danger" | "idle" | "pending">
  duration?: string
}

export interface DeployStagesProps {
  stages: readonly DeployStage[]
  label: string
  // Steps: equal columns for a deploy in progress. Proportional: a finished deploy, each stage as wide as it took.
  layout?: "steps" | "proportional"
}

const spoken: Record<DeployStage["tone"], string> = {
  success: "done",
  progress: "in progress",
  danger: "failed",
  idle: "not started",
  pending: "waiting for approval",
}

function seconds(duration: string | undefined): number {
  if (!duration) return 0
  const parts = duration.split(":").map(Number)
  if (parts.some(Number.isNaN)) return 0
  return parts.reduce((total, part) => total * 60 + part, 0)
}

function Mark({ tone }: { tone: DeployStage["tone"] }) {
  if (tone === "success") return <Check aria-hidden="true" className={styles.icon} />
  if (tone === "danger") return <X aria-hidden="true" className={styles.icon} />
  if (tone === "idle") return null
  return <StatusDot tone={tone} />
}

export function DeployStages({ stages, label, layout = "steps" }: DeployStagesProps) {
  const style =
    layout === "proportional"
      ? ({
          "--stage-columns": stages.map((stage) => `minmax(4rem, ${Math.max(1, seconds(stage.duration))}fr)`).join(" "),
        } as CSSProperties)
      : ({ "--stage-count": stages.length } as CSSProperties)
  return (
    <ol className={styles.stages} data-layout={layout} aria-label={label} style={style}>
      {stages.map((stage) => (
        <li key={stage.name} className={styles.stage} data-tone={stage.tone}>
          <span className={styles.name}>
            {layout === "steps" ? <Mark tone={stage.tone} /> : null}
            {stage.name}
            <span className="visually-hidden">, {spoken[stage.tone]}</span>
          </span>
          <span className={styles.time}>{stage.duration ?? "—"}</span>
        </li>
      ))}
    </ol>
  )
}
