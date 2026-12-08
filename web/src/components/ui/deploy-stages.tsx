import { Check, X } from "lucide-react"
import type { CSSProperties } from "react"
import { StatusDot, type Tone } from "./status"
import styles from "./deploy-stages.module.css"

export interface DeployStage {
  name: string
  tone: Extract<Tone, "success" | "progress" | "danger" | "idle" | "pending">
  duration?: string
  // Didn't run (a rollback reuses the image, so Build and Push are skipped).
  skipped?: boolean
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

// The resource model still marks a skipped stage by its duration text.
function isSkipped(stage: DeployStage): boolean {
  return stage.skipped ?? stage.duration === "Skipped"
}

// "Build and push skipped": the stages that didn't run, folded into the caption of the next one that did.
function skippedNote(names: readonly string[]): string {
  const list = names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`
  return `${list.charAt(0).toUpperCase()}${list.slice(1).toLowerCase()} skipped`
}

interface Placed {
  stage: DeployStage
  note?: string
}

// Proportional: skipped stages take no room; each is named under the stage after it (or the last one).
function placeStages(stages: readonly DeployStage[]): Placed[] {
  const placed: Placed[] = []
  let waiting: string[] = []
  for (const stage of stages) {
    if (isSkipped(stage)) {
      waiting.push(stage.name)
      continue
    }
    placed.push({ stage, note: waiting.length ? skippedNote(waiting) : undefined })
    waiting = []
  }
  const last = placed.at(-1)
  if (waiting.length && last) last.note = [last.note, skippedNote(waiting)].filter(Boolean).join(", ")
  return placed.length ? placed : stages.map((stage) => ({ stage }))
}

export function DeployStages({ stages, label, layout = "steps" }: DeployStagesProps) {
  const placed = layout === "proportional" ? placeStages(stages) : stages.map((stage) => ({ stage }) as Placed)
  const style =
    layout === "proportional"
      ? ({
          "--stage-columns": placed.map(({ stage }) => `minmax(4rem, ${Math.max(1, seconds(stage.duration))}fr)`).join(" "),
        } as CSSProperties)
      : ({ "--stage-count": stages.length } as CSSProperties)
  return (
    <ol className={styles.stages} data-layout={layout} aria-label={label} style={style}>
      {placed.map(({ stage, note }) => (
        <li key={stage.name} className={styles.stage} data-tone={stage.tone}>
          <span className={styles.name}>
            {layout === "steps" ? <Mark tone={stage.tone} /> : null}
            {stage.name}
            <span className="visually-hidden">, {spoken[stage.tone]}</span>
          </span>
          <span className={styles.time}>{stage.duration ?? "—"}</span>
          {note ? <span className={styles.note}>{note}</span> : null}
        </li>
      ))}
    </ol>
  )
}
