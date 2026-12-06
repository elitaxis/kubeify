"use client"

import { Box, Clock, Cog, Database, HardDrive, type LucideIcon } from "lucide-react"
import { forwardRef, useState, type ButtonHTMLAttributes } from "react"
import { StatusDot } from "@/components/ui/status"
import { clock } from "@/features/resources/model"
import type { DeploymentStreamMessage, ResourceKind } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import { socketUrl, useJsonStream } from "@/lib/stream"
import { STAGES, type CanvasNode, type DeployProgress, type StageKey } from "./model"
import styles from "./canvas.module.css"

export const kindIcon: Record<ResourceKind, LucideIcon> = {
  app: Box,
  service: Cog,
  cron: Clock,
  database: Database,
  volume: HardDrive,
}

// The deploy's stage from its events stream; until the stream answers, the last state the list reported.
export function useDeployProgress(node: Pick<CanvasNode, "deploymentId" | "progress">): DeployProgress | undefined {
  const [live, setLive] = useState<DeployProgress | undefined>(undefined)
  const url = node.deploymentId ? socketUrl(`/deployments/${node.deploymentId}/events`) : null
  useJsonStream<DeploymentStreamMessage>(url, (message) => {
    if (message.type !== "snapshot") return
    const { deployment } = message
    const states = STAGES.map(({ key }) => deployment.stages.find((stage) => stage.stage === key)?.state)
    const running = states.findIndex((state) => state === "running")
    const firstOpen = states.findIndex((state) => state !== "succeeded" && state !== "skipped")
    setLive({
      number: deployment.number,
      stage: running >= 0 ? running : Math.max(0, firstOpen),
      done: states.map((state) => state === "succeeded" || state === "skipped"),
      startedAt: Date.parse(deployment.started_at ?? deployment.created_at),
    })
  })
  if (!node.deploymentId && !node.progress) return undefined
  return live ?? node.progress
}

export function stageFromState(state: string): number {
  return state === "building" ? 1 : state === "pushing" ? 2 : state === "deploying" ? 3 : 0
}

export function StageBar({ progress }: { progress: DeployProgress }) {
  const now = useNow(1000)
  const elapsed = now ? clock(Math.max(0, Math.round((now - progress.startedAt) / 1000))) : "—"
  const stage = STAGES[progress.stage] ?? STAGES[0]!
  return (
    <span className={styles.progress}>
      <span className={styles.bars} aria-hidden="true">
        {STAGES.map(({ key }, index) => (
          <i key={key} data-state={progress.done[index] ? "done" : index === progress.stage ? "running" : undefined} />
        ))}
      </span>
      <span className={styles.progressText}>
        <span className="mono">#{progress.number}</span> {stage.label} <span className={`mono ${styles.quiet}`}>{elapsed}</span>
      </span>
    </span>
  )
}

export function stageName(key: StageKey): string {
  return STAGES.find((stage) => stage.key === key)?.label ?? key
}

export function tileLabel(node: CanvasNode, progress?: DeployProgress): string {
  return [
    node.name,
    node.kindLabel,
    node.status,
    node.pending ? "deploy waiting for approval" : null,
    progress ? `deploy #${progress.number} at ${STAGES[progress.stage]?.label ?? "Queued"}` : null,
  ]
    .filter(Boolean)
    .join(", ")
}

interface TileProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> {
  node: CanvasNode
  open: boolean
}

export const Tile = forwardRef<HTMLButtonElement, TileProps>(function Tile({ node, open, className, ...props }, ref) {
  const progress = useDeployProgress(node)
  const Icon = kindIcon[node.kind]
  return (
    <button
      ref={ref}
      type="button"
      className={[styles.tile, className].filter(Boolean).join(" ")}
      data-node-id={node.id}
      data-open={open ? "" : undefined}
      aria-label={tileLabel(node, progress)}
      aria-expanded={open ? true : undefined}
      aria-controls={open ? "resource-panel" : undefined}
      {...props}
    >
      <span className={styles.tileHead}>
        <span className={styles.tileIcon} aria-hidden="true">
          <Icon />
        </span>
        <span className={styles.tileName}>
          <span translate="no">{node.name}</span>
          {node.ago ? <span className={styles.tileAgo}>{node.ago}</span> : null}
        </span>
        <span className={styles.tileMeta}>{node.meta}</span>
      </span>
      <span className={styles.tileFoot}>
        <StatusDot tone={node.tone} />
        <span className={styles.tileStatus}>{node.status}</span>
      </span>
      {node.pending ? (
        <span className={styles.tilePending}>
          <StatusDot tone="warning" />
          Deploy waiting for approval
          <span className={styles.tilePendingAge}>{node.pending.age}</span>
        </span>
      ) : null}
      {progress ? <StageBar progress={progress} /> : null}
    </button>
  )
})
