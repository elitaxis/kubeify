import { Box, Clock, Cog, Database, HardDrive, type LucideIcon } from "lucide-react"
import { forwardRef, useState, type ButtonHTMLAttributes, type CSSProperties } from "react"
import type { GhostDraft } from "@/features/create/parts"
import { StatusDot } from "@/components/ui/status"
import { clock, inFlight } from "@/features/resources/model"
import type { DeploymentStreamMessage, ResourceKind } from "@/lib/api/types"
import { useDeploymentEvents } from "@/lib/stream"
import { useNow } from "@/lib/clock"
import { STAGES, type CanvasNode, type DeployProgress, type StageKey } from "./model"
import styles from "./canvas.module.css"

export const kindIcon: Record<ResourceKind, LucideIcon> = {
  app: Box,
  service: Cog,
  cron: Clock,
  database: Database,
  volume: HardDrive,
}

// The deploy's stage from its events stream (shared with the panel's deploy view); until the stream
// answers, or after it drops, the state the resource list last reported. A snapshot saying the deploy
// finished hides the bar. Everything resets when the resource's deploy in flight changes.
export function useDeployProgress(node: Pick<CanvasNode, "deploymentId" | "progress">): DeployProgress | undefined {
  const [live, setLive] = useState<{ id: string; progress: DeployProgress | null } | null>(null)
  const id = node.deploymentId ?? null
  const state = useDeploymentEvents<DeploymentStreamMessage>(id, (message) => {
    if (message.type !== "snapshot" || message.deployment.id !== id) return
    const { deployment } = message
    if (!inFlight(deployment.state)) {
      setLive({ id: deployment.id, progress: null })
      return
    }
    const states = STAGES.map(({ key }) => deployment.stages.find((stage) => stage.stage === key)?.state)
    const running = states.findIndex((value) => value === "running")
    const firstOpen = states.findIndex((value) => value !== "succeeded" && value !== "skipped")
    setLive({
      id: deployment.id,
      progress: {
        number: deployment.number,
        stage: running >= 0 ? running : Math.max(0, firstOpen),
        done: states.map((value) => value === "succeeded" || value === "skipped"),
        startedAt: Date.parse(deployment.started_at ?? deployment.created_at),
      },
    })
  })
  // The gallery passes a fixed snapshot without a deployment to follow.
  if (!id) return node.progress
  const current = live?.id === id ? live : null
  if (current && current.progress === null) return undefined
  if (current && state === "open") return current.progress ?? undefined
  return node.progress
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
          <span className="visually-hidden">, {node.kindLabel},</span>
          {node.ago ? <span className={styles.tileAgo}>{node.ago}</span> : null}
        </span>
        <span className={styles.tileMeta}>{node.meta}</span>
      </span>
      {node.services ? (
        <span className={styles.ghostServices}>
          <span className="visually-hidden">Services in this stack:</span>
          {node.services.map((service) => (
            <span key={service}>{service}</span>
          ))}
        </span>
      ) : null}
      <span className={styles.tileFoot}>
        <StatusDot tone={node.tone} />
        <span className={styles.tileStatus}>{node.status}</span>
        {node.address ? (
          node.address.kind === "public" ? (
            <span className={`mono ${styles.tileAddress}`} translate="no">
              <span className="visually-hidden">, at </span>
              {node.address.host}
            </span>
          ) : node.address.kind === "tailscale" ? (
            <span className={styles.tileAddress} data-lines="2">
              <span className="visually-hidden">, at </span>
              <span className="mono" translate="no">
                {node.address.host}
              </span>
              <span className="visually-hidden">, </span>
              {node.address.mayBePublic ? (
                <span className={styles.tileWarning}>
                  <StatusDot tone="danger" /> Maybe public
                </span>
              ) : (
                <span>Tailscale only</span>
              )}
            </span>
          ) : (
            <span className={styles.tileAddress}>
              <span className="visually-hidden">, </span>
              {node.address.kind === "exposed" ? node.address.label : "Private"}
            </span>
          )
        ) : null}
      </span>
      {node.pending ? (
        <span className={styles.tilePending}>
          <StatusDot tone="warning" />
          Deploy waiting for approval
          <span className={styles.tilePendingAge}>{node.pending.age}</span>
        </span>
      ) : null}
      {node.vulnerabilities ? <VulnerabilityStrip counts={node.vulnerabilities} /> : null}
      {progress ? <StageBar progress={progress} /> : null}
    </button>
  )
})

// Fixable critical or high vulnerabilities in the running images: the count, and the worst severity on the right.
export function VulnerabilityStrip({ counts }: { counts: { critical: number; high: number } }) {
  const total = counts.critical + counts.high
  return (
    <span className={styles.tileVulnerabilities} data-vulnerabilities="">
      <StatusDot tone={counts.critical > 0 ? "danger" : "warning"} />
      {total === 1 ? "1 fixable vulnerability" : `${total} fixable vulnerabilities`}
      <span className={styles.tilePendingAge}>
        {counts.critical > 0 ? `${counts.critical} critical` : `${counts.high} high`}
        {counts.critical > 0 && counts.high > 0 ? <span className="visually-hidden">, {counts.high} high</span> : null}
      </span>
    </span>
  )
}

const ghostIcon: Record<GhostDraft["kind"], LucideIcon> = { app: Box, service: Cog, database: Database, volume: HardDrive }

// The resource the add panel is filling in, mirrored as a dashed tile. Decorative: the panel is the real thing.
export function GhostTile({ draft, style }: { draft: GhostDraft; style?: CSSProperties }) {
  const Icon = ghostIcon[draft.kind]
  return (
    <div className={`${styles.tile} ${styles.ghost}`} style={style} aria-hidden="true" data-ghost-tile="">
      <span className={styles.tileHead}>
        <span className={styles.tileIcon}>
          <Icon />
        </span>
        <span className={styles.tileName}>
          <span translate="no">{draft.name}</span>
          <span className={styles.tileAgo}>new</span>
        </span>
        <span className={styles.tileMeta}>{draft.meta}</span>
      </span>
      {draft.services?.length ? (
        <span className={styles.ghostServices}>
          {draft.services.map((service) => (
            <span key={service}>
              <StatusDot tone="idle" />
              {service}
            </span>
          ))}
        </span>
      ) : null}
      <span className={styles.tileFoot}>
        <span className={styles.tileStatus}>{draft.status}</span>
      </span>
    </div>
  )
}
