import { Check, X } from "lucide-react"
import { StatusDot, type Tone } from "./status"
import styles from "./rollout-progress.module.css"

// What the agent reports on a deploy's roll-out stage (`StageView.rollout`).
export interface RolloutReport {
  strategy?: string | null
  reason?: string | null
  phase?: string | null
  detail?: string | null
  component?: string | null
  service_index?: number | null
  service_count?: number | null
  old_total?: number | null
  old_serving?: number | null
  new_total?: number | null
  new_healthy?: number | null
}

// Where each reported phase sits; hooks fall between the phases shown.
const order: Record<string, number> = {
  pull: 0,
  pre_deploy: 0.5,
  stop_old: 1,
  start: 2,
  health: 3,
  switch: 4,
  post_deploy: 4.5,
  drain: 5,
  healthy: 6,
}

interface Phase {
  key: string
  name: string
}

const rolling: Phase[] = [
  { key: "pull", name: "Download" },
  { key: "start", name: "Start new copy" },
  { key: "health", name: "Health check" },
  { key: "switch", name: "Switch traffic" },
  { key: "drain", name: "Retire old copy" },
]

const stopFirst: Phase[] = [
  { key: "pull", name: "Download" },
  { key: "stop_old", name: "Stop old copy" },
  { key: "start", name: "Start new copy" },
  { key: "health", name: "Health check" },
  { key: "switch", name: "Switch traffic" },
]

// One line naming how running replicas are replaced, and why when it isn't a rolling update.
export function strategySentence(report: Pick<RolloutReport, "strategy" | "reason">): string | null {
  switch (report.strategy) {
    case "rolling":
      return "Rolling update: new copies pass the health check before the old ones stop."
    case "stop_first":
      return report.reason === "database"
        ? "Stop first: a database keeps one copy per storage volume, so the old one stops before the new one starts. Expect a short interruption."
        : report.reason === "host_network"
          ? "Stop first: copies that use the server’s network directly hold its ports, so the old one stops before the new one starts. Expect a short interruption."
          : "Stop first: the old copies stop before the new ones start."
    case "blue_green":
      return "Blue-green: the new version takes all traffic once every copy is ready."
    case "canary":
      return "Canary: a growing share of requests goes to the new version."
    default:
      return null
  }
}

// The strategy in a few words, for summaries ("Stop first, database").
export function strategyShort(report: Pick<RolloutReport, "strategy" | "reason">): string | null {
  switch (report.strategy) {
    case "rolling":
      return "Rolling update"
    case "stop_first":
      return report.reason === "database" ? "Stop first (database)" : report.reason === "host_network" ? "Stop first (server network)" : "Stop first"
    case "blue_green":
      return "Blue-green"
    case "canary":
      return "Canary"
    default:
      return null
  }
}

type PhaseState = "done" | "current" | "failed" | "waiting"

// Phases before the one running are done; a hook (pre/post-deploy) counts toward the phase after it.
function phaseState(phase: Phase, current: Phase | undefined, outcome: "live" | "succeeded" | "failed"): PhaseState {
  if (outcome === "succeeded" || !current) return "done"
  const mine = order[phase.key] ?? 0
  const now = order[current.key] ?? 0
  if (mine < now) return "done"
  if (mine === now) return outcome === "failed" ? "failed" : "current"
  return "waiting"
}

function Mark({ state }: { state: PhaseState }) {
  if (state === "done") return <Check aria-hidden="true" className={styles.icon} />
  if (state === "failed") return <X aria-hidden="true" className={styles.icon} />
  if (state === "current") return <StatusDot tone="progress" />
  return null
}

const spoken: Record<PhaseState, string> = { done: "done", current: "in progress", failed: "failed", waiting: "not started" }

function count(n: number | null | undefined): number {
  return typeof n === "number" && Number.isFinite(n) ? n : 0
}

// A deploy's rollout: the strategy, the phases (pull → start new → health gate → switch traffic → drain old)
// and the old and new replicas. Live while it runs; afterwards the last report.
export function RolloutProgress({
  report,
  outcome,
  compact = false,
}: {
  report: RolloutReport
  outcome: "live" | "succeeded" | "failed"
  // The resource panel's summary: phases and counts, no strategy sentence.
  compact?: boolean
}) {
  const sentence = strategySentence(report)
  const phased = report.strategy === "rolling" || report.strategy === "stop_first"
  const at = report.phase ? (order[report.phase] ?? -1) : -1
  const oldTotal = count(report.old_total)
  // Nothing to stop or drain on a first deploy.
  const phases = (report.strategy === "stop_first" ? stopFirst : rolling).filter((phase) => !((phase.key === "drain" || phase.key === "stop_old") && report.old_total === 0))
  const current = phases.find((phase) => (order[phase.key] ?? 0) >= at)
  const newTotal = count(report.new_total)
  const newHealthy = count(report.new_healthy)
  const oldServing = count(report.old_serving)
  const service =
    report.component && report.service_count
      ? `Service ${report.component} (${report.service_index ?? "?"} of ${report.service_count})`
      : report.component
        ? `Service ${report.component}`
        : null
  const newTone: Tone = newTotal > 0 && newHealthy >= newTotal ? "success" : outcome === "failed" ? "danger" : at >= (order.start ?? 2) ? "progress" : "idle"
  const oldTone: Tone = oldServing > 0 ? "success" : "idle"
  return (
    <div className={styles.rollout} data-compact={compact || undefined}>
      {!compact && sentence ? <p className={styles.strategy}>{sentence}</p> : null}
      {phased && report.phase ? (
        <>
          {service ? <p className={styles.service}>{service}</p> : null}
          <ol className={styles.phases} aria-label={service ? `Update of ${report.component}` : "Update"}>
            {phases.map((phase) => {
              const state = phaseState(phase, current, outcome)
              return (
                <li key={phase.key} className={styles.phase} data-state={state} aria-current={state === "current" ? "step" : undefined}>
                  <Mark state={state} />
                  <span>{phase.name}</span>
                  <span className="visually-hidden">, {spoken[state]}</span>
                </li>
              )
            })}
          </ol>
          <dl className={styles.counts}>
            {oldTotal > 0 || outcome === "live" ? (
              <div>
                <dt>Old copies</dt>
                <dd>
                  <StatusDot tone={oldTone} />
                  {oldServing} serving
                </dd>
              </div>
            ) : null}
            <div>
              <dt>New copies</dt>
              <dd>
                <StatusDot tone={newTone} />
                {newHealthy} of {newTotal} healthy
              </dd>
            </div>
          </dl>
        </>
      ) : null}
    </div>
  )
}
