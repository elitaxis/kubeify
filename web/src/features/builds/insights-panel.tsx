"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { LoadError } from "@/features/shared/load-error"
import { ApiError } from "@/lib/api"
import type { BuildInsights } from "@/lib/api/types"
import { useApi, usePolling } from "@/lib/data"
import { plural } from "@/lib/format"
import { backendLabel, barWidth, formatMs, formatRate, groupSteps, slowest, stepState, type StepGroup, type StepLike } from "./model"
import styles from "./builds.module.css"

// How many steps of an image show before "Show all".
const FOLD = 12

// The build of a deployment (n87): its steps as BuildKit ran them, which came from the cache, and the time the
// cache saved. Only deploys that built have one.
export function BuildInsightsSection({ deploymentId, live }: { deploymentId: string; live: boolean }) {
  const key = `/deployments/${deploymentId}/build-insights`
  const { data, error, reload } = useApi<BuildInsights>(key)
  usePolling(live ? key : null, 5000)
  // Nothing built (an image, a rollback) or an agent that reports no steps: nothing to show.
  if (error instanceof ApiError && error.status === 404) return null
  return (
    <Section
      id="build-insights"
      title="Build"
      description={data ? `Cache: ${backendLabel(data.cache_backend).toLowerCase()}${data.arch ? `. Built for ${data.arch}.` : ""}` : undefined}
    >
      {error ? (
        <LoadError error={error} onRetry={() => void reload()} what="the build" />
      ) : !data ? (
        <SkeletonLines lines={3} label="Loading the build…" />
      ) : (
        <Insights data={data} />
      )}
    </Section>
  )
}

function Insights({ data }: { data: BuildInsights }) {
  const groups = groupSteps(data.steps as StepLike[])
  const slow = slowest(data.steps as StepLike[])
  return (
    <>
      <dl className={`${styles.metrics} ${styles.compact}`}>
        <div>
          <dt>Build time</dt>
          <dd>{formatMs(data.duration_ms)}</dd>
        </div>
        <div>
          <dt>Steps reused</dt>
          <dd>{data.total_steps ? `${data.cached_steps} of ${data.total_steps}` : "—"}</dd>
        </div>
        <div>
          <dt>Reused from earlier builds</dt>
          <dd>{formatRate(data.cache_hit_rate)}</dd>
        </div>
        <div>
          <dt>Time saved</dt>
          <dd>{data.time_saved_ms > 0 ? formatMs(data.time_saved_ms) : "—"}</dd>
        </div>
      </dl>
      {data.state === "running" ? (
        <p className={styles.legend}>Steps appear when the build finishes.</p>
      ) : !data.steps.length ? (
        <p className={styles.legend}>
          {data.state === "succeeded"
            ? "The build server didn’t report any steps. Update its Kubeify agent to see them."
            : "A failed build doesn’t report steps. The deploy log has the details."}
        </p>
      ) : (
        <>
          {slow.length ? (
            <p className={styles.legend}>
              Slowest steps: {slow.map((step) => `${shortName(step.name)} (${formatMs(step.duration_ms)})`).join(", ")}
            </p>
          ) : null}
          <div className={styles.more}>
            {groups.map((group) => (
              <StepList key={group.key} group={group} multi={groups.length > 1} />
            ))}
          </div>
          <p className={styles.legend}>
            <span>
              <span className={styles.swatch} aria-hidden="true" />
              Ran (how long it took)
            </span>
            <span>
              <span className={styles.swatch} data-state="cached" aria-hidden="true" />
              Reused (how long it took when it last ran)
            </span>
            {data.steps_truncated ? <span>Only the first 1,000 steps are shown.</span> : null}
          </p>
        </>
      )}
    </>
  )
}

// `[build 2/4] RUN npm ci` → `RUN npm ci`, for the summary line.
function shortName(name: string): string {
  return name.replace(/^\[[^\]]*\]\s*/, "").slice(0, 60)
}

function StepList({ group, multi }: { group: StepGroup; multi: boolean }) {
  const [open, setOpen] = useState(false)
  const shown = open ? group.steps : group.steps.slice(0, FOLD)
  const title = [group.component || (multi ? "main image" : ""), multi || group.platform ? group.platform : ""].filter(Boolean).join(" · ")
  return (
    <div className={styles.group}>
      <div className={styles.groupHead}>
        <h4>{title || "Steps"}</h4>
        <span className={styles.time}>
          {plural(group.counted, "step")}, {group.cached} reused
          {group.savedMs > 0 ? ` · ${formatMs(group.savedMs)} saved` : ""}
        </span>
      </div>
      <ol className={styles.steps} aria-label={`Build steps${title ? ` of ${title}` : ""}`}>
        {shown.map((step) => {
          const state = stepState(step)
          return (
            <li key={`${step.index}-${step.name}`} className={styles.step} data-internal={step.internal ? "" : undefined}>
              <span className={styles.stepName}>
                {step.cached ? <span className={styles.badge}>Reused</span> : null}
                {step.state === "error" ? (
                  <span className={styles.badge} data-tone="danger">
                    Failed
                  </span>
                ) : null}
                <code title={step.name}>{step.name}</code>
              </span>
              <span className={styles.track} aria-hidden="true">
                <span className={styles.bar} data-state={step.state} style={{ width: `${barWidth(step, group)}%` }} />
              </span>
              <span className={styles.time}>
                {step.cached ? (
                  step.saved_ms ? (
                    <>
                      saved <strong>{formatMs(step.saved_ms)}</strong>
                    </>
                  ) : (
                    state.label.toLowerCase()
                  )
                ) : step.state === "done" ? (
                  <strong>{formatMs(step.duration_ms)}</strong>
                ) : (
                  state.label.toLowerCase()
                )}
              </span>
            </li>
          )
        })}
      </ol>
      {group.steps.length > FOLD ? (
        <Button variant="ghost" size="sm" className={styles.more} onClick={() => setOpen((value) => !value)}>
          {open ? "Show fewer steps" : `Show all ${group.steps.length} steps`}
        </Button>
      ) : null}
    </div>
  )
}
