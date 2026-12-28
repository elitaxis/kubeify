import { useCallback, useEffect, useMemo, useRef, useState, type ComponentProps, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Ref } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { RolloutProgress } from "@/components/ui/rollout-progress"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/tag"
import { BuildServerFix, isBuildPlacementFailure } from "@/features/servers/build-fix"
import { BuildInsightsSection } from "@/features/builds/insights-panel"
import { LogViewer, type LogLine } from "@/components/ui/log-viewer"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { ResourceRequests } from "@/features/deploy-controls/requests"
import { RollbackDialog } from "@/features/deploy-controls/trigger"
import { GithubOrigin, originFromConfig, originShort } from "@/features/github/origin"
import { LoadError } from "@/features/shared/load-error"
import { api, apiFetch, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { CommitStatusList, DeployOrigin, Deployment, DeploymentDetail, DeploymentDiff, DeploymentList, DeploymentLogPage, DeploymentStreamMessage } from "@/lib/api/types"
import { apiKey, invalidate, setCached, useApi } from "@/lib/data"
import { MAX_LOG_LINES, useFrameBatch } from "@/lib/frame-batch"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useDeploymentEvents } from "@/lib/stream"
import { useNow } from "@/lib/clock"
import { ConfigDiff } from "./config-diff"
import {
  canRollBackTo,
  deploymentDuration,
  deploymentLogLine,
  deploymentStatus,
  deployLabel,
  deployPast,
  deployStages,
  rolloutOf,
  formatDuration,
  inFlight,
  shortCommit,
  shortDigest,
  failureSentence,
} from "./model"
import { deploymentLink, resourceLink } from "./pages"
import { useActorName } from "./actor"
import { useResourceLinks } from "./links"
import { isForward, resourceTrail, useResource } from "./resource-screen"
import styles from "./resources.module.css"

const PAGE = 25

export function DeploymentsTab() {
  const { resource, deployments } = useResource()
  const [older, setOlder] = useState<Deployment[]>([])
  const [cursor, setCursor] = useState<number | null | undefined>(undefined)
  const [loadingMore, setLoadingMore] = useState(false)
  const first = useApi<DeploymentList>(apiKey(`/resources/${resource.id}/deployments`, { limit: PAGE }))
  const next = cursor === undefined ? first.data?.next_before : cursor
  const rows = useMemo(() => {
    const seen = new Set(deployments.map((item) => item.id))
    return [...deployments, ...older.filter((item) => !seen.has(item.id))]
  }, [deployments, older])

  if (resource.kind === "volume") return <p className={styles.later}>Storage isn’t deployed. The apps that use it are.</p>

  return (
    <div className={styles.stack32}>
      <ResourceRequests orgId={resource.org_id} resourceId={resource.id} />
      <DeploymentTable
        rows={rows}
        loading={first.loading && !first.data}
        footer={
          next ? (
            <Button
              size="sm"
              disabled={loadingMore}
              onClick={async () => {
                setLoadingMore(true)
                try {
                  const page = await apiFetch<DeploymentList>(`/resources/${resource.id}/deployments`, { query: { before: next, limit: PAGE } })
                  setOlder((current) => [...current, ...page.items])
                  setCursor(page.next_before ?? null)
                } catch (caught) {
                  notify.error("Couldn’t load older deployments", { description: errorMessage(caught) })
                } finally {
                  setLoadingMore(false)
                }
              }}
            >
              Load older deployments
            </Button>
          ) : rows.length > 0 ? (
            <span>{rows.length === 1 ? "1 deployment" : `${rows.length} deployments`}</span>
          ) : undefined
        }
      />
    </div>
  )
}

export function DeploymentTable({
  rows,
  loading = false,
  footer,
  selectedId,
  onSelect,
  compact = false,
}: {
  rows: readonly Deployment[]
  loading?: boolean
  footer?: ReactNode
  // In the panel a row picks the deploy shown under the list instead of opening its page.
  selectedId?: string | null
  onSelect?: (row: Deployment) => void
  compact?: boolean
}) {
  const { resource, environment, perms, deployments } = useResource()
  const [rollback, setRollback] = useState<Deployment | null>(null)
  const now = useNow(5000)
  const canRollback = perms.can("deploy:rollback")
  const actor = useActorName(resource.org_id)
  const wrapRef = useRef<HTMLDivElement>(null)
  // The deploy leading the list when a rollback dialog opened: a different one on close means it started.
  const leadAtOpen = useRef<string | undefined>(undefined)
  const openRollback = (row: Deployment) => {
    leadAtOpen.current = rows[0]?.id
    setRollback(row)
  }
  const closeRollback = () => {
    const lead = rows[0]?.id
    const started = lead !== undefined && lead !== leadAtOpen.current
    setRollback(null)
    if (started && wrapRef.current) focusRow(wrapRef.current, lead)
  }

  const columns: Column<Deployment>[] = [
    { key: "number", header: "Deploy", cell: (row) => `#${row.number}`, sortValue: (row) => row.number, width: "6rem" },
    {
      key: "state",
      header: "State",
      cell: (row) => {
        const status = deploymentStatus(row)
        return (
          <span className={styles.stateCell}>
            <Status tone={status.tone} label={status.label} />
            {row.current ? <Tag>Current</Tag> : null}
          </span>
        )
      },
      width: "11rem",
    },
    {
      key: "what",
      header: "Change",
      cell: (row) => (
        <StackedCell
          primary={
            <span className={styles.inline}>
              {deployLabel(row)}
              {row.source_deployment_id && row.trigger === "rollback" ? <span className={styles.muted}>reuses an earlier version’s image</span> : null}
            </span>
          }
          secondary={
            row.origin
              ? row.origin.kind === "image_update"
                ? originShort(row.origin)
                : `${originShort(row.origin)}, commit ${row.origin.commit.slice(0, 7)}`
              : shortCommit(row.commit)
                ? `Commit ${shortCommit(row.commit)}${row.builder ? `, built with ${row.builder === "railpack" ? "Automatic (Railpack)" : "Dockerfile"}` : ""}`
                : row.image
                  ? `Image ${row.image}`
                  : row.image_digest
                    ? `Exact version ${shortDigest(row.image_digest)}`
                    : undefined
          }
          mono
          hideSecondaryOnNarrow
        />
      ),
    },
    { key: "by", header: "Started by", cell: (row) => actor(row), muted: true, hideOnNarrow: true, sortValue: (row) => row.requested_label },
    { key: "when", header: "When", cell: (row) => formatRelative(row.created_at, now || undefined), muted: true, sortValue: (row) => row.created_at, hideOnNarrow: true },
    { key: "took", header: "Took", cell: (row) => <span className={styles.nowrap}>{formatDuration(deploymentDuration(row, now))}</span>, align: "end", muted: true, width: "6rem" },
    ...(canRollback
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            width: "3rem",
            cell: (row: Deployment) =>
              canRollBackTo(row) ? (
                <ActionMenu
                  label={`Actions for deploy #${row.number}`}
                  items={[{ id: "rollback", label: `${isForward(row, deployments) ? "Return" : "Roll back"} to #${row.number}…`, onSelect: () => openRollback(row) }]}
                />
              ) : null,
          },
        ]
      : []),
  ]

  return (
    <div ref={wrapRef} className={styles.tableWrap}>
      <DataTable
        label={`Deployments of ${resource.name}`}
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        rowLink={onSelect ? undefined : (row) => deploymentLink(resource.id, row.id)}
        onRowSelect={onSelect}
        selectedKey={onSelect ? (selectedId ?? null) : undefined}
        dense={compact}
        loading={loading}
        empty="No deployments yet. Use Deploy at the top of the page."
        footer={footer}
      />
      {rollback ? (
        <RollbackDialog
          target={rollback}
          forward={isForward(rollback, deployments)}
          open
          onOpenChange={(open) => (open ? undefined : closeRollback())}
          resource={resource}
          environment={environment}
          perms={perms}
        />
      ) : null}
    </div>
  )
}

// After a rollback started from a row's menu, the dialog hands focus back to that row's menu button, in the
// last column of a table that scrolls sideways, which scrolls the deploy numbers out of view. Put focus on the
// new deploy's row (its first cell) and the table back at its start instead; the dialog restores focus a frame
// or two after closing, so keep at it briefly unless the person has moved on.
function focusRow(wrap: HTMLElement, key: string) {
  const until = performance.now() + 800
  const step = () => {
    const row = wrap.querySelector<HTMLElement>(`[data-row-key="${CSS.escape(key)}"]`)
    const active = document.activeElement
    if (row && active !== row && (active === document.body || active === null || wrap.contains(active))) {
      row.focus({ preventScroll: true })
    }
    for (let node: HTMLElement | null = row?.parentElement ?? null; node && node !== wrap.parentElement; node = node.parentElement) {
      if (node.scrollLeft > 0) node.scrollLeft = 0
    }
    if (performance.now() < until) requestAnimationFrame(step)
  }
  requestAnimationFrame(step)
}

const deploySeq = (line: LogLine) => Number(line.id.slice(1))

// Adds lines to a deployment's log, in sequence order, without duplicates, keeping the newest MAX_LOG_LINES.
// Stored pages and streamed lines can arrive in either order (a stream joined late replays what it already
// had); the usual case, lines after the last one, is a plain append without looking at the rest.
function mergeDeployLog(current: readonly LogLine[], incoming: readonly LogLine[]): LogLine[] {
  if (!incoming.length) return current as LogLine[]
  const last = current.length ? deploySeq(current[current.length - 1]!) : -Infinity
  let after = last
  let ordered = true
  for (const line of incoming) {
    const seq = deploySeq(line)
    if (!(seq > after)) {
      ordered = false
      break
    }
    after = seq
  }
  let next: LogLine[]
  if (ordered) {
    next = current.concat(incoming)
  } else {
    // Current is sorted: binary-search each older line instead of building a set of every id.
    const has = (seq: number) => {
      let low = 0
      let high = current.length - 1
      while (low <= high) {
        const mid = (low + high) >> 1
        const at = deploySeq(current[mid]!)
        if (at === seq) return true
        if (at < seq) low = mid + 1
        else high = mid - 1
      }
      return false
    }
    const seen = new Set<number>()
    const fresh = incoming.filter((line) => {
      const seq = deploySeq(line)
      if (seen.has(seq) || (seq <= last && has(seq))) return false
      seen.add(seq)
      return true
    })
    if (!fresh.length) return current as LogLine[]
    next = current.concat(fresh).sort((a, b) => deploySeq(a) - deploySeq(b))
  }
  return next.length > MAX_LOG_LINES ? next.slice(next.length - MAX_LOG_LINES) : next
}

// Collects a deployment's log: the stored lines first, then the live stream until it finishes.
function useDeploymentLog(deploymentId: string, live: boolean, canRead: boolean) {
  const [lines, setLines] = useState<LogLine[]>([])
  const [after, setAfter] = useState<number | null>(null)
  const [error, setError] = useState<unknown>(null)
  // Stored pages and streamed lines land at most once a frame, merged by sequence (see mergeDeployLog).
  const append = useFrameBatch<LogLine>(useCallback((incoming: LogLine[]) => setLines((current) => mergeDeployLog(current, incoming)), []))

  useEffect(() => {
    if (!canRead) return
    let cancelled = false
    void (async () => {
      try {
        let cursor = 0
        for (let page = 0; page < 40; page += 1) {
          const result = await apiFetch<DeploymentLogPage>(`/deployments/${deploymentId}/logs`, { query: { after: cursor, limit: 1000 } })
          if (cancelled) return
          append(result.items.map(deploymentLogLine))
          if (result.items.length === 0 || result.next_after === cursor) break
          cursor = result.next_after
        }
        if (!cancelled) setAfter(cursor)
      } catch (caught) {
        if (!cancelled) setError(caught)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [deploymentId, canRead, append])

  return { lines, append, ready: after !== null || !canRead, error, live }
}

// One deployment with its log: the stored lines, then the events stream while it runs.
function useLiveDeployment(deploymentId: string) {
  const { resource, perms } = useResource()
  const key = `/deployments/${deploymentId}`
  const detail = useApi<DeploymentDetail>(key)
  const deployment = detail.data?.deployment
  const live = deployment ? inFlight(deployment.state) : false
  const canLogs = perms.can("log:read")
  const log = useDeploymentLog(deploymentId, live, canLogs)
  const [progress, setProgress] = useState<string | null>(null)

  const streamState = useDeploymentEvents<DeploymentStreamMessage>(live ? deploymentId : null, (message) => {
    if (message.type === "snapshot") {
      setCached(key, { ...(detail.data ?? { config: null }), deployment: message.deployment })
      if (!inFlight(message.deployment.state)) void invalidate(`/resources/${resource.id}`)
    } else if (message.type === "logs") {
      log.append(message.lines.map(deploymentLogLine))
    } else if (message.message) {
      setProgress(message.message)
    }
  })
  return { detail, deployment, live, canLogs, log, streaming: live && streamState === "open", progress: live ? progress : null }
}

export function DeploymentScreen({ deploymentId }: { deploymentId: string }) {
  const { resource, project, environment } = useResource()
  const { detail, deployment, canLogs, log, streaming, progress } = useLiveDeployment(deploymentId)

  const trail = [...resourceTrail(project, environment), { label: resource.name, link: resourceLink(resource.id) }, { label: "Deployments", link: resourceLink(resource.id, "deployments") }]

  if (!deployment) {
    return (
      <>
        <PageHeader title="Deploy" trail={trail} />
        {detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="this deployment" /> : <SkeletonLines lines={6} label="Loading deployment…" />}
      </>
    )
  }

  return (
    <DeploymentView
      deployment={deployment}
      trail={trail}
      lines={log.lines}
      logsAllowed={canLogs}
      logError={log.error}
      streaming={streaming}
      progress={progress}
      origin={detail.data?.deployment.origin ?? originFromConfig(detail.data?.config)}
    />
  )
}

// The panel's Deployments tab: the resource's deployments in this environment, and under them the one
// picked (the deploy in flight, else the current release) with its stages and live log.
const PANEL_ROWS = 8
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function DeployNotFound({ name }: { name: string }) {
  return (
    <Notice tone="idle" title="Deploy not found">
      It isn’t one of {name}’s deploys, or it no longer exists.
    </Notice>
  )
}

export function PanelDeploymentsTab({ selectedId, onSelect }: { selectedId?: string | null; onSelect: (id: string) => void }) {
  const { resource, deployments } = useResource()
  const links = useResourceLinks()
  if (resource.kind === "volume") return <p className={styles.later}>Storage isn’t deployed. The apps that use it are.</p>
  // A deploy named in the URL is shown by its ID even when it's older than the list (or not this resource's,
  // which says so); without one, the deploy in flight, else the current release.
  const pickedId = selectedId ?? (deployments.find((item) => inFlight(item.state)) ?? deployments.find((item) => item.current) ?? deployments[0])?.id ?? null
  const rows = deployments.slice(0, PANEL_ROWS)
  return (
    <PanelDeploymentsView
      requests={<ResourceRequests orgId={resource.org_id} resourceId={resource.id} />}
      rows={rows}
      selectedId={pickedId}
      onSelect={onSelect}
      more={
        deployments.length > rows.length ? (
          <Link {...links.fullPage(resource.id, "deployments")} className="link muted">
            All deployments of {resource.name}
          </Link>
        ) : undefined
      }
      detail={pickedId && !UUID.test(pickedId) ? <DeployNotFound name={resource.name} /> : pickedId ? <PanelDeployment key={pickedId} deploymentId={pickedId} /> : null}
    />
  )
}

// The tab's layout from loaded parts, so the gallery can render it with sample data.
export function PanelDeploymentsView({
  requests,
  rows,
  selectedId,
  onSelect,
  detail,
  more,
}: {
  requests?: ReactNode
  rows: readonly Deployment[]
  selectedId: string | null
  onSelect: (id: string) => void
  detail: ReactNode
  // A link to the whole history when the list is cut short.
  more?: ReactNode
}) {
  return (
    <div className={styles.panelDeployments}>
      {requests}
      <DeploymentTable rows={rows} selectedId={selectedId} onSelect={(row) => onSelect(row.id)} compact footer={more} />
      {detail}
    </div>
  )
}

function PanelDeployment({ deploymentId }: { deploymentId: string }) {
  const { resource } = useResource()
  const { detail, deployment, canLogs, log, streaming, progress } = useLiveDeployment(deploymentId)
  // 404, or an ID the API rejects as invalid input: either way there's no such deploy to show.
  const missing = (detail.error instanceof ApiError && [400, 404, 422].includes(detail.error.status)) || (deployment && deployment.resource_id !== resource.id)
  if (missing) return <DeployNotFound name={resource.name} />
  if (!deployment) {
    return detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="this deployment" /> : <SkeletonLines lines={5} label="Loading deployment…" />
  }
  return (
    <DeploymentView
      variant="panel"
      deployment={deployment}
      trail={[]}
      lines={log.lines}
      logsAllowed={canLogs}
      logError={log.error}
      streaming={streaming}
      progress={progress}
      origin={detail.data?.deployment.origin ?? originFromConfig(detail.data?.config)}
    />
  )
}

export function DeploymentView({
  deployment,
  trail,
  lines,
  logsAllowed,
  logError,
  streaming,
  progress,
  sampleDiff,
  topbarEnd,
  origin,
  variant = "page",
}: {
  variant?: "page" | "panel"
  origin?: DeployOrigin | null
  deployment: Deployment
  trail: ComponentProps<typeof PageHeader>["trail"]
  lines: readonly LogLine[]
  logsAllowed: boolean
  logError?: unknown
  streaming: boolean
  progress?: string | null
  // The gallery passes its diff instead of fetching one.
  sampleDiff?: DeploymentDiff
  topbarEnd?: ReactNode
}) {
  const { resource, environment, perms, deployments } = useResource()
  const [dialog, setDialog] = useState<"cancel" | "rollback" | null>(null)
  const live = inFlight(deployment.state)
  const rollout = rolloutOf(deployment)
  // Elapsed time ticks every second only while the deploy runs.
  const now = useNow(live ? 1000 : 30_000)
  const actor = useActorName(resource.org_id)
  const forward = isForward(deployment, deployments)
  const status = deploymentStatus(deployment)
  const elapsed = formatDuration(deploymentDuration(deployment, now))
  const commit = shortCommit(deployment.commit)
  const fetched = useApi<DeploymentDiff>(sampleDiff ? null : `/deployments/${deployment.id}/diff`)
  const diff = sampleDiff ? { data: sampleDiff, error: undefined, reload: fetched.reload } : fetched

  const image = deployment.image ? shortDigest(deployment.image) : shortDigest(deployment.image_digest)
  const identity = (
    <>
      {origin ? (
        <span>
          <GithubOrigin origin={origin} />
        </span>
      ) : commit ? (
        <span>
          <Ref>{commit}</Ref>
        </span>
      ) : null}
      {image ? (
        <span className={`mono ${styles.buildImage}`} title={deployment.image ?? undefined}>
          {image}
        </span>
      ) : null}
    </>
  )
  const actions =
    live && perms.can("deploy:cancel") ? (
      <Button onClick={() => setDialog("cancel")} size={variant === "panel" ? "sm" : undefined}>
        Cancel deploy
      </Button>
    ) : canRollBackTo(deployment) && perms.can("deploy:rollback") ? (
      <Button onClick={() => setDialog("rollback")} size={variant === "panel" ? "sm" : undefined}>
        {forward ? "Return" : "Roll back"} to #{deployment.number}
      </Button>
    ) : undefined

  return (
    <>
      {variant === "panel" ? (
        <div className={styles.deployHead} data-deploy-head="">
          <div className={styles.deployHeadRow}>
            <span className={styles.stateCell}>
              <h3 className={styles.deployTitle}>Deploy #{deployment.number}</h3>
              {deployment.current ? <Tag>Current</Tag> : null}
            </span>
            <span className={styles.muted}>
              {deployPast(deployment).toLowerCase()} by {actor(deployment)}
            </span>
            {actions ? <span className={styles.deployActions}>{actions}</span> : null}
          </div>
          <div className={styles.deployMeta}>
            <span>
              <Status tone={status.tone} label={status.label} detail={live ? `${elapsed} elapsed` : `took ${elapsed}`} />
            </span>
            {identity}
          </div>
        </div>
      ) : (
        <PageHeader
          title={`Deploy #${deployment.number}`}
          crumb={`#${deployment.number}`}
          trail={trail}
          topbarEnd={topbarEnd}
          status={<Status tone={status.tone} label={status.label} detail={live ? `${elapsed} elapsed` : `took ${elapsed}`} />}
          meta={
            <>
              <span>
                {deployPast(deployment)} by {actor(deployment)}
              </span>
              {identity}
              <span className="hide-narrow">{formatDateTime(deployment.created_at)}</span>
              {deployment.current ? (
                <span>
                  <Tag>Current</Tag>
                </span>
              ) : null}
            </>
          }
          actions={actions}
        />
      )}
      <div className={styles.panel}>
        <div>
          <DeployStages label={`Deploy #${deployment.number} stages`} stages={deployStages(deployment.stages, now)} layout={live ? "steps" : "proportional"} />
          {rollout && (rollout.phase || rollout.strategy) ? (
            <div className={styles.after}>
              <RolloutProgress report={rollout} outcome={live ? "live" : deployment.state === "succeeded" ? "succeeded" : "failed"} />
            </div>
          ) : null}
          {live && (progress || deployment.stages.find((stage) => stage.state === "running" || stage.state === "pending")?.message) ? (
            <p className={`${styles.note} ${styles.after}`} aria-live="polite">
              {progress || deployment.stages.find((stage) => stage.state === "running" || stage.state === "pending")?.message}
            </p>
          ) : null}
        </div>
        {deployment.state === "failed" ? (
          <Notice tone="danger" title={failureSentence(deployment.error_code) ?? (deployment.error_message || "The deploy failed.")} action={isBuildPlacementFailure(deployment.error_code) ? <BuildServerFix code={deployment.error_code} resource={resource} /> : undefined}>
            {failureSentence(deployment.error_code) && deployment.error_message ? <>{deployment.error_message} </> : null}
            {deployment.kept_previous ? "The previous version kept serving. " : null}
            {deployment.error_code && !failureSentence(deployment.error_code) ? <span className="mono">Error code: {deployment.error_code}</span> : null}
          </Notice>
        ) : null}
        {origin && origin.kind !== "image_update" ? <CommitStatusNote deploymentId={deployment.id} commit={origin.commit} skip={Boolean(sampleDiff)} /> : null}
        {deployment.trigger === "rollback" && deployment.source_deployment_id ? (
          <p className={styles.muted}>A rollback: it reuses an earlier version’s image, so nothing was built.</p>
        ) : null}
        <Section id="deploy-log" title="Deploy log">
          {!logsAllowed ? (
            <p className={styles.muted}>You don’t have permission to read this resource’s logs.</p>
          ) : logError ? (
            <Notice tone="danger" title="Couldn’t load the log">{errorMessage(logError)}</Notice>
          ) : (
            <LogViewer
              label={`Log for deploy #${deployment.number}`}
              lines={lines}
              height={variant === "panel" ? "26rem" : "36rem"}
              live={streaming}
              status={streaming ? "Streaming live. Times are in UTC." : live ? "Connecting… Times are in UTC." : "Times are in UTC."}
              fileName={`${resource.slug}-deploy-${deployment.number}`}
            />
          )}
        </Section>
        {deployment.build_server_id && !sampleDiff ? <BuildInsightsSection deploymentId={deployment.id} live={live} /> : null}
        <Section id="deploy-diff" title="Configuration changes" description={diff.data?.from ? "Compared with the deploy before it" : undefined}>
          {diff.error ? (
            <LoadError error={diff.error} onRetry={() => diff.reload()} what="the changes" />
          ) : diff.data ? (
            diff.data.from ? (
              <ConfigDiff diff={diff.data.diff} label={`Changes in #${deployment.number}`} />
            ) : (
              <p className={styles.muted}>This was the first deploy, so there is nothing to compare with.</p>
            )
          ) : (
            <SkeletonLines lines={3} label="Loading changes…" />
          )}
        </Section>
      </div>
      <ConfirmDialog
        open={dialog === "cancel"}
        onOpenChange={(open) => setDialog(open ? "cancel" : null)}
        title={`Cancel deploy #${deployment.number}?`}
        description="It stops at the next safe point. The running version keeps serving."
        confirmLabel="Cancel deploy"
        tone="danger"
        onConfirm={async () => {
          await api.post(`/deployments/${deployment.id}/cancel`)
          announce(`Cancelling deploy #${deployment.number}`)
          await invalidate(`/deployments/${deployment.id}`, `/resources/${resource.id}`)
        }}
      />
      <RollbackDialog target={deployment} forward={forward} open={dialog === "rollback"} onOpenChange={(open) => setDialog(open ? "rollback" : null)} resource={resource} environment={environment} perms={perms} />
      {variant === "page" ? (
        <p className={styles.note}>
          <Link {...resourceLink(resource.id, "deployments")} className="link muted">
            All deployments of {resource.name}
          </Link>
        </p>
      ) : null}
    </>
  )
}

// What Kubeify reports to GitHub for this deploy, and what GitHub last accepted.
function CommitStatusNote({ deploymentId, commit, skip }: { deploymentId: string; commit: string; skip: boolean }) {
  const statuses = useApi<CommitStatusList>(skip ? null : `/deployments/${deploymentId}/commit-statuses`)
  const first = statuses.data?.items[0]
  if (!first) return <p className={styles.muted}>GitHub shows this deploy’s state as a commit status on {commit.slice(0, 7)}.</p>
  const reported = first.reported_state
    ? `GitHub shows “${first.reported_state}”${first.reported_at ? ` since ${formatRelative(first.reported_at)}` : ""}`
    : first.last_error
      ? `not reported yet (${first.last_error})`
      : "not reported yet"
  return (
    <p className={styles.muted}>
      Commit status on{" "}
      {first.commit_url ? (
        <a className="link mono" href={first.commit_url} target="_blank" rel="noreferrer">
          {first.sha.slice(0, 7)}
          <span className="visually-hidden"> (opens GitHub)</span>
        </a>
      ) : (
        <span className="mono">{first.sha.slice(0, 7)}</span>
      )}
      : {first.state}. {reported.charAt(0).toUpperCase()}{reported.slice(1)}.
    </p>
  )
}
