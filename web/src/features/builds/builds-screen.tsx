import { useEffect, useMemo, useRef, useState } from "react"
import { useFilters } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { Ref } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { EmptyState } from "@/components/ui/empty-state"
import { SearchInput, Segmented, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Sparkline } from "@/components/ui/sparkline"
import { Status } from "@/components/ui/status"
import { shortCommit } from "@/features/resources/model"
import { deploymentLink } from "@/features/resources/pages"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { BuildAnalytics, BuildHistory, BuildHistoryItem, BuildStats } from "@/lib/api/types"
import { apiKey, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { addPage, backendLabel, branchName, buildState, formatMs, formatRate, type MorePages, pagesFor } from "./model"
import styles from "./builds.module.css"

const day = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric" })

const states = [
  { value: "", label: "Any outcome" },
  { value: "succeeded", label: "Built" },
  { value: "failed", label: "Failed" },
  { value: "cancelled", label: "Cancelled" },
  { value: "running", label: "Building" },
]

const seconds = (value?: number | null) => formatMs(value === null || value === undefined ? null : value * 1000)

// The org's builds (n87): analytics over 7 or 30 days, and the history with filters. Rows only cover resources
// the viewer may read.
export function BuildsScreen() {
  const { org, permissions, orgsLoading } = useWorkspace()
  const [{ days }, setRange] = useFilters({ days: "7" })
  // Any member: rows only cover resources they may read.
  const canView = Boolean(org)
  const analyticsKey = canView && org ? apiKey(`/orgs/${org.id}/builds/analytics`, { days }) : null
  const analytics = useApi<BuildAnalytics>(analyticsKey)
  usePolling(analyticsKey, 30_000)
  return (
    <>
      <PageHeader
        title="Builds"
        actions={
          canView ? (
            <Segmented
              aria-label="Time range"
              value={days}
              onValueChange={(value) => setRange("days", String(value))}
              options={[
                { value: "7", label: "7 days" },
                { value: "30", label: "30 days" },
              ]}
            />
          ) : undefined
        }
      />
      <div className={styles.page}>
        {!canView && !orgsLoading && !permissions.loading ? (
          <Notice title="Builds unavailable">You need access to this organization to see its builds.</Notice>
        ) : analytics.error ? (
          <LoadError error={analytics.error} onRetry={() => void analytics.reload()} what="build analytics" />
        ) : !analytics.data ? (
          <SkeletonLines lines={5} label="Loading builds…" />
        ) : !analytics.data.summary.total ? (
          <EmptyState id="no-builds" title={`No builds in the last ${analytics.data.days} days`}>
            Deploy an app that builds from a repository and its build appears here.
          </EmptyState>
        ) : (
          <Activity data={analytics.data} />
        )}
        {/* No builds in the range: the empty state says so, and a history with filters would have nothing to filter. */}
        {canView && org && !(analytics.data && !analytics.data.summary.total) ? <History orgId={org.id} days={Number(days)} /> : null}
      </div>
    </>
  )
}

function Metrics({ stats }: { stats: BuildStats }) {
  return (
    <dl className={`${styles.metrics} ${styles.five}`}>
      <div>
        <dt>Builds</dt>
        <dd>{stats.total.toLocaleString()}</dd>
      </div>
      <div>
        <dt>Success rate</dt>
        <dd>{formatRate(stats.success_rate)}</dd>
      </div>
      <div>
        <dt>Typical build time</dt>
        <dd>{seconds(stats.p50_seconds)}</dd>
      </div>
      <div>
        <dt>Slowest 5% of builds</dt>
        <dd>{seconds(stats.p95_seconds)}</dd>
      </div>
      <div>
        <dt>Reused from earlier builds</dt>
        <dd>{formatRate(stats.cache_hit_rate)}</dd>
      </div>
    </dl>
  )
}

function Activity({ data }: { data: BuildAnalytics }) {
  const { summary, daily } = data
  const first = daily[0]
  const last = daily.at(-1)
  const period = first && last ? `${day.format(new Date(first.date))} – ${day.format(new Date(last.date))} (UTC)` : undefined
  return (
    <Section id="build-activity" title="Activity" description={period}>
      <Metrics stats={summary} />
      <div className={styles.outcomes}>
        <Status tone="success" label={`${summary.succeeded} built`} />
        <Status tone="danger" label={`${summary.failed} failed`} />
        <Status tone="idle" label={`${summary.cancelled} cancelled`} />
        <Status tone={summary.running ? "progress" : "idle"} label={`${summary.running} building`} />
        <span className={styles.time}>
          {summary.time_saved_seconds > 0 ? `${seconds(summary.time_saved_seconds)} saved by reusing earlier builds` : "No time saved by reusing earlier builds yet"}
          {summary.total_steps ? ` · ${summary.cached_steps} of ${summary.total_steps} steps reused` : ""}
        </span>
      </div>
      <div className={styles.charts}>
        <figure>
          <figcaption>Builds per day</figcaption>
          <Sparkline
            label="Builds per day"
            height={48}
            points={daily.map(({ date, stats }) => ({ at: date, value: stats.total }))}
            max={Math.max(1, ...daily.map(({ stats }) => stats.total))}
            format={(value) => value.toLocaleString()}
            formatWhen={(at) => `on ${day.format(new Date(at))} UTC`}
          />
        </figure>
        <figure>
          <figcaption>Time saved per day</figcaption>
          <Sparkline
            label="Time saved per day"
            height={48}
            points={daily.map(({ date, stats }) => ({ at: date, value: stats.time_saved_seconds }))}
            max={Math.max(1, ...daily.map(({ stats }) => stats.time_saved_seconds))}
            format={(value) => seconds(value)}
            formatWhen={(at) => `on ${day.format(new Date(at))} UTC`}
          />
        </figure>
      </div>
    </Section>
  )
}

function History({ orgId, days }: { orgId: string; days: number }) {
  const [{ state, branch, resourceId }, setFilter] = useFilters({ state: "", branch: "", resourceId: "" })
  // Further pages belong to the query (org, days, filters) they were loaded for: another query starts from its
  // first page, and an answer that arrives after the query changed is dropped.
  const [more, setMore] = useState<MorePages<BuildHistoryItem> | null>(null)
  const [loadingMore, setLoadingMore] = useState(false)
  const query = { days, limit: 50, state: state || undefined, branch: branch.trim() || undefined, resource_id: resourceId || undefined }
  const key = apiKey(`/orgs/${orgId}/builds`, query)
  const current = useRef(key)
  useEffect(() => {
    current.current = key
  }, [key])
  const first = useApi<BuildHistory>(key)
  const live = first.data?.items.some((item) => item.state === "running") ?? false
  usePolling(key, live ? 5000 : 30_000)
  const pages = useMemo(() => pagesFor(more, key), [more, key])
  const rows = useMemo(() => [...(first.data?.items ?? []), ...pages.flat()], [first.data, pages])
  const next = pages.length && more ? more.next : first.data?.next_before
  // The resources seen so far, for the filter.
  const resources = useMemo(() => {
    const seen = new Map<string, string>()
    for (const row of rows) seen.set(row.resource_id, row.resource_name)
    return [...seen.entries()].sort((a, b) => a[1].localeCompare(b[1]))
  }, [rows])
  const change = (name: "state" | "branch" | "resourceId", value: string | null) => {
    setFilter(name, value ?? "")
    setMore(null)
  }
  const loadMore = async (before: string) => {
    const asked = key
    setLoadingMore(true)
    try {
      const page = await api.get<BuildHistory>(`/orgs/${orgId}/builds`, { query: { ...query, before } })
      if (current.current !== asked) return
      setMore((prev) => addPage(prev, asked, page.items, page.next_before ?? null))
    } finally {
      setLoadingMore(false)
    }
  }
  return (
    <Section
      id="build-history"
      title="History"
      description={`Newest first, last ${days} days`}
      actions={
        <div className={styles.filters}>
          <SelectInput
            aria-label="Outcome"
            options={states}
            value={state}
            onValueChange={(value) => change("state", value)}
          />
          <SelectInput
            aria-label="App"
            options={[{ value: "", label: "Any app" }, ...resources.map(([id, name]) => ({ value: id, label: name }))]}
            value={resourceId}
            onValueChange={(value) => change("resourceId", value)}
          />
          <SearchInput
            aria-label="Branch"
            placeholder="Exact branch name"
            value={branch}
            onValueChange={(value: string) => change("branch", value)}
          />
        </div>
      }
    >
      {first.error ? (
        <LoadError error={first.error} onRetry={() => void first.reload()} what="builds" />
      ) : (
        <>
          <DataTable
            label="Builds"
            dense
            loading={!first.data}
            rows={rows}
            rowKey={(row) => row.deployment_id}
            empty="No builds match these filters."
            columns={[
              {
                key: "resource",
                header: "Build",
                cell: (row) => (
                  <StackedCell
                    primary={
                      <Link className="link" {...deploymentLink(row.resource_id, row.deployment_id)}>
                        {row.resource_name} #{row.deployment_number}
                      </Link>
                    }
                    secondary={[branchName(row.git_ref), row.arch, row.server_name].filter(Boolean).join(" · ")}
                  />
                ),
              },
              {
                key: "state",
                header: "Outcome",
                cell: (row) => {
                  const s = buildState(row.state)
                  return <Status tone={s.tone} label={s.label} detail={row.error_code ? row.error_code.replaceAll("_", " ") : undefined} />
                },
              },
              { key: "commit", header: "Commit", hideOnNarrow: true, cell: (row) => (row.commit ? <Ref>{shortCommit(row.commit) ?? row.commit}</Ref> : "—") },
              { key: "duration", header: "Duration", align: "end", cell: (row) => formatMs(row.duration_ms), sortValue: (row) => row.duration_ms ?? -1 },
              {
                key: "cache",
                header: "Steps reused",
                align: "end",
                hideOnNarrow: true,
                cell: (row) => (row.total_steps ? `${row.cached_steps} of ${row.total_steps}` : "—"),
                sortValue: (row) => row.cache_hit_rate ?? -1,
              },
              {
                key: "saved",
                header: "Time saved",
                align: "end",
                hideOnNarrow: true,
                cell: (row) => (row.time_saved_ms > 0 ? formatMs(row.time_saved_ms) : "—"),
                sortValue: (row) => row.time_saved_ms,
              },
              {
                key: "backend",
                header: "Cache location",
                hideOnNarrow: true,
                muted: true,
                cell: (row) => backendLabel(row.cache_backend),
              },
              {
                key: "started",
                header: "Started",
                align: "end",
                muted: true,
                hideOnNarrow: true,
                cell: (row) => (
                  <time dateTime={row.started_at} title={formatDateTime(row.started_at)}>
                    {formatRelative(row.started_at)}
                  </time>
                ),
              },
            ]}
          />
          {next ? (
            <Button variant="ghost" className={styles.more} pending={loadingMore} onClick={() => void loadMore(next)}>
              Load older builds
            </Button>
          ) : null}
        </>
      )}
    </Section>
  )
}
