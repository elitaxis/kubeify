import { useFilters } from "@/components/ui/app-form"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { EmptyState } from "@/components/ui/empty-state"
import { SearchInput, Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Sparkline } from "@/components/ui/sparkline"
import { Status } from "@/components/ui/status"
import { formatDuration } from "@/features/resources/model"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import shared from "@/features/shared/screens.module.css"
import type { GithubRunnerAnalytics } from "@/lib/api/types"
import { apiKey, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import styles from "./runner-analytics.module.css"

type Job = GithubRunnerAnalytics["recent"][number]

function repositoryName({ github_host, repository }: Pick<Job, "github_host" | "repository">) {
  return !github_host || github_host === "https://github.com"
    ? repository
    : `${github_host.replace(/^https?:\/\//, "")}/${repository}`
}

const date = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric" })
const rate = new Intl.NumberFormat("en-US", { style: "percent", maximumFractionDigits: 1 })

function successRate(value?: number | null) {
  return value == null ? "—" : rate.format(value / 100)
}

function duration(seconds?: number | null) {
  return formatDuration(seconds == null ? null : Math.round(seconds))
}

export function RunnerAnalyticsScreen() {
  const { org, permissions, orgsLoading } = useWorkspace()
  const [{ days }, setRange] = useFilters({ days: "7" })
  const canView = org && permissions.can("org:read")
  const key = canView ? apiKey(`/orgs/${org.id}/github/runners/analytics`, { days }) : null
  const { data, error, reload } = useApi<GithubRunnerAnalytics>(key)
  usePolling(key, 30_000)
  return (
    <>
      <PageHeader
        title="CI analytics"
        trail={[{ label: "Settings", link: linkTo({ to: "/settings" }) }, { label: "GitHub", link: linkTo({ to: "/settings/integrations/github" }) }]}
        description="GitHub Actions jobs queued for this organization’s Kubeify runners, grouped by day in UTC."
        actions={canView ? (
          <Segmented
            aria-label="Time range"
            value={days}
            onValueChange={(value) => setRange("days", String(value))}
            options={[{ value: "7", label: "7 days" }, { value: "30", label: "30 days" }]}
          />
        ) : undefined}
      />
      <SettingsBody>
        {!canView && !orgsLoading && !permissions.loading ? (
          <Notice title="CI analytics unavailable">Ask an organization admin for permission to see this organization.</Notice>
        ) : error ? (
          <LoadError error={error} onRetry={reload} what="CI analytics" />
        ) : !data ? (
          <SkeletonLines lines={5} label="Loading CI analytics…" />
        ) : !data.summary.total ? (
          <EmptyState
            id="no-runner-jobs"
            title={`No jobs in the last ${data.days} days`}
            action={permissions.data?.instance_permissions.includes("instance:servers") ? { label: "View servers", link: linkTo({ to: "/servers" }) } : undefined}
          >
            Jobs appear here when a workflow targets a Kubeify runner enabled for its repository.
          </EmptyState>
        ) : (
          <>
            <Activity data={data} />
            <RecentJobs key={key} jobs={data.recent} />
            <Section id="runner-repositories" className={styles.jobs} title="Busiest repositories" description="Up to 10 by job count">
              <StatsTable
                label="Busiest repositories"
                column="Repository"
                rows={data.repositories.map((repo) => ({
                  id: `${repo.github_host}/${repo.repository_id}`,
                  name: repositoryName(repo),
                  stats: repo.stats,
                }))}
              />
            </Section>
          </>
        )}
      </SettingsBody>
    </>
  )
}

function Activity({ data }: { data: GithubRunnerAnalytics }) {
  const { summary, daily } = data
  const first = daily[0]
  const last = daily.at(-1)
  const period = first && last ? `${date.format(new Date(first.date))} – ${date.format(new Date(last.date))}` : undefined
  return (
    <Section id="runner-activity" title="Runner activity" description={period}>
      <dl className={styles.metrics}>
        <div><dt>Jobs</dt><dd>{summary.total.toLocaleString()}</dd></div>
        <div><dt>Success rate</dt><dd>{successRate(summary.success_rate)}</dd></div>
        <div><dt>Average queue time</dt><dd>{duration(summary.avg_queue_seconds)}</dd></div>
        <div><dt>Average run time</dt><dd>{duration(summary.avg_duration_seconds)}</dd></div>
      </dl>
      <div className={styles.outcomes}>
        <Status tone="pending" label={`${summary.queued} queued`} />
        <Status tone={summary.running ? "progress" : "idle"} label={`${summary.running} running`} />
        <Status tone="success" label={`${summary.succeeded} succeeded`} />
        <Status tone="danger" label={`${summary.failed} failed`} />
        <Status tone="idle" label={`${summary.cancelled} cancelled`} />
        <span className={shared.muted}>{plural(summary.active_servers, "server")} used</span>
      </div>
      <div className={styles.charts}>
        {(["total", "failed"] as const).map((metric) => {
          const label = metric === "total" ? "Jobs per day" : "Failed jobs per day"
          const points = daily.map(({ date, stats }) => ({ at: date, value: stats[metric] }))
          return (
            <figure key={metric}>
              <figcaption>{label}</figcaption>
              <Sparkline
                label={label}
                height={48}
                points={points}
                max={Math.max(1, ...points.map((point) => point.value))}
                format={(value) => value.toLocaleString()}
                formatWhen={(at) => `on ${date.format(new Date(at))} UTC`}
              />
            </figure>
          )
        })}
      </div>
      <details className={styles.breakdown}>
        <summary>Daily breakdown</summary>
        <StatsTable
          label="Daily breakdown"
          column="Date (UTC)"
          rows={daily.map(({ date: day, stats }) => ({ id: day, name: date.format(new Date(day)), stats }))}
        />
        <p className={shared.note}>Success rate counts successful and failed jobs. It excludes cancelled, skipped and unfinished jobs.</p>
      </details>
    </Section>
  )
}

function JobStatus({ job }: { job: Job }) {
  if (job.status === "queued") return <Status tone="pending" label="Queued" />
  if (job.status === "in_progress") return <Status tone="progress" label="Running" />
  switch (job.conclusion) {
    case "success": return <Status tone="success" label="Succeeded" />
    case "failure": return <Status tone="danger" label="Failed" />
    case "timed_out": return <Status tone="danger" label="Timed out" />
    case "action_required": return <Status tone="warning" label="Action required" />
    case "startup_failure": return <Status tone="danger" label="Startup failed" />
    case "stale": return <Status tone="danger" label="Stale" />
    default: {
      const outcome = job.conclusion?.replaceAll("_", " ") || "completed"
      return <Status tone="idle" label={outcome.charAt(0).toUpperCase() + outcome.slice(1)} />
    }
  }
}

function RecentJobs({ jobs }: { jobs: Job[] }) {
  const [{ query }, setFilter] = useFilters({ query: "" })
  return (
    <Section
      id="recent-jobs"
      className={styles.jobs}
      title="Recent jobs"
      description={`Latest ${jobs.length}`}
      actions={
        <SearchInput
          className={styles.search}
          aria-label="Filter recent jobs"
          placeholder="Job, repository or label"
          value={query}
          onValueChange={(value: string) => setFilter("query", value)}
        />
      }
    >
      <DataTable
        label="Recent jobs"
        dense
        rows={jobs}
        filters={{ name: query.trim().toLowerCase() }}
        rowKey={(job) => `${job.github_host}/${job.repository_id}/${job.job_id}`}
        empty="No recent jobs match this filter."
        columns={[
          {
            key: "name",
            header: "Job",
            filter: (job, query) => [job.name, repositoryName(job), job.label].some((text) => text.toLowerCase().includes(query)),
            cell: (job) => (
              <StackedCell
                primary={job.url ? <a className="link" href={job.url} target="_blank" rel="noreferrer">{job.name}</a> : job.name}
                secondary={`${repositoryName(job)} · ${job.label}`}
                mono
              />
            ),
          },
          { key: "status", header: "Status", cell: (job) => <JobStatus job={job} /> },
          { key: "queue", header: "Queue time", align: "end", hideOnNarrow: true, cell: (job) => duration(job.queue_seconds) },
          { key: "duration", header: "Run time", align: "end", hideOnNarrow: true, cell: (job) => duration(job.duration_seconds) },
          {
            key: "date",
            header: "Queued",
            align: "end",
            hideOnNarrow: true,
            muted: true,
            cell: (job) => <time dateTime={job.queued_at} title={formatDateTime(job.queued_at)}>{formatRelative(job.queued_at)}</time>,
          },
        ]}
      />
    </Section>
  )
}

function StatsTable({ label, column, rows }: {
  label: string
  column: "Date (UTC)" | "Repository"
  rows: { id: string; name: string; stats: GithubRunnerAnalytics["summary"] }[]
}) {
  return (
    <DataTable
      label={label}
      rows={rows}
      dense
      rowKey={(row) => row.id}
      columns={[
        { key: "name", header: column, mono: column === "Repository", cell: (row) => row.name },
        { key: "jobs", header: "Jobs", align: "end", cell: (row) => row.stats.total, sortValue: (row) => row.stats.total },
        { key: "failed", header: "Failed", align: "end", hideOnNarrow: true, cell: (row) => row.stats.failed, sortValue: (row) => row.stats.failed },
        { key: "success", header: "Success rate", align: "end", cell: (row) => successRate(row.stats.success_rate), sortValue: (row) => row.stats.success_rate ?? -1 },
        { key: "queue", header: "Average queue time", align: "end", hideOnNarrow: true, cell: (row) => duration(row.stats.avg_queue_seconds), sortValue: (row) => row.stats.avg_queue_seconds ?? -1 },
        { key: "time", header: "Average run time", align: "end", hideOnNarrow: true, cell: (row) => duration(row.stats.avg_duration_seconds), sortValue: (row) => row.stats.avg_duration_seconds ?? -1 },
      ]}
    />
  )
}
