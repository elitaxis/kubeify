import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import type { AttentionEntry } from "@/components/shell/attention"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, StatusDot, type Tone } from "@/components/ui/status"
import { backupRoutes, backupStatus, type Backup } from "@/features/backups/model"
import { projectStatus } from "@/features/projects/projects-screen"
import { serverLink, ServersTable } from "@/features/servers/servers-table"
import { LoadError } from "@/features/shared/load-error"
import type { Project, Server } from "@/lib/api/types"
import { formatRelative, plural } from "@/lib/format"
import { linkTo, type AppLink } from "@/lib/links"
import { hasApps, NextStep } from "./next-step"
import styles from "./overview.module.css"

// One recent deploy, as the project feeds say it ("tomasz deployed api (#12) in production").
export interface OverviewDeploy {
  id: string
  tone?: Tone
  // The sentence, with its links.
  text: ReactNode
  project: string
  at: string
}

// A list that never loaded: its section says so instead of looking empty.
export interface LoadFailure {
  error: unknown
  onRetry: () => void
}

export interface OverviewViewProps {
  attention: readonly AttentionEntry[]
  attentionLoading?: boolean
  // What couldn't be loaded; its list is then undefined (attention: empty).
  failures?: { attention?: LoadFailure; projects?: LoadFailure; servers?: LoadFailure; backups?: LoadFailure }
  // undefined while loading.
  projects: readonly Project[] | undefined
  deploys: readonly OverviewDeploy[] | undefined
  // null: the person can't see the server pool (it isn't shown).
  servers: readonly Server[] | null | undefined
  backups: readonly Backup[] | undefined
  // The running Kubeify version; `instanceUpdates` when the person can see updates of the instance.
  version?: string
  instanceUpdates?: boolean
  now: number
  // What the person may do about an empty overview; left out without the permission.
  nextStepReady?: boolean
  needsServer?: boolean
  onNewProject?: () => void
  addServerLink?: AppLink
  canAddApps?: boolean
}

const PROJECT_ROWS = 8
const LIST_ROWS = 6

function Figure({ value, label, tone, link }: { value: string; label: string; tone?: Tone; link?: AppLink }) {
  const body = (
    <>
      <span className={styles.figureValue}>
        {tone ? <StatusDot tone={tone} className={styles.figureDot} /> : null}
        {value}
      </span>
      <span className={styles.figureLabel}>{label}</span>
    </>
  )
  return link ? (
    <Link {...link} className={styles.figure}>
      {body}
    </Link>
  ) : (
    <div className={styles.figure}>{body}</div>
  )
}

function totals(projects: readonly Project[]) {
  let resources = 0
  let running = 0
  let failing = 0
  let degraded = 0
  let deploying = 0
  for (const project of projects) {
    const s = project.summary
    if (!s) continue
    resources += s.resources
    running += s.running
    failing += s.failed
    degraded += s.degraded
    deploying += s.deploying
  }
  return { resources, running, failing, degraded, deploying }
}

const projectColumns: Column<Project>[] = [
  { key: "name", header: "Project", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.summary ? plural(row.summary.resources, "resource") : undefined} /> },
  {
    key: "status",
    header: "Status",
    cell: (row) => {
      const status = projectStatus(row.summary)
      return status ? <Status tone={status.tone} label={status.label} /> : "—"
    },
  },
  { key: "deployed", header: "Last deploy", cell: (row) => formatRelative(row.summary?.last_deployed_at), muted: true, align: "end", hideOnNarrow: true },
]

// Worst first, then the most recently deployed.
function byAttention(a: Project, b: Project): number {
  const rank = (project: Project) => projectStatus(project.summary)?.rank ?? 0
  return rank(b) - rank(a) || (b.summary?.last_deployed_at ?? "").localeCompare(a.summary?.last_deployed_at ?? "") || a.name.localeCompare(b.name)
}

export function AttentionList({ entries, now, loading = false }: { entries: readonly AttentionEntry[]; now: number; loading?: boolean }) {
  if (loading) return <SkeletonLines lines={3} label="Loading what needs attention…" />
  if (entries.length === 0) return <Status tone="success" label="Nothing needs attention." />
  return (
    <ul className={styles.list} data-attention-list="">
      {entries.map((entry) => (
        <li key={entry.id}>
          <Link {...entry.link} className={styles.row} data-tone={entry.tone}>
            <StatusDot tone={entry.tone} className={styles.rowDot} />
            <span className={styles.rowText}>
              <span className={styles.rowTitle}>{entry.title}</span>
              {entry.detail ? <span className={styles.rowDetail}>{entry.detail}</span> : null}
            </span>
            <span className="visually-hidden">{entry.tone === "danger" ? "(problem)" : "(warning)"}</span>
            {entry.at && now ? <span className={styles.rowTime}>{formatRelative(entry.at, now)}</span> : null}
          </Link>
        </li>
      ))}
    </ul>
  )
}

function Line({ tone, children, link, time }: { tone: Tone; children: ReactNode; link?: AppLink; time?: string }) {
  const body = (
    <>
      <StatusDot tone={tone} className={styles.rowDot} />
      <span className={styles.rowText}>{children}</span>
      {time ? <span className={styles.rowTime}>{time}</span> : null}
    </>
  )
  return <li>{link ? <Link {...link} className={styles.row}>{body}</Link> : <div className={styles.row}>{body}</div>}</li>
}

// The org at a glance: counts, what needs attention, then each area with a link to its page. Everything links. Until
// there's an app, the next step leads and the areas that can't hold anything yet are left out.
export function OverviewView({
  attention,
  attentionLoading = false,
  failures = {},
  projects,
  deploys,
  servers,
  backups,
  version,
  instanceUpdates = false,
  now,
  nextStepReady = true,
  needsServer,
  onNewProject,
  addServerLink,
  canAddApps,
}: OverviewViewProps) {
  const sum = projects ? totals(projects) : null
  const online = servers ? servers.filter((server) => server.status === "online").length : 0
  const problems = attention.filter((entry) => entry.tone === "danger").length
  // Unknown (loading, or it couldn't be loaded) counts as started: only a known empty org drops its areas.
  const started = projects === undefined || hasApps(projects)
  const attentionKnown = !attentionLoading && !failures.attention
  const ofKind = (...kinds: string[]) => attention.filter((entry) => kinds.includes(entry.kind ?? ""))
  const release = ofKind("kubeify_update")[0]
  const hostUpdates = ofKind("security_updates", "reboot_required", "host_update_failed", "auto_security_update_failed")
  const certificates = ofKind("certificate_expired", "certificate_failed", "certificate_expiring", "certificate_renewal_failing")
  const backupProblems = attention.filter((entry) => entry.section === "/backups")
  const failedDeploys = ofKind("resource_failed", "deploy_failed").length
  const showProjects = projects === undefined || projects.length > 0
  const showDeploys = !failures.projects && (started || Boolean(deploys?.length) || failedDeploys > 0)
  const showBackups = started || Boolean(backups?.length || failures.backups)
  // With no servers the next step says so, unless it can’t be worked out.
  const showServers = servers !== null && (servers === undefined || servers.length > 0 || Boolean(failures.projects))
  const upToDate = attentionKnown && instanceUpdates
  const showHostsFine = attentionKnown && hostUpdates.length === 0 && Boolean(servers?.length)
  const showCertificatesFine = attentionKnown && certificates.length === 0 && started
  const showMaintenance = Boolean(version && (started || release)) || hostUpdates.length > 0 || certificates.length > 0 || showHostsFine || showCertificatesFine

  return (
    <div className={styles.page}>
      <NextStep projects={nextStepReady ? projects : undefined} servers={servers} needsServer={needsServer} onNewProject={onNewProject} addServerLink={addServerLink} canAddApps={canAddApps} />

      {started ? (
        <div className={styles.figures} role="group" aria-label="At a glance">
          <Figure value={sum ? String(projects?.length ?? 0) : "—"} label={sum ? `${projects?.length === 1 ? "project" : "projects"}, ${plural(sum.resources, "resource")}` : "projects"} link={linkTo({ to: "/projects" })} />
          <Figure value={sum ? String(sum.running) : "—"} label="running" tone={sum && sum.running > 0 ? "success" : undefined} link={linkTo({ to: "/projects" })} />
          <Figure
            value={sum ? String(sum.failing + sum.degraded) : "—"}
            label={sum && sum.deploying ? `not working, ${sum.deploying} deploying` : "not working"}
            tone={sum ? (sum.failing ? "danger" : sum.degraded ? "warning" : undefined) : undefined}
            link={linkTo({ to: "/projects" })}
          />
          {servers !== null ? (
            <Figure value={servers ? `${online}/${servers.length}` : "—"} label="servers online" tone={servers && servers.length > online ? "danger" : undefined} link={linkTo({ to: "/servers" })} />
          ) : null}
          <Figure value={attentionKnown ? String(attention.length) : "—"} label={`${attention.length === 1 ? "needs" : "need"} attention${problems ? `, ${problems} failing` : ""}`} tone={problems ? "danger" : attention.length ? "warning" : undefined} />
        </div>
      ) : null}

      <div className={styles.columns}>
        <Section id="attention" title="Needs attention">
          {failures.attention ? <LoadError {...failures.attention} what="what needs attention" /> : <AttentionList entries={attention} now={now} loading={attentionLoading} />}
        </Section>

        {showProjects ? (
          <Section
            id="projects"
            title="Projects"
            actions={
              <Link to="/projects" className="link muted">
                All projects
              </Link>
            }
          >
            {failures.projects ? (
              <LoadError {...failures.projects} what="projects" />
            ) : (
              <DataTable
                label="Projects"
                columns={projectColumns}
                rows={[...(projects ?? [])].sort(byAttention).slice(0, PROJECT_ROWS)}
                rowKey={(row) => row.id}
                rowLink={(row) => linkTo({ to: "/projects/$projectId", params: { projectId: row.id } })}
                loading={projects === undefined}
                empty="Projects will appear here once one is created."
                dense
              />
            )}
          </Section>
        ) : null}
      </div>

      {showDeploys || showBackups ? (
        <div className={styles.columns}>
          {showDeploys ? (
            <Section id="deploys" title="Recent deploys" description={failedDeploys ? `${failedDeploys} failing` : undefined}>
              {deploys === undefined ? (
                <SkeletonLines lines={4} label="Loading deploys…" />
              ) : deploys.length === 0 ? (
                <p className={styles.quiet}>Deploys will appear here after the first one.</p>
              ) : (
                <ul className={styles.list} aria-label="Recent deploys">
                  {deploys.slice(0, LIST_ROWS).map((deploy) => (
                    <li key={deploy.id}>
                      <div className={styles.row}>
                        <StatusDot tone={deploy.tone ?? "idle"} className={styles.rowDot} />
                        <span className={styles.rowText}>
                          <span className={styles.rowTitle}>{deploy.text}</span>
                          <span className={styles.rowDetail} translate="no">
                            {deploy.project}
                          </span>
                        </span>
                        {now ? <span className={styles.rowTime}>{formatRelative(deploy.at, now)}</span> : null}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          ) : null}

          {showBackups ? (
            <Section
              id="backups"
              title="Backups"
              description={backupProblems.length ? `${backupProblems.length} ${backupProblems.length === 1 ? "needs" : "need"} attention` : undefined}
              actions={
                <Link {...backupRoutes.overview} className="link muted">
                  All backups
                </Link>
              }
            >
              {failures.backups ? (
                <LoadError {...failures.backups} what="backups" />
              ) : backups === undefined ? (
                <SkeletonLines lines={4} label="Loading backups…" />
              ) : backups.length === 0 ? (
                <p className={styles.quiet}>Backups will appear here once a backup has run.</p>
              ) : (
                <ul className={styles.list} aria-label="Backups">
                  {backups.slice(0, LIST_ROWS).map((backup) => {
                    const status = backupStatus(backup)
                    return (
                      <Line key={backup.id} tone={status.tone} link={backupRoutes.backup(backup.id)} time={now ? formatRelative(backup.finished_at ?? backup.created_at, now) : undefined}>
                        <span className={styles.rowTitle}>
                          <span translate="no">{backup.resource_name}</span>
                        </span>
                        <span className={styles.rowDetail}>{status.label}</span>
                      </Line>
                    )
                  })}
                </ul>
              )}
            </Section>
          ) : null}
        </div>
      ) : null}

      {showServers ? (
        <Section
          id="servers"
          title="Servers"
          actions={
            <Link to="/servers" className="link muted">
              All servers
            </Link>
          }
        >
          {failures.servers ? (
            <LoadError {...failures.servers} what="servers" />
          ) : (
            <ServersTable servers={servers ?? []} loading={servers === undefined} now={now} empty="Servers will appear here once one is added." linkFor={serverLink} />
          )}
        </Section>
      ) : null}

      {showMaintenance ? (
        <Section id="maintenance" title="Updates and HTTPS certificates">
          <ul className={styles.list} aria-label="Updates and HTTPS certificates">
            {version ? (
              <Line tone={release ? "warning" : attentionKnown ? "success" : "idle"} link={instanceUpdates ? linkTo({ to: "/settings/instance/updates" }) : undefined}>
                <span className={styles.rowTitle}>
                  <span translate="no">Kubeify {version}</span>
                </span>
                {release || upToDate ? <span className={styles.rowDetail}>{release ? release.title : "Up to date"}</span> : null}
              </Line>
            ) : null}
            {showHostsFine ? (
              <Line tone="success" link={linkTo({ to: "/servers" })}>
                <span className={styles.rowTitle}>No security updates waiting or restarts needed</span>
              </Line>
            ) : null}
            {hostUpdates.map((entry) => (
              <Line key={entry.id} tone={entry.tone} link={entry.link}>
                <span className={styles.rowTitle}>{entry.title}</span>
                {entry.detail ? <span className={styles.rowDetail}>{entry.detail}</span> : null}
              </Line>
            ))}
            {showCertificatesFine ? (
              <Line tone="success" link={linkTo({ to: "/settings/certificates" })}>
                <span className={styles.rowTitle}>No HTTPS certificates expiring or failing</span>
              </Line>
            ) : null}
            {certificates.map((entry) => (
              <Line key={entry.id} tone={entry.tone} link={entry.link} time={entry.at && now ? formatRelative(entry.at, now) : undefined}>
                <span className={styles.rowTitle}>{entry.title}</span>
                {entry.detail ? <span className={styles.rowDetail}>{entry.detail}</span> : null}
              </Line>
            ))}
          </ul>
        </Section>
      ) : null}
    </div>
  )
}
