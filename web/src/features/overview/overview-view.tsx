import { ChevronRight } from "lucide-react"
import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { PageHeader } from "@/components/ui/page-header"
import { Link } from "@/components/ui/link"
import type { AttentionEntry } from "@/components/shell/attention"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, StatusDot, type Tone } from "@/components/ui/status"
import { backupRoutes, backupStatus, type Backup } from "@/features/backups/model"
import { projectStatus } from "@/features/projects/projects-screen"
import { isBuildServer, memoryRatio, serverStatus } from "@/features/servers/model"
import { serverLink } from "@/features/servers/servers-table"
import { LoadError } from "@/features/shared/load-error"
import type { Project, Server } from "@/lib/api/types"
import { formatRelative, plural, timeAttrs } from "@/lib/format"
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
  projectLink?: AppLink
  detail?: ReactNode
  at: string
}

// A list that never loaded: its section says so instead of looking empty.
export interface LoadFailure {
  error: unknown
  onRetry: () => void
}

export interface OverviewViewProps {
  topbarEnd?: ReactNode
  attention: readonly AttentionEntry[]
  attentionLoading?: boolean
  failures?: Partial<Record<"attention" | "projects" | "deploys" | "servers" | "clusters" | "backups" | "version", LoadFailure>>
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

const PROJECT_ROWS = 6
const SERVER_ROWS = 5
const DEPLOY_ROWS = 4
const BACKUP_ROWS = 3
const ATTENTION_COLLAPSED = 5

function totals(projects: readonly Project[]) {
  let resources = 0
  let running = 0
  let deploying = 0
  for (const project of projects) {
    const s = project.summary
    if (!s) continue
    resources += s.resources
    running += s.running
    deploying += s.deploying
  }
  return { resources, running, deploying }
}

function summaryStatus(problems: number, warnings: number, attentionKnown: boolean, sum: ReturnType<typeof totals> | null) {
  if (problems) return <Status tone="danger" label={plural(problems, "problem")} detail={warnings ? plural(warnings, "warning") : undefined} />
  if (warnings) return <Status tone="warning" label={plural(warnings, "warning")} />
  if (sum?.deploying) return <Status tone="progress" label="Deploying" detail={sum.resources ? `${sum.running} of ${sum.resources} running` : undefined} />
  if (sum?.resources) {
    if (sum.running === sum.resources) return <Status tone="success" label={`All ${plural(sum.resources, "resource")} running`} />
    return <Status tone="idle" label={`${sum.running} of ${sum.resources} running`} />
  }
  return attentionKnown ? <Status tone="success" label="No active alerts" /> : null
}

function projectColumns(now: number): Column<Project>[] {
  return [
    {
      key: "name",
      header: "Project",
      cell: (row) => (
        <span className={styles.projectCell}>
          <span className={styles.projectName} translate="no">{row.name}</span>
          {row.summary ? <span className={styles.projectCount}>{plural(row.summary.resources, "resource")}</span> : null}
        </span>
      ),
    },
    {
      key: "status",
      header: "Status",
      cell: (row) => {
        const status = projectStatus(row.summary)
        return status ? <Status className={styles.tableStatus} tone={status.tone} label={status.label} /> : "—"
      },
    },
    {
      key: "deployed",
      header: "Last deploy",
      cell: (row) => {
        const at = row.summary?.last_deployed_at
        return at && now ? <time {...timeAttrs(at)}>{formatRelative(at, now)}</time> : "—"
      },
      muted: true,
      align: "end",
      hideOnNarrow: true,
    },
  ]
}

// Worst first, then the most recently deployed.
function byAttention(a: Project, b: Project): number {
  const rank = (project: Project) => projectStatus(project.summary)?.rank ?? 0
  return rank(b) - rank(a) || (b.summary?.last_deployed_at ?? "").localeCompare(a.summary?.last_deployed_at ?? "") || a.name.localeCompare(b.name)
}

function serverMeta(server: Server) {
  const { metrics } = server
  if (server.status === "online" && metrics) {
    return `CPU\u00a0${Math.round(metrics.cpu_percent)}% · Mem\u00a0${Math.round(memoryRatio(metrics) * 100)}%`
  }
  if (isBuildServer(server)) return "Build server"
  if (server.is_control_plane) return "Main Kubeify server"
  return null
}

function serverColumns(now: number): Column<Server>[] {
  return [
    { key: "name", header: "Server", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={serverMeta(row)} /> },
    {
      key: "status",
      header: "Status",
      cell: (row) => {
        const state = serverStatus(row, now)
        return <Status className={styles.tableStatus} tone={state.tone} label={state.label} detail={state.detail} />
      },
    },
  ]
}

function RowTime({ at, now }: { at: string; now: number }) {
  return now ? <time className={styles.rowTime} {...timeAttrs(at)}>{formatRelative(at, now)}</time> : null
}

function RowEnd({ time }: { time?: ReactNode }) {
  return (
    <span className={styles.rowEnd}>
      {time}
      <ChevronRight aria-hidden="true" className={styles.chevron} />
    </span>
  )
}

function AttentionRows({ entries, now, onSelect }: { entries: readonly AttentionEntry[]; now: number; onSelect?: () => void }) {
  return entries.map((entry) => (
    <li key={entry.id}>
      <Link {...entry.link} className={onSelect ? styles.drawerRow : styles.triageRow} data-tone={entry.tone} onClick={onSelect}>
        <StatusDot tone={entry.tone} className={styles.rowDot} />
        <span className={onSelect ? styles.asideText : styles.rowText}>
          <span className={styles.rowTitle}>
            {entry.title}
            <span className="visually-hidden">{entry.tone === "danger" ? " (problem)" : " (warning)"}</span>
          </span>
          {entry.detail ? <span className={styles.rowDetail}>{entry.detail}</span> : null}
        </span>
        <RowEnd time={entry.at ? <RowTime at={entry.at} now={now} /> : null} />
      </Link>
    </li>
  ))
}

export function AttentionList({ entries, now, loading = false, limit }: {
  entries: readonly AttentionEntry[]
  now: number
  loading?: boolean
  limit?: number
}) {
  if (loading) return <SkeletonLines lines={3} label="Loading what needs attention…" />
  if (entries.length === 0) return <Status tone="success" label="Nothing needs attention." />

  return (
    <div className={styles.triageBox}>
      <ul className={styles.triage} data-attention-list="">
        <AttentionRows entries={limit ? entries.slice(0, limit) : entries} now={now} />
      </ul>
    </div>
  )
}

function AttentionDrawer({ attention, now, breakdown, allAlertsOpen, setAllAlertsOpen }: {
  attention: readonly AttentionEntry[]
  now: number
  breakdown?: string
  allAlertsOpen: boolean
  setAllAlertsOpen: (open: boolean) => void
}) {
  const problemEntries = attention.filter((entry) => entry.tone === "danger")
  const warningEntries = attention.filter((entry) => entry.tone !== "danger")
  const list = (entries: readonly AttentionEntry[]) => (
    <ul className={styles.drawerList}>
      <AttentionRows entries={entries} now={now} onSelect={() => setAllAlertsOpen(false)} />
    </ul>
  )

  return (
    <SidePanel open={allAlertsOpen && attention.length > 0} onOpenChange={setAllAlertsOpen} title="Needs attention" description={breakdown}>
      {problemEntries.length > 0 && warningEntries.length > 0 ? (
        <>
          <Section level={3} id="attention-drawer-problems" title="Problems" description={String(problemEntries.length)}>
            {list(problemEntries)}
          </Section>
          <Section level={3} id="attention-drawer-warnings" title="Warnings" description={String(warningEntries.length)}>
            {list(warningEntries)}
          </Section>
        </>
      ) : list(attention)}
    </SidePanel>
  )
}

function Line({ tone, title, detail, link, time }: { tone: Tone; title: ReactNode; detail?: string; link?: AppLink; time?: ReactNode }) {
  const body = (
    <>
      <StatusDot tone={tone} className={styles.rowDot} />
      <span className={styles.asideText}>
        <span className={styles.rowTitle}>{title}</span>
        {detail ? <span className={styles.rowDetail}>{detail}</span> : null}
      </span>
      {link ? <RowEnd time={time} /> : time ?? null}
    </>
  )
  return <li>{link ? <Link {...link} className={styles.listRow}>{body}</Link> : <div className={styles.listRow}>{body}</div>}</li>
}

function RecentDeploys({ deploys, failure, now }: { deploys: readonly OverviewDeploy[] | undefined; failure?: LoadFailure; now: number }) {
  if (!deploys && !failure) return <SkeletonLines lines={4} label="Loading deploys…" />
  return (
    <>
      {failure ? <LoadError {...failure} what="recent deploys" /> : null}
      {deploys?.length ? (
        <ul className={styles.list} aria-label="Recent deploys">
          {deploys.slice(0, DEPLOY_ROWS).map((deploy) => (
            <li key={deploy.id} className={styles.deployRow}>
              <StatusDot tone={deploy.tone ?? "idle"} className={styles.rowDot} />
              <span className={styles.deployText}>
                <span className={styles.deployTitle}>{deploy.text}</span>
                <span className={styles.deployMeta}>
                  {deploy.projectLink ? (
                    <Link {...deploy.projectLink} className={styles.metaLink} translate="no">{deploy.project}</Link>
                  ) : (
                    <span translate="no">{deploy.project}</span>
                  )}
                  {deploy.detail ? <> · <span data-tone={deploy.tone}>{deploy.detail}</span></> : null}
                </span>
              </span>
              <RowTime at={deploy.at} now={now} />
            </li>
          ))}
        </ul>
      ) : !failure ? (
        <p className={styles.quiet}>Deploys will appear here after the first one.</p>
      ) : null}
    </>
  )
}

export function OverviewView({
  topbarEnd,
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
  const [allAlertsOpen, setAllAlertsOpen] = useState(false)
  const sum = projects ? totals(projects) : null
  const online = servers ? servers.filter((server) => server.status === "online").length : 0
  const problems = attention.filter((entry) => entry.tone === "danger").length
  const warnings = attention.length - problems
  // Only a known empty organization switches to setup.
  const started = projects === undefined || hasApps(projects)
  const attentionKnown = !attentionLoading && !failures.attention
  const attentionLimit = Math.max(ATTENTION_COLLAPSED, problems)
  const hasMoreAttention = attentionKnown && attention.length > attentionLimit
  const breakdown = attentionKnown && attention.length ? [problems && plural(problems, "problem"), warnings && plural(warnings, "warning")].filter(Boolean).join(", ") : undefined
  const ofKind = (...kinds: string[]) => attention.filter((entry) => kinds.includes(entry.kind ?? ""))
  const release = ofKind("kubeify_update")[0]
  const hostUpdates = ofKind("security_updates", "reboot_required", "host_update_failed", "auto_security_update_failed")
  const certificates = ofKind("certificate_expired", "certificate_failed", "certificate_expiring", "certificate_renewal_failing")
  const backupProblems = attention.filter((entry) => entry.section === "/backups")
  const failedDeploys = ofKind("resource_failed", "deploy_failed").length
  const showProjects = projects === undefined || projects.length > 0
  const showBackups = started || Boolean(backups?.length || failures.backups)
  const showServers = servers !== null && (servers === undefined || servers.length > 0 || Boolean(failures.projects))
  const upToDate = attentionKnown && instanceUpdates
  const showHostsFine = attentionKnown && hostUpdates.length === 0 && Boolean(servers?.length)
  const showCertificatesFine = attentionKnown && certificates.length === 0 && started
  const showMaintenance = Boolean(failures.version || (version && (started || release))) || hostUpdates.length > 0 || certificates.length > 0 || showHostsFine || showCertificatesFine

  const attentionSection = (
    <Section
      id="attention"
      title="Needs attention"
      description={breakdown}
      actions={hasMoreAttention ? (
        <button type="button" className={styles.sectionAction} onClick={() => setAllAlertsOpen(true)}>
          View all {attention.length}
        </button>
      ) : undefined}
    >
      {failures.attention ? (
        <LoadError {...failures.attention} what="what needs attention" />
      ) : (
        <AttentionList entries={attention} now={now} loading={attentionLoading} limit={attentionLimit} />
      )}
      {hasMoreAttention || allAlertsOpen ? (
        <AttentionDrawer
          attention={attention}
          now={now}
          breakdown={breakdown}
          allAlertsOpen={allAlertsOpen}
          setAllAlertsOpen={setAllAlertsOpen}
        />
      ) : null}
    </Section>
  )

  const projectSection = showProjects ? (
    <Section
      id="projects"
      title="Projects"
      description={projects?.length ? String(projects.length) : undefined}
      actions={<Link to="/projects" className="link muted">All projects</Link>}
    >
      {failures.projects ? (
        <LoadError {...failures.projects} what="projects" />
      ) : (
        <DataTable
          label="Projects"
          columns={projectColumns(now)}
          rows={[...(projects ?? [])].sort(byAttention).slice(0, PROJECT_ROWS)}
          rowKey={(row) => row.id}
          rowLink={(row) => linkTo({ to: "/projects/$projectId", params: { projectId: row.id } })}
          loading={projects === undefined}
          empty="Projects will appear here once one is created."
          dense
        />
      )}
    </Section>
  ) : null

  const serverSection = showServers ? (
    <Section
      id="servers"
      title="Servers"
      description={servers ? `${online} of ${servers.length} online` : undefined}
      actions={<Link to="/servers" className="link muted">All servers</Link>}
    >
      {failures.servers ? (
        <LoadError {...failures.servers} what="servers" />
      ) : (
        <DataTable
          label="Servers"
          columns={serverColumns(now)}
          rows={[...(servers ?? [])].sort((a, b) => serverStatus(a, now).rank - serverStatus(b, now).rank || a.name.localeCompare(b.name)).slice(0, SERVER_ROWS)}
          rowKey={(row) => row.id}
          rowLink={serverLink}
          loading={servers === undefined}
          empty="Servers will appear here once one is added."
          dense
        />
      )}
    </Section>
  ) : null

  const backupsSection = showBackups ? (
    <Section
      id="backups"
      title="Backups"
      description={backupProblems.length ? `${backupProblems.length} ${backupProblems.length === 1 ? "needs" : "need"} attention` : undefined}
      actions={<Link {...backupRoutes.overview} className="link muted">All backups</Link>}
    >
      {failures.backups ? (
        <LoadError {...failures.backups} what="backups" />
      ) : backups === undefined ? (
        <SkeletonLines lines={4} label="Loading backups…" />
      ) : backups.length === 0 ? (
        <p className={styles.quiet}>Backups will appear here once a backup has run.</p>
      ) : (
        <ul className={styles.list} aria-label="Backups">
          {backups.slice(0, BACKUP_ROWS).map((backup) => {
            const status = backupStatus(backup)
            return (
              <Line
                key={backup.id}
                tone={status.tone}
                link={backupRoutes.backup(backup.id)}
                title={<span translate="no">{backup.resource_name}</span>}
                detail={status.detail ? `${status.label}: ${status.detail}` : status.label}
                time={<RowTime at={backup.finished_at ?? backup.created_at} now={now} />}
              />
            )
          })}
        </ul>
      )}
    </Section>
  ) : null

  const maintenanceSection = showMaintenance ? (
    <Section id="maintenance" title="Updates and HTTPS certificates">
      {failures.version ? <LoadError {...failures.version} what="the Kubeify version" /> : null}
      {version || showHostsFine || hostUpdates.length || showCertificatesFine || certificates.length ? (
        <ul className={styles.list} aria-label="Updates and HTTPS certificates">
          {version ? (
            <Line
              tone={release ? "warning" : attentionKnown ? "success" : "idle"}
              link={instanceUpdates ? linkTo({ to: "/settings/instance/updates" }) : undefined}
              title={<span translate="no">Kubeify {version}</span>}
              detail={release?.title ?? (upToDate ? "Up to date" : undefined)}
            />
          ) : null}
          {showHostsFine ? <Line tone="success" link={linkTo({ to: "/servers" })} title="No security updates waiting or restarts needed" /> : null}
          {hostUpdates.map((entry) => (
            <Line key={entry.id} tone={entry.tone} link={entry.link} title={entry.title} detail={entry.detail} />
          ))}
          {showCertificatesFine ? <Line tone="success" link={linkTo({ to: "/settings/certificates" })} title="No HTTPS certificates expiring or failing" /> : null}
          {certificates.map((entry) => (
            <Line key={entry.id} tone={entry.tone} link={entry.link} title={entry.title} detail={entry.detail} time={entry.at ? <RowTime at={entry.at} now={now} /> : null} />
          ))}
        </ul>
      ) : null}
    </Section>
  ) : null

  if (!started) {
    return (
      <>
        <PageHeader title="Overview" topbarEnd={topbarEnd} />
        <div className={styles.onboarding}>
          {failures.clusters ? <LoadError {...failures.clusters} what="clusters" /> : null}
          <NextStep projects={nextStepReady ? projects : undefined} servers={servers} needsServer={needsServer} onNewProject={onNewProject} addServerLink={addServerLink} canAddApps={canAddApps} />
          {attentionSection}
          {projectSection}
          {serverSection}
          {backupsSection}
          {maintenanceSection}
        </div>
      </>
    )
  }

  return (
    <div className={styles.overview}>
      <PageHeader
        title="Overview"
        topbarEnd={topbarEnd}
        status={attentionKnown
          ? summaryStatus(problems, warnings, true, sum)
          : failures.attention && sum
            ? summaryStatus(0, 0, false, sum)
            : undefined}
        meta={projects || servers?.length ? (
          <>
            {projects && sum ? <Link to="/projects" className="link muted">{plural(projects.length, "project")}, {plural(sum.resources, "resource")}</Link> : null}
            {servers?.length ? <Link to="/servers" className="link muted">{online} of {servers.length} servers online</Link> : null}
          </>
        ) : undefined}
        actions={onNewProject ? <Button variant="primary" onClick={onNewProject}>New project</Button> : undefined}
      />
      <div className={styles.layout}>
        <div>
          {attentionSection}
          {projectSection}
          {!failures.projects ? (
            <Section id="deploys" title="Recent deploys" description={failedDeploys ? `${failedDeploys} failing` : undefined}>
              <RecentDeploys deploys={deploys} failure={failures.deploys} now={now} />
            </Section>
          ) : null}
        </div>
        {showServers || showBackups || showMaintenance ? (
          <div>
            {serverSection}
            {backupsSection}
            {maintenanceSection}
          </div>
        ) : null}
      </div>
    </div>
  )
}
