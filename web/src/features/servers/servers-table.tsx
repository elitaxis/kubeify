import { createContext, use, useMemo } from "react"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { UsageMeter } from "@/components/ui/meter"
import { Status } from "@/components/ui/status"
import type { Server } from "@/lib/api/types"
import { formatRelative } from "@/lib/format"
import { linkTo, type AppLink } from "@/lib/links"
import { bytes, DISK_WARN, diskRatio, dockerVersion, isBuildServer, MEMORY_WARN, memoryRatio, osShort, serverStatus } from "./model"
import { ago, LabelTags } from "./parts"
import styles from "./servers.module.css"

// What the server is for, when it isn't just running apps: the first words under its name.
function role(server: Server): string | null {
  if (isBuildServer(server)) return "Build server"
  if (server.is_control_plane) return "Main Kubeify server"
  return null
}

function size(server: Server): string | null {
  const facts = server.facts
  if (!facts) return null
  return `${facts.cpu_cores} cores · ${bytes(facts.memory_total_bytes, 0)}`
}

const none = <span className={styles.faint}>—</span>

// The clock the time-dependent cells read: the columns stay the same while it ticks.
const NowContext = createContext(0)

function StatusCell({ server }: { server: Server }) {
  const state = serverStatus(server, use(NowContext))
  return <Status tone={state.tone} label={state.label} detail={state.detail} />
}

function LastSeenCell({ server }: { server: Server }) {
  const now = use(NowContext)
  if (server.status === "online") return "Now"
  return server.last_seen_at ? ago(now - new Date(server.last_seen_at).getTime()).replace(/^./, (c) => c.toUpperCase()) : "Never"
}

function RemovedCell({ server }: { server: Server }) {
  return formatRelative(server.removed_at, use(NowContext))
}

function meter(label: string, ratio: number | undefined, warnAt?: number) {
  return ratio === undefined ? none : <UsageMeter label={label} value={Math.round(ratio * 100)} max={100} variant="compact" warnAt={warnAt} dangerAt={warnAt ? 0.95 : undefined} />
}

export interface ServersTableProps {
  servers: readonly Server[]
  query?: string
  loading?: boolean
  now: number
  empty?: string
  // Removed servers: when they were removed instead of usage.
  removed?: boolean
  linkFor?: (server: Server) => AppLink
}

// A server's pages, by the name of their tab. Any other name is its overview.
const TAB_PAGES = {
  workloads: "/servers/$serverId/workloads",
  updates: "/servers/$serverId/updates",
  terminal: "/servers/$serverId/terminal",
  settings: "/servers/$serverId/settings",
} as const

export function serverLink(server: Pick<Server, "id">, tab?: string): AppLink {
  const to = tab && Object.hasOwn(TAB_PAGES, tab) ? TAB_PAGES[tab as keyof typeof TAB_PAGES] : "/servers/$serverId"
  return linkTo({ to, params: { serverId: server.id } })
}

export function ServersTable({ servers, query = "", loading, now, empty, removed = false, linkFor = serverLink }: ServersTableProps) {
  const filters = useMemo(() => ({ name: query.trim().toLowerCase() }), [query])
  const columns = useMemo<Column<Server>[]>(() => {
    const name: Column<Server> = {
      key: "name",
      header: "Name",
      cell: (row) => (
        <StackedCell
          primary={<span translate="no">{row.name}</span>}
          secondary={[role(row), osShort(row), size(row)].filter(Boolean).join(" · ")}
          hideSecondaryOnNarrow
        />
      ),
      sortValue: (row) => row.name,
      filter: (row, query) =>
        [row.name, row.hostname, row.os_id, ...Object.entries(row.labels).map(([key, value]) => `${key}=${value}`)].join(" ").toLowerCase().includes(query),
    }
    const status: Column<Server> = {
      key: "status",
      header: "Status",
      cell: (row) => <StatusCell server={row} />,
      sortValue: (row) => `${serverStatus(row).rank}-${row.name}`,
    }
    const labels: Column<Server> = {
      key: "labels",
      header: "Labels",
      cell: (row) => <LabelTags labels={row.labels} empty={none} />,
      hideOnNarrow: true,
    }
    if (removed) {
      return [
        name,
        status,
        labels,
        { key: "removed", header: "Removed", cell: (row) => <RemovedCell server={row} />, sortValue: (row) => row.removed_at ?? "", align: "end", muted: true },
      ]
    }
    return [
      name,
      status,
      labels,
      { key: "cpu", header: "CPU", cell: (row) => meter(`CPU on ${row.name}`, row.metrics ? row.metrics.cpu_percent / 100 : undefined), sortValue: (row) => row.metrics?.cpu_percent ?? -1, hideOnNarrow: true },
      { key: "memory", header: "Memory", cell: (row) => meter(`Memory on ${row.name}`, row.metrics ? memoryRatio(row.metrics) : undefined, MEMORY_WARN), sortValue: (row) => (row.metrics ? memoryRatio(row.metrics) : -1), hideOnNarrow: true },
      { key: "disk", header: "Disk", cell: (row) => meter(`Disk on ${row.name}`, row.metrics ? diskRatio(row.metrics) : undefined, DISK_WARN), sortValue: (row) => (row.metrics ? diskRatio(row.metrics) : -1), hideOnNarrow: true },
      { key: "docker", header: "Docker", cell: (row) => dockerVersion(row) ?? none, mono: true, muted: true, hideOnNarrow: true },
      {
        key: "seen",
        header: "Last seen",
        cell: (row) => <LastSeenCell server={row} />,
        sortValue: (row) => row.last_seen_at ?? "",
        align: "end",
        muted: true,
        hideOnNarrow: true,
      },
    ]
  }, [removed])

  return (
    <NowContext value={now}>
      <DataTable
        label={removed ? "Removed servers" : "Servers"}
        columns={columns}
        rows={servers}
        filters={filters}
        rowKey={(row) => row.id}
        loading={loading}
        rowLink={linkFor}
        defaultSort={{ key: removed ? "removed" : "status", direction: removed ? "descending" : "ascending" }}
        empty={empty}
      />
    </NowContext>
  )
}
