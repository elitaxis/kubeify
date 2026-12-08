"use client"

import type { Route } from "next"
import { createContext, use, useMemo } from "react"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { UsageMeter } from "@/components/ui/meter"
import { Status } from "@/components/ui/status"
import type { Server } from "@/lib/api/types"
import { formatRelative } from "@/lib/format"
import { bytes, DISK_WARN, diskRatio, dockerVersion, isBuildServer, MEMORY_WARN, memoryRatio, osShort, serverStatus } from "./model"
import { ago, LabelTags } from "./parts"
import styles from "./servers.module.css"

function size(server: Server): string | null {
  const facts = server.facts
  if (!facts) return null
  return `${facts.cpu_cores} vCPU · ${bytes(facts.memory_total_bytes, 0)}`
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
  loading?: boolean
  now: number
  empty?: string
  // Removed servers: when they were removed instead of usage.
  removed?: boolean
  hrefFor?: (server: Server) => Route
}

export function serverHref(server: Server): Route {
  return `/servers/${server.id}` as Route
}

export function ServersTable({ servers, loading, now, empty, removed = false, hrefFor = serverHref }: ServersTableProps) {
  const columns = useMemo<Column<Server>[]>(() => {
    const name: Column<Server> = {
      key: "name",
      header: "Name",
      cell: (row) => (
        <StackedCell
          primary={<span translate="no">{row.name}</span>}
          secondary={[osShort(row), size(row)].filter(Boolean).join(" · ")}
          hideSecondaryOnNarrow
        />
      ),
      sortValue: (row) => row.name,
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
      cell: (row) => <LabelTags labels={row.labels} empty={row.is_control_plane ? null : none} />,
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
      {
        ...labels,
        cell: (row) => (
          <span className={styles.tags}>
            {row.is_control_plane ? <span className={styles.role}>Control plane</span> : null}
            {isBuildServer(row) ? <span className={styles.role}>Build server</span> : null}
            <LabelTags labels={row.labels} empty={row.is_control_plane || isBuildServer(row) ? null : none} />
          </span>
        ),
      },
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
        rowKey={(row) => row.id}
        loading={loading}
        rowHref={hrefFor}
        defaultSort={{ key: removed ? "removed" : "status", direction: removed ? "descending" : "ascending" }}
        empty={empty}
      />
    </NowContext>
  )
}
