"use client"

import type { ReactNode } from "react"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Status } from "@/components/ui/status"
import { formatDateTime, formatRelative } from "@/lib/format"
import { backupRoutes, backupStatus, formatMs, formatSize, restoreTestStatus, sourceWords, triggerWord, type Backup } from "./model"
import styles from "./backups.module.css"

export interface BackupsTableProps {
  label: string
  rows: readonly Backup[]
  loading?: boolean
  now?: number
  // The org-wide list names the resource; a resource's own list doesn't need to.
  showResource?: boolean
  policyName?: (id: string | null | undefined) => string | undefined
  empty?: ReactNode
  footer?: ReactNode
}

// Backups newest first; a row opens the backup (copies, checksums, restore).
export function BackupsTable({ label, rows, loading = false, now, showResource = false, policyName, empty, footer }: BackupsTableProps) {
  const columns: Column<Backup>[] = [
    ...(showResource
      ? [
          {
            key: "resource",
            header: "Resource",
            cell: (row: Backup) => <StackedCell primary={<span translate="no">{row.resource_name}</span>} secondary={sourceWords(row)} hideSecondaryOnNarrow />,
            sortValue: (row: Backup) => row.resource_name,
          },
        ]
      : []),
    {
      key: "when",
      header: "When",
      cell: (row) => (
        <StackedCell
          primary={<time dateTime={row.created_at} title={formatDateTime(row.created_at)}>{formatRelative(row.created_at, now)}</time>}
          secondary={row.trigger === "schedule" ? (policyName?.(row.policy_id) ?? row.policy_name ?? triggerWord(row.trigger)) : triggerWord(row.trigger)}
        />
      ),
      sortValue: (row) => Date.parse(row.created_at),
    },
    ...(showResource ? [] : [{ key: "what", header: "What", cell: (row: Backup) => sourceWords(row), muted: true, hideOnNarrow: true }]),
    {
      key: "status",
      header: "Status",
      cell: (row) => {
        const status = backupStatus(row)
        return <Status tone={status.tone} label={status.label} detail={status.detail} />
      },
    },
    { key: "size", header: "Size", cell: (row) => formatSize(row.stored_size), align: "end", mono: true, hideOnNarrow: true, sortValue: (row) => row.stored_size ?? 0 },
    { key: "took", header: "Took", cell: (row) => formatMs(row.duration_ms), align: "end", muted: true, hideOnNarrow: true },
    {
      key: "test",
      header: "Restore test",
      hideOnNarrow: true,
      cell: (row) => {
        const test = restoreTestStatus(row.restore_test_status)
        return test ? <Status tone={test.tone} label={test.label.replace("Restore test ", "").replace(/^./, (c) => c.toUpperCase())} /> : <span className={styles.faint}>—</span>
      },
    },
  ]
  return (
    <DataTable<Backup>
      label={label}
      rows={rows}
      rowKey={(row) => row.id}
      loading={loading}
      empty={empty ?? "No backups yet."}
      rowHref={(row) => backupRoutes.backup(row.id)}
      columns={columns}
      footer={footer}
    />
  )
}
