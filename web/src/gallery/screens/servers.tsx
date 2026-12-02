"use client"

import { Plus } from "lucide-react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { UsageMeter } from "@/components/ui/meter"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import { mockRoutes, servers, type SampleServer } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "./screens.module.css"

const meter = (label: string, value: number) => <UsageMeter label={label} value={value} max={100} variant="compact" />

const columns: Column<SampleServer>[] = [
  { key: "name", header: "Name", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={`${row.address} · ${row.size}`} />, sortValue: (row) => row.name },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} detail={row.detail} /> },
  { key: "cpu", header: "CPU", cell: (row) => meter(`CPU on ${row.name}`, row.cpu), sortValue: (row) => row.cpu, hideOnNarrow: true },
  { key: "memory", header: "Memory", cell: (row) => meter(`Memory on ${row.name}`, row.memory), sortValue: (row) => row.memory, hideOnNarrow: true },
  { key: "disk", header: "Disk", cell: (row) => meter(`Disk on ${row.name}`, row.disk), sortValue: (row) => row.disk, hideOnNarrow: true },
  { key: "docker", header: "Docker", cell: (row) => row.docker, mono: true, muted: true, hideOnNarrow: true },
  { key: "workloads", header: "Workloads", cell: (row) => row.workloads, align: "end", sortValue: (row) => row.workloads, hideOnNarrow: true },
  {
    key: "updates",
    header: "Updates",
    cell: (row) => (row.updates ? `${row.updates} available` : <span className={styles.faint}>Up to date</span>),
    hideOnNarrow: true,
  },
]

export function ServersMock() {
  return (
    <>
      <PageHeader
        title="Servers"
        topbarEnd={<SampleTag />}
        meta={
          <>
            <span>3 servers</span>
            <span>29 workloads</span>
            <span>
              <Status tone="warning" label="1 warning" />
            </span>
          </>
        }
        actions={
          <Button variant="primary">
            <Plus aria-hidden="true" />
            Add server
          </Button>
        }
      />
      <DataTable label="Servers" columns={columns} rows={servers} rowKey={(row) => row.id} rowHref={() => mockRoutes.server} />
    </>
  )
}
