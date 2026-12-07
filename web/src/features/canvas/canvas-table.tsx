"use client"

import type { KeyboardEvent } from "react"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Status } from "@/components/ui/status"
import { autoLayout, dependsOn, type CanvasNode, type Edge } from "./model"
import { StageBar, useDeployProgress } from "./tile"
import styles from "./canvas.module.css"

function StatusCell({ node }: { node: CanvasNode }) {
  const progress = useDeployProgress(node)
  return (
    <span className={styles.tableStatus}>
      <Status tone={node.tone} label={node.status} />
      {node.pending ? <span className={styles.tableWaiting}>Deploy waiting for approval</span> : null}
      {progress ? <StageBar progress={progress} /> : null}
    </span>
  )
}

// The same resources as the canvas, as a table (V). ↑/↓ move between rows, Enter opens one.
export function CanvasTable({ label, nodes, edges, openId, onOpen }: { label: string; nodes: readonly CanvasNode[]; edges: readonly Edge[]; openId: string | null; onOpen: (id: string, how: "pointer" | "keyboard" | "arrow") => void }) {
  const byId = new Map(nodes.map((node) => [node.id, node]))
  // Rows in the canvas's reading order: by dependency depth, databases after the apps that use them.
  const ordered = autoLayout(nodes, edges, {}).order.map((id) => byId.get(id)).filter((node): node is CanvasNode => Boolean(node))
  const columns: Column<CanvasNode>[] = [
    {
      key: "name",
      header: "Name",
      cell: (node) => <StackedCell primary={<span translate="no">{node.name}</span>} secondary={node.meta} mono />,
      sortValue: (node) => node.name,
    },
    { key: "kind", header: "Type", cell: (node) => node.kindLabel, muted: true, sortValue: (node) => node.kind },
    { key: "status", header: "Status", cell: (node) => <StatusCell node={node} /> },
    {
      key: "depends",
      header: "Depends on",
      cell: (node) => {
        const deps = dependsOn(node.id, edges)
          .map((id) => byId.get(id)?.name)
          .filter(Boolean)
        return deps.length ? <span translate="no">{deps.join(", ")}</span> : <span className={styles.quiet}>—</span>
      },
    },
    { key: "deployed", header: "Deployed", cell: (node) => node.ago ?? "—", align: "end", muted: true },
  ]

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return
    const rows = [...event.currentTarget.querySelectorAll<HTMLElement>("[data-row-link]")]
    if (rows.length === 0) return
    event.preventDefault()
    const index = rows.indexOf(document.activeElement as HTMLElement)
    const current = index === -1 && openId ? rows.findIndex((row) => row.dataset.rowKey === openId) : index
    const next = current === -1 ? 0 : Math.min(rows.length - 1, Math.max(0, current + (event.key === "ArrowDown" ? 1 : -1)))
    rows[next]?.focus()
    const id = rows[next]?.dataset.rowKey
    if (id && openId && id !== openId) onOpen(id, "arrow")
  }

  return (
    <div className={styles.table} onKeyDown={onKeyDown} data-canvas-table="">
      <DataTable
        label={label}
        columns={columns}
        rows={ordered}
        rowKey={(node) => node.id}
        selectedKey={openId}
        onRowSelect={(node) => onOpen(node.id, "pointer")}
      />
    </div>
  )
}
