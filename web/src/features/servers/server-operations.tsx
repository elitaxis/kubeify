"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { useReauth } from "@/features/account/reauth"
import { TerminalSession } from "@/features/operations/terminal-session"
import { agentConnected, containerLabel, containerTone, formatBytes, resourceHref } from "@/features/resources/model"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { HostShellTicket, OperationsSettings, Server, ServerContainer, ServerContainers } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { socketUrl } from "@/lib/stream"
import { useWorkspace } from "@/lib/workspace"
import styles from "./servers.module.css"

const roleLabel: Record<string, string> = { replica: "Replica", hook: "Deploy command", job: "Scheduled job", files: "Files", edge: "Edge", probe: "Probe", build: "Build" }

export function WorkloadsTab({ server }: { server: Server }) {
  const connected = agentConnected(server)
  const key = connected ? `/servers/${server.id}/containers` : null
  const containers = useApi<ServerContainers>(key)
  usePolling(key, 15_000)
  const [removing, setRemoving] = useState<ServerContainer | null>(null)

  const act = async (row: ServerContainer, action: "start" | "stop" | "restart") => {
    if (!row.resource_id) return
    try {
      await api.post(`/resources/${row.resource_id}/containers/${encodeURIComponent(row.name)}/actions`, { action })
      notify.success(`${action === "restart" ? "Restarted" : action === "stop" ? "Stopped" : "Started"} ${row.name}`)
      await invalidate(`/servers/${server.id}/containers`)
    } catch (caught) {
      notify.error(`Couldn’t ${action} ${row.name}`, { description: errorMessage(caught) })
    }
  }

  const columns: Column<ServerContainer>[] = [
    { key: "name", header: "Container", cell: (row) => <StackedCell primary={row.name} secondary={row.image} mono hideSecondaryOnNarrow />, sortValue: (row) => row.name },
    {
      key: "resource",
      header: "Resource",
      cell: (row) =>
        row.resource_id ? (
          <Link href={resourceHref(row.resource_id)} className="link">
            {row.resource_slug ?? "Open"}
          </Link>
        ) : (
          <span className={styles.muted}>{row.role === "edge" || row.role === "build" ? "Kubeify" : "Not visible to you"}</span>
        ),
      sortValue: (row) => row.resource_slug ?? "",
    },
    { key: "role", header: "Role", cell: (row) => roleLabel[row.role] ?? row.role, muted: true, hideOnNarrow: true },
    { key: "state", header: "State", cell: (row) => <Status tone={containerTone(row)} label={containerLabel(row)} />, sortValue: (row) => row.state },
    { key: "restarts", header: "Restarts", cell: (row) => row.restart_count, align: "end", hideOnNarrow: true, sortValue: (row) => row.restart_count },
    { key: "cpu", header: "CPU", cell: (row) => `${row.cpu_percent.toFixed(1)}%`, align: "end", sortValue: (row) => row.cpu_percent },
    {
      key: "memory",
      header: "Memory",
      cell: (row) => (row.memory_limit_bytes > 0 ? `${formatBytes(row.memory_bytes)} / ${formatBytes(row.memory_limit_bytes)}` : formatBytes(row.memory_bytes)),
      align: "end",
      hideOnNarrow: true,
      sortValue: (row) => row.memory_bytes,
    },
    {
      key: "actions",
      header: "",
      align: "end",
      width: "3rem",
      cell: (row) =>
        row.resource_id ? (
          <ActionMenu
            label={`Actions for ${row.name}`}
            items={[
              { id: "restart", label: "Restart", onSelect: () => void act(row, "restart") },
              row.state === "running" ? { id: "stop", label: "Stop", onSelect: () => void act(row, "stop") } : { id: "start", label: "Start", onSelect: () => void act(row, "start") },
              { id: "remove", label: "Remove…", danger: true, separated: true, onSelect: () => setRemoving(row) },
            ]}
          />
        ) : null,
    },
  ]

  if (server.removed_at) return <p className={styles.later}>This server was removed.</p>
  if (!connected) {
    return (
      <Section id="workloads" title="Containers">
        <Notice tone="warning" title="The agent isn’t connected">
          Containers are listed live from the server’s agent. They show here once it reconnects.
        </Notice>
      </Section>
    )
  }

  return (
    <Section id="workloads" title="Containers" description={containers.data ? `${containers.data.items.length} · sampled ${formatRelative(containers.data.sampled_at).toLowerCase()}` : undefined}>
      {containers.error && !containers.data ? (
        <LoadError error={containers.error} onRetry={() => containers.reload()} what="the server’s containers" />
      ) : (
        <DataTable
          label={`Containers on ${server.name}`}
          columns={columns}
          rows={containers.data?.items ?? []}
          rowKey={(row) => row.id || row.name}
          loading={containers.loading && !containers.data}
          empty="No Kubeify containers on this server yet."
          defaultSort={{ key: "resource", direction: "ascending" }}
        />
      )}
      {removing?.resource_id ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setRemoving(null))}
          resourceName={removing.name}
          resourceKind="container"
          actionLabel="Remove container"
          description="The container is deleted. Kubeify starts a replacement on the resource’s next deploy or restart."
          consequences={[`${removing.name} stops and is removed from ${server.name}.`, "Its writable layer is lost; volumes are kept."]}
          onConfirm={async () => {
            await api.post(`/resources/${removing.resource_id}/containers/${encodeURIComponent(removing.name)}/actions`, { action: "remove", confirm: removing.name })
            notify.success(`Removed ${removing.name}`)
            setRemoving(null)
            await invalidate(`/servers/${server.id}/containers`)
          }}
        />
      ) : null}
    </Section>
  )
}

export function HostShellTab({ server }: { server: Server }) {
  const { permissions, instanceAdmin } = useWorkspace()
  const canOpen = instanceAdmin && Boolean(permissions.data?.instance_permissions.includes("host_shell:open"))
  const canSettings = Boolean(permissions.data?.instance_permissions.includes("instance:settings"))
  const operations = useApi<OperationsSettings>(canSettings ? "/instance/operations" : null)
  const { run, dialog } = useReauth()

  if (server.removed_at) return <p className={styles.later}>This server was removed.</p>
  if (operations.data && !operations.data.host_shell_enabled) {
    return (
      <Notice
        title="Host shells are turned off on this instance."
        action={
          <Link href={"/settings/instance/operations" as Route} className="link">
            Operations settings
          </Link>
        }
      />
    )
  }

  const reason = !instanceAdmin ? "Only instance admins can open a host shell." : !canOpen ? "Opening a host shell needs the host_shell:open permission." : undefined

  return (
    <div className={styles.panelStack}>
      <Notice tone="danger" title={`Root shell on ${server.name}. Everything is audited.`}>
        Commands run as root on the host, outside every container. Confirm it’s you before it opens.
      </Notice>
      <TerminalSession
        target={["root", server.name]}
        connectLabel="Open host shell"
        disabledReason={reason}
        open={async ({ cols, rows }) => {
          const ticket = await run((proof) => api.post<HostShellTicket>(`/servers/${server.id}/host-shell/tickets`, proof))
          return socketUrl(`/servers/${server.id}/host-shell`, { ticket: ticket.ticket, cols, rows })
        }}
        footnote="The session ends after 15 minutes without input or after 8 hours."
      />
      {dialog}
    </div>
  )
}
