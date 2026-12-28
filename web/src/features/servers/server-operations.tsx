import { useState } from "react"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { useReauth } from "@/features/account/reauth"
import { TerminalSession } from "@/features/operations/terminal-session"
import { agentConnected, containerLabel, containerTone, formatBytes } from "@/features/resources/model"
import { resourceLink } from "@/features/resources/pages"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { HostShellTicket, MyPermissions, OperationsSettings, Server, ServerContainer, ServerContainers } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { socketUrl } from "@/lib/stream"
import { useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import styles from "./servers.module.css"

// What each of Kubeify's containers is for, in words.
const roleLabel: Record<string, string> = { replica: "App", hook: "Deploy command", job: "Scheduled job", files: "Files", edge: "Web router", probe: "Health check", build: "Build" }

export function WorkloadsTab({ server }: { server: Server }) {
  const connected = agentConnected(server)
  const key = connected ? `/servers/${server.id}/containers` : null
  const containers = useApi<ServerContainers>(key)
  usePolling(key, 15_000)
  const [removing, setRemoving] = useState<ServerContainer | null>(null)

  const act = async (row: ServerContainer, action: "start" | "stop" | "restart") => {
    if (!row.resource_id) return
    // Stopping one can take as long as it needs to finish what it's doing.
    const run = api.post(`/resources/${row.resource_id}/containers/${encodeURIComponent(row.name)}/actions`, { action })
    notify.promise(run, {
      loading: `${action === "restart" ? "Restarting" : action === "stop" ? "Stopping" : "Starting"} ${row.name}…`,
      success: `${action === "restart" ? "Restarted" : action === "stop" ? "Stopped" : "Started"} ${row.name}`,
      error: (caught) => ({ title: `Couldn’t ${action} ${row.name}`, description: errorMessage(caught) }),
    })
    try {
      await run
      await invalidate(`/servers/${server.id}/containers`)
    } catch {
      // Said by the toast.
    }
  }

  const columns: Column<ServerContainer>[] = [
    { key: "name", header: "Container", cell: (row) => <StackedCell primary={row.name} secondary={row.image} mono hideSecondaryOnNarrow />, sortValue: (row) => row.name },
    {
      key: "resource",
      header: "Belongs to",
      cell: (row) =>
        row.resource_id ? (
          <Link {...resourceLink(row.resource_id)} className="link">
            {row.resource_slug ?? "Open"}
          </Link>
        ) : (
          <span className={styles.muted}>{row.role === "edge" || row.role === "build" ? "Kubeify" : "Not visible to you"}</span>
        ),
      sortValue: (row) => row.resource_slug ?? "",
    },
    { key: "role", header: "Used for", cell: (row) => roleLabel[row.role] ?? row.role.replaceAll("_", " "), muted: true, hideOnNarrow: true },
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
        <Notice tone="warning" title="The server isn’t connected">
          Containers show here once it reconnects.
        </Notice>
      </Section>
    )
  }

  return (
    <Section id="workloads" title="Containers" description={containers.data ? `checked ${formatRelative(containers.data.sampled_at).toLowerCase()}` : undefined}>
      {containers.error && !containers.data ? (
        <LoadError error={containers.error} onRetry={() => containers.reload()} what="the server’s containers" />
      ) : (
        <DataTable
          label={`Containers on ${server.name}`}
          columns={columns}
          rows={containers.data?.items ?? []}
          rowKey={(row) => row.id || row.name}
          loading={containers.loading && !containers.data}
          empty="No containers yet. Apps you deploy to this server appear here."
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
          description="Kubeify starts a replacement at the app’s next deploy or restart."
          consequences={[`${removing.name} stops and is removed from ${server.name}.`, "Anything it wrote outside storage volumes is lost. Storage volumes are kept."]}
          onConfirm={async () => {
            await api.post(`/resources/${removing.resource_id}/containers/${encodeURIComponent(removing.name)}/actions`, { action: "remove", confirm: removing.name })
            announce(`Removed ${removing.name}`)
            setRemoving(null)
            await invalidate(`/servers/${server.id}/containers`)
          }}
        />
      ) : null}
    </Section>
  )
}

// Who may open a server terminal, as the API decides it: a Kubeify admin with the server pool (instance:servers)
// who also holds host_shell:open in some organization (Owner and Admin do).
export function hostShellAccess(permissions: MyPermissions | undefined, instanceAdmin: boolean): "allowed" | "not-admin" | "no-role" | "unknown" {
  if (!instanceAdmin) return "not-admin"
  if (!permissions) return "unknown"
  if (!permissions.instance_permissions.includes("instance:servers")) return "not-admin"
  return permissions.held_anywhere.includes("host_shell:open") ? "allowed" : "no-role"
}

const OPERATIONS_SETTINGS = linkTo({ to: "/settings/instance/operations", hash: "host-shell-title" })

export function HostShellTab({ server }: { server: Server }) {
  const { permissions, instanceAdmin } = useWorkspace()
  const access = hostShellAccess(permissions.data, instanceAdmin)
  const canSettings = Boolean(permissions.data?.instance_permissions.includes("instance:settings"))
  const operations = useApi<OperationsSettings>(canSettings ? "/instance/operations" : null)
  const { run, dialog } = useReauth()

  if (server.removed_at) return <p className={styles.later}>This server was removed.</p>
  if (access === "unknown" || (canSettings && !operations.data && !operations.error)) return <SkeletonLines lines={2} label="Loading…" />
  if (operations.data && !operations.data.host_shell_enabled) {
    return (
      <EmptyState id="host-shell-off" title="The server terminal is off" action={{ label: "Turn on the server terminal", link: OPERATIONS_SETTINGS }}>
        This Kubeify doesn’t allow administrator access to its servers.
      </EmptyState>
    )
  }
  if (access === "not-admin") {
    return (
      <EmptyState id="host-shell-admins" title="The server terminal is for Kubeify admins">
        Only a Kubeify admin can open a terminal on {server.name}.
      </EmptyState>
    )
  }
  if (access === "no-role") {
    return (
      <EmptyState id="host-shell-role" title="Your role doesn’t allow a server terminal">
        You need the Owner or Admin role in an organization, or a custom role that allows server terminals.
      </EmptyState>
    )
  }

  return (
    <div className={styles.panelStack}>
      <Notice dot={false} title={`Full administrator access to ${server.name}. Everything is recorded in the audit log.`}>
        Commands run as root on the server itself, outside every container. You’re asked to confirm it’s you first.
      </Notice>
      <TerminalSession
        target={["root", server.name]}
        connectLabel="Open server terminal"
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
