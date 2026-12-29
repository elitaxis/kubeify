import { useMemo } from "react"
import { useFilters } from "@/components/ui/app-form"
import { FormField, SelectInput } from "@/components/ui/forms"
import { TerminalSession } from "@/features/operations/terminal-session"
import type { ContainerList } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { socketUrl } from "@/lib/stream"
import { agentConnected } from "./model"
import { serverName, useResource } from "./resource-screen"
import styles from "./resources.module.css"

export function TerminalTab() {
  const { resource, environment, servers, perms } = useResource()
  const connected = agentConnected(servers.find((server) => server.id === resource.server_id))
  const containers = useApi<ContainerList>(resource.kind === "volume" || !resource.current_deployment_id || !connected ? null : `/resources/${resource.id}/containers`)
  const running = useMemo(() => (containers.data?.status?.containers ?? []).filter((item) => item.state === "running"), [containers.data])
  const [{ picked }, setFilter] = useFilters<{ picked: string | null }>({ picked: null })
  const container = picked ?? running[0]?.name ?? null

  if (resource.kind === "volume") return <p className={styles.later}>Storage has no terminal. Browse its files under Settings.</p>

  const allowed = perms.can("terminal:open")
  const reason = !allowed
    ? "Your role can’t open terminals here."
    : !resource.current_deployment_id
      ? "Deploy it first. There’s no running app to open a terminal in yet."
      : !connected
        ? "The server isn’t connected to Kubeify, so no terminal can open."
        : containers.data && running.length === 0
        ? "No copy is running right now."
        : undefined

  return (
    <div className={styles.panel}>
      <p className={styles.settingsNote}>A command line inside the running app, for looking around and fixing problems.</p>
      {running.length > 1 ? (
        <div className={styles.toolbar}>
          <div className={styles.filterSelect}>
            <FormField label="Copy">
              <SelectInput options={running.map((item) => ({ value: item.name, label: `Copy ${item.replica} (${item.name})` }))} value={container} onValueChange={(value) => setFilter("picked", value)} />
            </FormField>
          </div>
        </div>
      ) : null}
      <TerminalSession
        key={container ?? "default"}
        target={[resource.slug, environment?.slug ?? "", serverName(servers, resource.server_id) ?? ""].filter(Boolean).concat(container ? [container] : [])}
        connectLabel="Open terminal"
        disabledReason={reason}
        open={async ({ cols, rows }) => socketUrl(`/resources/${resource.id}/terminal`, { container: container ?? undefined, cols, rows })}
        footnote="Sessions are recorded in the audit log. They end after 15 minutes without typing or after 8 hours, and you can have 5 open at once."
      />
    </div>
  )
}
