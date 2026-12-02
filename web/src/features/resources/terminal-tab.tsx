"use client"

import { useMemo, useState } from "react"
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
  const [picked, setPicked] = useState<string | null>(null)
  const container = picked ?? running[0]?.name ?? null

  if (resource.kind === "volume") return <p className={styles.later}>Volumes have no shell. Browse their files under Settings.</p>

  const allowed = perms.can("terminal:open")
  const reason = !allowed
    ? "Opening a terminal needs the terminal:open permission."
    : !resource.current_deployment_id
      ? "Deploy it first: there’s no container to open a shell in yet."
      : !connected
        ? "The server’s agent isn’t connected, so no shell can open."
        : containers.data && running.length === 0
        ? "No replica is running right now."
        : undefined

  return (
    <div className={styles.panel}>
      {running.length > 1 ? (
        <div className={styles.toolbar}>
          <div className={styles.filterSelect}>
            <FormField label="Container">
              <SelectInput options={running.map((item) => ({ value: item.name, label: `${item.name} (replica ${item.replica})` }))} value={container} onValueChange={setPicked} />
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
        footnote="Sessions are audited. They end after 15 minutes without input or after 8 hours. You can have 5 open at once."
      />
    </div>
  )
}
