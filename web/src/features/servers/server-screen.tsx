"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/tag"
import { FormField, LabelsInput, RadioField, TextInput } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { isNotFound, LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { PingResult, RotationRequested, Server, ServerEvent, ServerFirewall, ServerMesh, ServerMetrics } from "@/lib/api/types"
import { apiKey, invalidate, setCached, useApi, useNow, usePolling } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"
import { MANAGE_REASON, useServerAccess } from "./access"
import { labelsFromText } from "./add-server-dialog"
import { dockerVersion, isBuildServer, labelList, osName, POLL_MS, PURPOSE_OPTIONS, sameLabels, serverStatus, type ServerPurpose } from "./model"
import { UpdatedAgo } from "./parts"
import { HostShellTab, WorkloadsTab } from "./server-operations"
import { ServerOverview } from "./server-overview"
import { BuildCapacitySection } from "./build-capacity"
import { DedicationSection } from "./dedication"
import { GithubRunnersSection } from "./github-runners"
import { ServerRoutingSection } from "./server-routing"
import { UpdatesTab } from "./server-updates"

export type ServerTab = "overview" | "workloads" | "updates" | "terminal" | "settings"

export function ServerHeader({
  server,
  now,
  updatedAt,
  failed,
  topbarEnd,
}: {
  server: Server
  now: number
  updatedAt?: number
  failed?: boolean
  topbarEnd?: ReactNode
}) {
  const state = serverStatus(server, now)
  const version = dockerVersion(server)
  return (
    <PageHeader
      title={server.name}
      trail={[{ label: "Servers", href: "/servers" as Route }]}
      topbarEnd={topbarEnd}
      status={<Status tone={state.tone} label={state.label} detail={state.detail} />}
      meta={
        <>
          <span className="hide-narrow">{osName(server)}</span>
          {version ? <span className="hide-narrow">Docker {version}</span> : null}
          {server.is_control_plane ? (
            <span>
              <Tag>Control plane</Tag>
            </span>
          ) : null}
          {isBuildServer(server) ? (
            <span>
              <Tag>Build server</Tag>
            </span>
          ) : null}
          <UpdatedAgo at={updatedAt} failed={failed} />
        </>
      }
    />
  )
}

function ServerSettings({ server, canManage }: { server: Server; canManage: boolean }) {
  const router = useRouter()
  const [name, setName] = useState(server.name)
  const [labels, setLabels] = useState(() => labelList(server.labels))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const removed = Boolean(server.removed_at)
  const editable = canManage && !removed
  const parsed = labelsFromText(labels)
  const dirty = name.trim() !== server.name || !sameLabels(parsed.labels, server.labels)

  return (
    <div>
      <Section
        id="server-details"
        title="Name and labels"
        description={removed ? "This server was removed." : canManage ? "Placement can ask for labels, like zone=ams." : MANAGE_REASON}
        layout="aside"
      >
        <form
          className={shared.form}
          onSubmit={async (event) => {
            event.preventDefault()
            if (!editable) return
            setErrors({})
            if (parsed.error) {
              setErrors({ labels: parsed.error })
              return
            }
            setSaving(true)
            try {
              const next = await api.patch<Server>(`/servers/${server.id}`, { name: name.trim(), labels: parsed.labels })
              setCached(`/servers/${server.id}`, next)
              notify.success(`Saved ${next.name}`)
              await invalidate("/servers")
            } catch (caught) {
              const byField = fieldErrors(caught)
              if (caught instanceof ApiError && caught.status === 409) byField.name ??= "Another server already has this name."
              setErrors(byField)
              if (Object.keys(byField).length === 0) notify.error("Couldn’t save", { description: errorMessage(caught) })
            } finally {
              setSaving(false)
            }
          }}
        >
          <FormField label="Name" error={errors.name} disabled={!editable}>
            <TextInput name="server-name" mono spellCheck={false} autoCapitalize="off" required value={name} onValueChange={(value: string) => setName(value)} disabled={!editable} />
          </FormField>
          <FormField label="Labels" description={editable ? "key=value. Space or Enter adds one; Backspace removes the last." : undefined} error={errors.labels} disabled={!editable}>
            <LabelsInput defaultValue={labelList(server.labels)} onValueChange={setLabels} placeholder="zone=ams" disabled={!editable} />
          </FormField>
          {editable ? (
            <div className={shared.formActions}>
              <Button type="submit" variant="primary" disabled={!dirty || saving} aria-busy={saving || undefined}>
                Save
              </Button>
            </div>
          ) : null}
        </form>
      </Section>
      {removed ? null : <PurposeSection key={server.purpose} server={server} canManage={editable} />}
      {removed ? null : <BuildCapacitySection key={`builds-${JSON.stringify(server.build)}`} server={server} canManage={editable} />}
      {removed ? null : (
        <DedicationSection
          key={server.dedicated_org_id ?? "shared"}
          kind="server"
          name={server.name}
          path={`/servers/${server.id}`}
          orgId={server.dedicated_org_id}
          canManage={editable}
          controlPlane={server.is_control_plane}
          cluster={server.cluster}
          onSaved={() => invalidate(`/servers/${server.id}`, "/servers")}
        />
      )}
      {editable ? <GithubRunnersSection server={server} /> : null}
      <ServerRoutingSection server={server} canManage={editable} />
      {editable && server.is_control_plane ? (
        <Section id="remove-server" title="Remove server" description="Not possible for the control-plane server." layout="aside">
          <p className={shared.muted}>
            Kubeify itself runs here, and every agent reaches the control plane through it. Removing it would revoke its own agent and cut the other servers off. To retire this machine, move the control plane first, or run kubeify uninstall on it.
          </p>
        </Section>
      ) : editable ? (
        <Section id="remove-server" title="Remove server" description="Takes it out of the pool. Its apps stay where they are." layout="aside">
          <div>
            <DestructiveConfirm
              resourceName={server.name}
              resourceKind="server"
              actionLabel="Remove server"
              description="To bring the machine back later, run kubeify uninstall on it, then join it again with a new command from Add server. Here’s what happens:"
              consequences={[
                "Its certificate is revoked right away, so it can no longer reach the control plane.",
                "The agent decommissions itself and stops; containers and data on the machine are not touched.",
                "It leaves the private network and stops reporting health.",
                "To remove the agent’s files, run kubeify uninstall on the server.",
              ]}
              onConfirm={async () => {
                await api.delete(`/servers/${server.id}`, { confirm: server.name })
                notify.success(`Removed ${server.name}`)
                await invalidate("/servers")
                router.replace("/servers" as Route)
              }}
            />
          </div>
        </Section>
      ) : null}
    </div>
  )
}

// Runs apps, or a dedicated build server (builds only). The API refuses the
// change while apps run here or while the server is a cluster node, and says
// which; that message shows under the choice.
function PurposeSection({ server, canManage }: { server: Server; canManage: boolean }) {
  const [purpose, setPurpose] = useState<ServerPurpose>(server.purpose)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const inCluster = Boolean(server.cluster)
  const options = PURPOSE_OPTIONS.map((option) =>
    option.value === "builds" && inCluster && server.purpose !== "builds"
      ? { ...option, disabled: true, description: `${option.description} Not while it’s a node of ${server.cluster?.name}.` }
      : option,
  )
  return (
    <Section id="server-purpose" title="Purpose" description={canManage ? "Builds run on a dedicated build server first, else on the app’s own server." : MANAGE_REASON} layout="aside">
      <form
        className={shared.form}
        onSubmit={async (event) => {
          event.preventDefault()
          if (!canManage) return
          setError(null)
          setSaving(true)
          try {
            const next = await api.patch<Server>(`/servers/${server.id}`, { purpose })
            setCached(`/servers/${server.id}`, next)
            notify.success(purpose === "builds" ? `${next.name} is now a dedicated build server` : `${next.name} now runs apps`)
            await invalidate("/servers")
          } catch (caught) {
            setError(errorMessage(caught))
          } finally {
            setSaving(false)
          }
        }}
      >
        <RadioField label="Use it for" name="server-purpose" options={options} value={purpose} onValueChange={(value) => setPurpose(value as ServerPurpose)} disabled={!canManage} />
        {error ? (
          <p className={shared.error} role="alert">
            {error}
          </p>
        ) : null}
        {canManage ? (
          <div className={shared.formActions}>
            <Button type="submit" variant="primary" disabled={purpose === server.purpose || saving} aria-busy={saving || undefined}>
              Save
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  )
}

function OverviewTab({ server, canManage, now }: { server: Server; canManage: boolean; now: number }) {
  const live = !server.removed_at
  const metricsKey = live ? `/servers/${server.id}/metrics` : null
  const eventsKey = apiKey(`/servers/${server.id}/events`, { limit: 20 })
  const meshKey = live && canManage ? `/servers/${server.id}/mesh` : null
  const firewallKey = live && canManage ? `/servers/${server.id}/firewall` : null
  const pool = useApi<Server[]>(live ? "/servers" : null)
  const metrics = useApi<ServerMetrics[]>(metricsKey)
  const events = useApi<ServerEvent[]>(eventsKey)
  const mesh = useApi<ServerMesh>(meshKey)
  const firewall = useApi<ServerFirewall>(firewallKey)
  // Panels below the fold say how fresh they are (and when a refresh failed).
  usePolling(metricsKey, 60_000)
  usePolling(eventsKey, 30_000)
  usePolling(meshKey, 30_000)
  usePolling(firewallKey, 60_000)

  return (
    <ServerOverview
      server={server}
      now={now}
      metrics={metrics}
      events={events}
      mesh={meshKey ? mesh : undefined}
      firewall={firewallKey ? firewall : undefined}
      onPing={live ? () => api.post<PingResult>(`/servers/${server.id}/ping`) : undefined}
      pool={pool.data}
      purposeHref={canManage ? (`/servers/${server.id}/settings#server-purpose-title` as Route) : undefined}
      onRotateKey={
        meshKey
          ? async () => {
              await api.post<RotationRequested>(`/servers/${server.id}/mesh/rotate`)
              notify.success(`Key rotation requested for ${server.name}`)
              await mesh.reload()
            }
          : undefined
      }
    />
  )
}

export function ServerScreen({ serverId, tab }: { serverId: string; tab: ServerTab }) {
  const key = `/servers/${serverId}`
  const detail = useApi<Server>(key)
  usePolling(key, POLL_MS)
  const { canManage } = useServerAccess()
  const now = useNow(5000)
  const server = detail.data

  if (!server) {
    const missing = isNotFound(detail.error)
    return (
      <>
        <PageHeader title={detail.error ? (missing ? "Server not found" : "Server") : "Loading…"} trail={[{ label: "Servers", href: "/servers" as Route }]} />
        {detail.error ? (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this server" notFound={{ what: "Server", href: "/servers" as Route, label: "Go to Servers" }} />
        ) : (
          <SkeletonLines lines={6} label="Loading server…" />
        )}
      </>
    )
  }

  return (
    <>
      <ServerHeader server={server} now={now} updatedAt={detail.updatedAt} failed={Boolean(detail.error)} />
      <ResourceTabs label={server.name} tabs={tabsFrom(SERVER_TABS, `/servers/${server.id}`)} value={tab}>
        {(value) =>
          value !== tab ? null : value === "overview" ? (
            <OverviewTab server={server} canManage={canManage} now={now} />
          ) : value === "settings" ? (
            <ServerSettings key={`${server.name}-${labelList(server.labels).join(",")}`} server={server} canManage={canManage} />
          ) : value === "workloads" ? (
            <WorkloadsTab server={server} />
          ) : value === "terminal" ? (
            <HostShellTab server={server} />
          ) : (
            <UpdatesTab server={server} canManage={canManage} />
          )
        }
      </ResourceTabs>
    </>
  )
}
