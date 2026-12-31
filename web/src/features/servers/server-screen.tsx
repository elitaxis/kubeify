import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useState, type ReactNode } from "react"
import { saveForm, showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { Tag } from "@/components/ui/tag"
import { LabelsInput } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { isNotFound, LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { PingResult, RotationRequested, Server, ServerEvent, ServerFirewall, ServerMesh, ServerMetrics } from "@/lib/api/types"
import { apiKey, invalidate, setCached, useApi, usePolling } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { useNow } from "@/lib/clock"
import { MANAGE_REASON, useServerAccess } from "./access"
import { labelsFromText } from "./add-server-dialog"
import { dockerVersion, isBuildServer, labelList, osName, POLL_MS, PURPOSE_OPTIONS, sameLabels, serverStatus } from "./model"
import { UpdatedAgo } from "./parts"
import { HostShellTab, WorkloadsTab } from "./server-operations"
import { ServerOverview } from "./server-overview"
import { BuildCapacitySection } from "./build-capacity"
import { DedicationSection } from "./dedication"
import { GithubRunnersSection } from "./github-runners"
import { ServerRoutingSection } from "./server-routing"
import { UpdatesTab } from "./server-updates"
import { serverLink } from "./servers-table"
import styles from "./servers.module.css"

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
      trail={[{ label: "Servers", link: linkTo({ to: "/servers" }) }]}
      topbarEnd={topbarEnd}
      status={<Status tone={state.tone} label={state.label} detail={state.detail} />}
      meta={
        <>
          <span className="hide-narrow">{osName(server)}</span>
          {version ? <span className="hide-narrow">Docker {version}</span> : null}
          {server.is_control_plane ? (
            <span>
              <Tag>Main Kubeify server</Tag>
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

function detailErrors(error: unknown) {
  const byField = fieldErrors(error)
  if (error instanceof ApiError && error.status === 409) byField.name ??= "Another server already has this name."
  return byField
}

function ServerSettings({ server, canManage }: { server: Server; canManage: boolean }) {
  const navigate = useNavigate()
  // Kept from the first draw, like the labels input keeps its own.
  const [defaultValues] = useState(() => ({ name: server.name, labels: labelList(server.labels) }))
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const next = await api.patch<Server>(`/servers/${server.id}`, { name: value.name.trim(), labels: labelsFromText(value.labels).labels })
      setCached(`/servers/${server.id}`, next)
      void invalidate("/servers")
    },
  })
  const { name, labels } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const save = saveForm(form, { errorsFor: detailErrors })
  const removed = Boolean(server.removed_at)
  const editable = canManage && !removed
  const parsed = labelsFromText(labels)
  const dirty = name.trim() !== server.name || !sameLabels(parsed.labels, server.labels)

  return (
    <div>
      <Section
        id="server-details"
        title="Name and labels"
        description={removed ? "This server was removed." : canManage ? "Apps can ask to run on servers with a label, like zone=ams." : MANAGE_REASON}
        layout="aside"
      >
        <form
          className={shared.form}
          onSubmit={(event) => {
            event.preventDefault()
            if (!editable) return
            if (parsed.error) showFieldErrors(form, { labels: parsed.error })
            else void save(event)
          }}
        >
          <form.AppField name="name">{(field) => <field.Text label="Name" name="server-name" mono spellCheck={false} autoCapitalize="off" required disabled={!editable} />}</form.AppField>
          <form.AppField name="labels">
            {(field) => (
              <field.Box label="Labels" description={editable ? "Type key=value, then press Space or Enter." : undefined} disabled={!editable}>
                <LabelsInput defaultValue={defaultValues.labels} onValueChange={(next) => field.handleChange(next)} placeholder="zone=ams" disabled={!editable} />
              </field.Box>
            )}
          </form.AppField>
          <SaveBar canEdit={editable} dirty={dirty} pending={saving} primary />
        </form>
      </Section>
      {removed ? null : <KeepDraft version={server.purpose}><PurposeSection server={server} canManage={editable} /></KeepDraft>}
      {removed ? null : <KeepDraft version={`builds-${JSON.stringify(server.build)}`}><BuildCapacitySection server={server} canManage={editable} /></KeepDraft>}
      {removed ? null : (
        <KeepDraft version={server.dedicated_org_id ?? "shared"}>
          <DedicationSection
            kind="server"
            path={`/servers/${server.id}`}
            orgId={server.dedicated_org_id}
            canManage={editable}
            controlPlane={server.is_control_plane}
            cluster={server.cluster}
            onSaved={() => invalidate(`/servers/${server.id}`, "/servers")}
          />
        </KeepDraft>
      )}
      {editable ? <GithubRunnersSection server={server} /> : null}
      <ServerRoutingSection server={server} canManage={editable} />
      {editable && server.is_control_plane ? (
        <Section id="remove-server" title="Remove server" description="Not possible for the main Kubeify server." layout="aside">
          <p className={shared.muted}>
            Kubeify itself runs here and every other server connects through it, so removing it would cut them all off. To retire this machine, move Kubeify to another server first, or run <span className="mono">kubeify uninstall</span> on it.
          </p>
          <MarkGone server={server} />
        </Section>
      ) : editable ? (
        <Section id="remove-server" title="Remove server" description="Takes it out of the server list. Its apps stay where they are." layout="aside">
          <div>
            <DestructiveConfirm
              resourceName={server.name}
              resourceKind="server"
              actionLabel="Remove server"
              description="To use this machine again later, run kubeify uninstall on it, then join it with a new command from Add server."
              consequences={[
                "The server can no longer connect to Kubeify, right away.",
                "Kubeify’s agent on the server stops. Apps, containers and data on the machine are not touched.",
                "It leaves the private network and stops reporting its health.",
                "To remove Kubeify’s files from the machine, run kubeify uninstall on it.",
              ]}
              onConfirm={async () => {
                await api.delete(`/servers/${server.id}`, { confirm: server.name })
                notify.success(`Removed ${server.name}`)
                // The list it leads to no longer has it.
                await invalidate("/servers")
                navigate({ to: "/servers", replace: true })
              }}
            />
          </div>
        </Section>
      ) : null}
    </div>
  )
}

// A main server that is gone for good can't be removed, but updates and Tailscale-only domains would wait for it for
// ever (decision n94). Only while it is offline, and only until it reports in again.
function MarkGone({ server }: { server: Server }) {
  const { canUpdate } = useServerAccess()
  const form = useAppForm({
    defaultValues: { reason: "", confirm: "" },
    onSubmit: async ({ value }) => {
      setCached(`/servers/${server.id}`, await api.post<Server>(`/servers/${server.id}/declare-gone`, { reason: value.reason.trim(), confirm: value.confirm.trim() }))
      notify.success(`Marked ${server.name} as gone`)
      await invalidate("/servers")
    },
  })
  const ready = useSelector(form.store, (state) => state.values.reason.trim() !== "" && state.values.confirm.trim() === server.name)
  if (server.gone) {
    return (
      <Notice tone="warning" title="Marked as gone for good">
        Reason: {server.gone.reason} Kubeify doesn’t wait for it any more. It counts again as soon as it reports in, so reinstall the machine before you start it again.
      </Notice>
    )
  }
  if (!canUpdate || server.status !== "offline") return null
  return (
    <div>
      <TaskDialog
        trigger={{ label: "Mark as gone…" }}
        onOpenChange={(open) => (open ? undefined : form.reset())}
        title={`Mark ${server.name} as gone?`}
        description="Only if this machine won’t come back. Kubeify stops waiting for it: updates finish without it, and domains can be made Tailscale only."
        submitLabel="Mark as gone"
        submitDisabled={!ready}
        onSubmit={() => submitDialog(form, { errorsFor: (error) => ({ reason: fieldErrors(error).reason, confirm: fieldErrors(error).confirm }) })}
      >
        <ul className={styles.goneList}>
          <li>Reinstall the machine before you start it again. It counts as a main server again as soon as it reports in.</li>
          <li>If it comes back on an older version, it can’t open your Tailscale-only domains to the internet. But its dashboard still works, and people using it could open a port or a database of a Tailscale-only project.</li>
          <li>Kubeify no longer says which domains this server may still answer.</li>
        </ul>
        <form.AppField name="reason">{(field) => <field.Text label="Why won’t it come back?" description="Kept in the audit log." name="gone-reason" autoFocus />}</form.AppField>
        <form.AppField name="confirm">{(field) => <field.Text label={`Type ${server.name} to confirm`} name="gone-confirm" mono spellCheck={false} autoCapitalize="off" />}</form.AppField>
      </TaskDialog>
    </div>
  )
}

// Runs apps, or a dedicated build server (builds only). The API refuses the
// change while apps run here or while the server is a cluster node, and says
// which; that message shows under the choice.
function PurposeSection({ server, canManage }: { server: Server; canManage: boolean }) {
  const form = useAppForm({
    defaultValues: { purpose: server.purpose },
    onSubmit: async ({ value }) => {
      const next = await api.patch<Server>(`/servers/${server.id}`, { purpose: value.purpose })
      setCached(`/servers/${server.id}`, next)
      void invalidate("/servers")
    },
  })
  const purpose = useSelector(form.store, (state) => state.values.purpose)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  // The choice has no place for an error of its own: the save row says it.
  const save = saveForm(form, { errorsFor: () => ({}) })
  const inCluster = Boolean(server.cluster)
  const options = PURPOSE_OPTIONS.map((option) =>
    option.value === "builds" && inCluster && server.purpose !== "builds"
      ? { ...option, disabled: true, description: `${option.description} Not while it’s a node of ${server.cluster?.name}.` }
      : option,
  )
  return (
    <Section id="server-purpose" title="Purpose" description={canManage ? "Builds run on a dedicated build server when there is one, otherwise on the app’s own server." : MANAGE_REASON} layout="aside">
      <form
        className={shared.form}
        onSubmit={(event) => {
          event.preventDefault()
          if (canManage) void save(event)
        }}
      >
        <form.AppField name="purpose">{(field) => <field.Radio label="Use this server for" name="server-purpose" options={options} disabled={!canManage} />}</form.AppField>
        <SaveBar canEdit={canManage} dirty={purpose !== server.purpose} pending={saving} primary onDiscard={() => form.reset()} />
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
      purposeLink={canManage ? (linkTo({ to: "/servers/$serverId/settings", params: { serverId: server.id }, hash: "server-purpose-title" })) : undefined}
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
        <PageHeader title={detail.error ? (missing ? "Server not found" : "Server") : "Loading…"} trail={[{ label: "Servers", link: linkTo({ to: "/servers" }) }]} />
        {detail.error ? (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="this server" notFound={{ what: "Server", link: linkTo({ to: "/servers" }), label: "Go to Servers" }} />
        ) : (
          <SkeletonLines lines={6} label="Loading server…" />
        )}
      </>
    )
  }

  return (
    <>
      <ServerHeader server={server} now={now} updatedAt={detail.updatedAt} failed={Boolean(detail.error)} />
      <ResourceTabs label={server.name} tabs={tabsFrom(SERVER_TABS, (tab) => serverLink(server, tab))} value={tab}>
        {(value) =>
          value !== tab ? null : value === "overview" ? (
            <OverviewTab server={server} canManage={canManage} now={now} />
          ) : value === "settings" ? (
            <KeepDraft version={`${server.name}-${labelList(server.labels).join(",")}`}><ServerSettings server={server} canManage={canManage} /></KeepDraft>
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
