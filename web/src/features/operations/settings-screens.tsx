"use client"

import type { Route } from "next"
import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { DataTable } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { FormField, NumberField, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, apiFetch } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { HostKey, ItemList, ManagedRegistry, OperationsSettings, OrgRegistry, QueuedJob, RegistryGcPlan, Server, TerminalSession } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDateTime, formatRelative } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { RecordingPlayer } from "./terminal-session"
import styles from "./operations.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

function NeedsPermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  if (perms.loading) return <SkeletonLines lines={4} label="Checking your access…" />
  if (!perms.can(permission)) return <Notice title="You don’t have access to this.">Ask an owner or admin of the organization.</Notice>
  return children
}

export function OrgRegistryScreen() {
  return (
    <>
      <PageHeader title="Registry and Git" trail={trail} />
      <SettingsBody>
        <NeedsPermission permission="provider:manage">
          <OrgRegistrySettings />
          <HostKeys />
        </NeedsPermission>
      </SettingsBody>
    </>
  )
}

function OrgRegistrySettings() {
  const { org } = useWorkspace()
  const key = `/orgs/${org?.id}/registry`
  const registry = useApi<OrgRegistry>(org ? key : null)
  if (registry.error && !registry.data) return <LoadError error={registry.error} onRetry={() => registry.reload()} what="the registry settings" />
  if (!registry.data) return <SkeletonLines lines={4} label="Loading registry settings…" />
  return <OrgRegistryForm key={JSON.stringify(registry.data)} data={registry.data} path={key} />
}

function OrgRegistryForm({ data, path }: { data: OrgRegistry; path: string }) {
  const [mode, setMode] = useState(data.mode)
  const [url, setUrl] = useState(data.external_url ?? "")
  const [user, setUser] = useState(data.external_username ?? "")
  const [password, setPassword] = useState("")
  const [pending, setPending] = useState(false)
  const dirty = mode !== data.mode || url !== (data.external_url ?? "") || user !== (data.external_username ?? "") || Boolean(password)
  return (
    <Section id="registry" title="Image registry" description="Where builds push their images." layout="aside">
      <form
        className={styles.panel}
        onSubmit={async (event) => {
          event.preventDefault()
          setPending(true)
          try {
            await api.put(path, mode === "managed" ? { mode } : { mode, external_url: url.trim(), external_username: user.trim(), external_password: password || null })
            setPassword("")
            notify.success("Registry saved", { description: "The next build pushes there." })
            await invalidate(path)
          } catch (caught) {
            notify.error("Couldn’t save the registry", { description: errorMessage(caught) })
          } finally {
            setPending(false)
          }
        }}
      >
        <Segmented
          aria-label="Registry"
          value={mode}
          onValueChange={(value) => setMode(String(value))}
          options={[
            { value: "managed", label: "Kubeify’s registry" },
            { value: "external", label: "External" },
          ]}
        />
        {mode === "managed" ? (
          <p className={styles.muted}>Images stay on the private network, in the registry this instance runs.</p>
        ) : (
          <>
            <FormField label="Registry" description="host[:port][/namespace]">
              <TextInput mono value={url} onValueChange={(value: string) => setUrl(value)} placeholder="ghcr.io/acme" spellCheck={false} required />
            </FormField>
            <FormField label="User">
              <TextInput value={user} onValueChange={(value: string) => setUser(value)} />
            </FormField>
            <FormField label={data.has_password ? "New password or token" : "Password or token"} description={data.has_password ? "A password is stored. Leave empty to keep it." : "Stored encrypted; never shown again."}>
              <TextInput type="password" value={password} onValueChange={(value: string) => setPassword(value)} autoComplete="new-password" />
            </FormField>
          </>
        )}
        <div>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save
          </Button>
        </div>
      </form>
    </Section>
  )
}

function HostKeys() {
  const { org } = useWorkspace()
  const key = `/orgs/${org?.id}/git-host-keys`
  const keys = useApi<ItemList<HostKey>>(org ? key : null)
  const [forgetting, setForgetting] = useState<HostKey | null>(null)
  return (
    <Section id="host-keys" title="Git host keys" description="Recorded on first use; a changed key stops builds until you forget the old one.">
      {keys.error ? (
        <LoadError error={keys.error} onRetry={() => keys.reload()} what="host keys" />
      ) : (
        <DataTable<HostKey>
          label="Git host keys"
          rows={keys.data?.items ?? []}
          rowKey={(row) => `${row.host}:${row.port}:${row.key_type}`}
          loading={keys.loading && !keys.data}
          empty="No Git hosts contacted yet."
          columns={[
            { key: "host", header: "Host", cell: (row) => (row.port === 22 ? row.host : `${row.host}:${row.port}`), mono: true },
            { key: "type", header: "Type", cell: (row) => row.key_type, mono: true, muted: true, hideOnNarrow: true },
            { key: "fingerprint", header: "Fingerprint", cell: (row) => row.fingerprint, mono: true, muted: true },
            { key: "seen", header: "Recorded", cell: (row) => formatRelative(row.first_seen_at), muted: true, hideOnNarrow: true },
            { key: "used", header: "Last used", cell: (row) => formatRelative(row.last_verified_at), muted: true, hideOnNarrow: true },
            {
              key: "forget",
              header: "",
              align: "end",
              cell: (row) => (
                <Button size="sm" variant="ghost" onClick={() => setForgetting(row)}>
                  Forget
                </Button>
              ),
            },
          ]}
        />
      )}
      {forgetting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setForgetting(null))}
          resourceName={forgetting.host}
          resourceKind="host"
          actionLabel="Forget host keys"
          description="Do this only when you know the host changed its keys on purpose."
          consequences={[`Every recorded key of ${forgetting.host}:${forgetting.port} is forgotten.`, "The next fetch trusts whatever key the host presents and records it again."]}
          onConfirm={async () => {
            await api.post(`/orgs/${org?.id}/git-host-keys/forget`, { host: forgetting.host, port: forgetting.port, confirm: forgetting.host })
            notify.success(`Forgot the keys of ${forgetting.host}`)
            setForgetting(null)
            await invalidate(key)
          }}
        />
      ) : null}
    </Section>
  )
}

export function InstanceRegistryScreen() {
  return (
    <>
      <PageHeader title="Registry" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission permission="instance:servers" title="You can’t manage the registry." reason="Instance admins manage it.">
          <ManagedRegistrySettings />
        </RequireInstancePermission>
      </SettingsBody>
    </>
  )
}

function ManagedRegistrySettings() {
  const registry = useApi<ManagedRegistry>("/instance/registry")
  const servers = useApi<Server[]>("/servers")
  const [gc, setGc] = useState<RegistryGcPlan | null>(null)
  const [planning, setPlanning] = useState(false)
  if (registry.error && !registry.data) return <LoadError error={registry.error} onRetry={() => registry.reload()} what="the registry" />
  const data = registry.data
  if (!data) return <SkeletonLines lines={6} label="Loading the registry…" />
  const result = data.gc_result && typeof data.gc_result === "object" ? (data.gc_result as { deleted_tags?: unknown[]; error?: string }) : null
  return (
    <>
      <Section id="registry-status" title="Status" layout="aside" description="Builds push here unless an organization uses an external registry.">
        <div className={styles.panel}>
          <DetailList
            termWidth="9rem"
            items={[
              { term: "State", value: data.last_error ? <Status tone="danger" label="Not working" /> : data.enabled ? <Status tone={data.address ? "success" : "pending"} label={data.address ? "Running" : "Starting"} /> : <Status tone="idle" label="Off" /> },
              { term: "Address", value: data.address ? <span className="mono">{data.address}</span> : "—" },
              { term: "Runs on", value: data.running_on ?? "—" },
              { term: "Certificate", value: data.tls_not_after ? `Valid until ${formatDateTime(data.tls_not_after)}` : "—" },
              { term: "Last check", value: formatRelative(data.ensured_at) },
              { term: "Garbage collection", value: data.gc_started_at ? "Running now" : data.gc_finished_at ? `${formatRelative(data.gc_finished_at)}${result?.deleted_tags ? ` · ${result.deleted_tags.length} tags deleted` : ""}` : "Never" },
            ]}
          />
          {data.last_error ? <Notice tone="danger" title="Last error">{data.last_error}</Notice> : null}
          <div className={styles.toolbar}>
            <Button
              onClick={async () => {
                try {
                  await api.post("/instance/registry/ensure")
                  notify.success("Checking the registry")
                  await registry.reload()
                } catch (caught) {
                  notify.error("Couldn’t check the registry", { description: errorMessage(caught) })
                }
              }}
            >
              Check now
            </Button>
            <Button
              disabled={Boolean(data.gc_started_at) || planning}
              onClick={async () => {
                setPlanning(true)
                try {
                  setGc(await apiFetch<RegistryGcPlan>("/instance/registry/gc"))
                } catch (caught) {
                  notify.error("Couldn’t plan the garbage collection", { description: errorMessage(caught) })
                } finally {
                  setPlanning(false)
                }
              }}
            >
              Run garbage collection…
            </Button>
          </div>
        </div>
      </Section>
      <ManagedRegistryForm key={`${data.enabled}-${data.server_id}-${data.port}`} data={data} servers={servers.data ?? []} />
      <TaskDialog
        open={gc !== null}
        onOpenChange={(open) => (open ? undefined : setGc(null))}
        size="lg"
        title="Run garbage collection?"
        description={gc?.delete.length ? `${gc.delete.length} tags no deploy can use anymore are deleted, then their layers.` : "Nothing to delete right now."}
        submitLabel="Delete them"
        submitDisabled={!gc?.delete.length}
        onSubmit={async () => {
          const job = await api.post<QueuedJob>("/instance/registry/gc")
          notify.success("Garbage collection started", { description: `Job ${job.job_id.slice(0, 8)}` })
          await registry.reload()
        }}
      >
        {gc?.delete.length ? (
          <ul className={styles.panel} aria-label="Tags to delete">
            {gc.delete.slice(0, 200).map((tag) => (
              <li key={tag} className="mono">
                {tag}
              </li>
            ))}
            {gc.delete.length > 200 ? <li className={styles.muted}>and {gc.delete.length - 200} more</li> : null}
          </ul>
        ) : null}
      </TaskDialog>
    </>
  )
}

function ManagedRegistryForm({ data, servers }: { data: ManagedRegistry; servers: Server[] }) {
  const [enabled, setEnabled] = useState(data.enabled)
  const [serverId, setServerId] = useState(data.server_id ?? "control")
  const [port, setPort] = useState<number | null>(data.port)
  const dirty = enabled !== data.enabled || serverId !== (data.server_id ?? "control") || port !== data.port
  return (
    <Section id="registry-placement" title="Placement" description="Moving it doesn’t move stored images; the next deploys rebuild them." layout="aside">
      <form
        className={styles.panel}
        onSubmit={async (event) => {
          event.preventDefault()
          try {
            await api.put("/instance/registry", { enabled, server_id: serverId === "control" ? null : serverId, port })
            notify.success("Registry saved")
            await invalidate("/instance/registry")
          } catch (caught) {
            notify.error("Couldn’t save", { description: errorMessage(caught) })
          }
        }}
      >
        <SwitchField label="Run Kubeify’s registry" checked={enabled} onCheckedChange={(checked: boolean) => setEnabled(checked)} />
        <FormField label="Server">
          <SelectInput options={[{ value: "control", label: "The control-plane host" }, ...servers.filter((server) => !server.removed_at).map((server) => ({ value: server.id, label: server.name }))]} value={serverId} onValueChange={(value) => setServerId(value ?? "control")} />
        </FormField>
        <FormField label="Port" description="On the server’s private-network address.">
          <NumberField value={port} onValueChange={(value: number | null) => setPort(value)} min={1} max={65535} format={{ useGrouping: false }} />
        </FormField>
        <div>
          <Button type="submit" variant="primary" disabled={!dirty}>
            Save
          </Button>
        </div>
      </form>
    </Section>
  )
}

export function OperationsScreen() {
  const { permissions } = useWorkspace()
  const audit = permissions.data?.instance_permissions.includes("instance:audit")
  return (
    <>
      <PageHeader title="Terminals and logs" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission permission="instance:settings" title="You can’t change these settings." reason="Instance admins change them.">
          <OperationsSettingsForm />
        </RequireInstancePermission>
        {audit ? <SessionList path="/instance/terminal-sessions" title="Host shell sessions" /> : null}
      </SettingsBody>
    </>
  )
}

function OperationsSettingsForm() {
  const settings = useApi<OperationsSettings>("/instance/operations")
  if (settings.error && !settings.data) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="the settings" />
  if (!settings.data) return <SkeletonLines lines={5} label="Loading settings…" />
  return <OperationsForm key={JSON.stringify(settings.data)} data={settings.data} />
}

function OperationsForm({ data }: { data: OperationsSettings }) {
  const [form, setForm] = useState(data)
  const set = (patch: Partial<OperationsSettings>) => setForm((current) => ({ ...current, ...patch }))
  const dirty = JSON.stringify(form) !== JSON.stringify(data)
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        try {
          await api.put("/instance/operations", form)
          notify.success("Saved")
          await invalidate("/instance/operations")
        } catch (caught) {
          notify.error("Couldn’t save", { description: errorMessage(caught) })
        }
      }}
    >
      <Section id="host-shell" title="Host shells" description="A root shell on a server, from the browser, for instance admins after confirming it’s them." layout="aside">
        <SwitchField label="Allow host shells" checked={form.host_shell_enabled} onCheckedChange={(checked: boolean) => set({ host_shell_enabled: checked })} />
      </Section>
      <Section id="recording" title="Session recording" description="Records terminal output (encrypted) for later review. Off by default." layout="aside">
        <div className={styles.panel}>
          <SwitchField label="Record terminal sessions" checked={form.terminal_recording} onCheckedChange={(checked: boolean) => set({ terminal_recording: checked })} />
          <FormField label="Keep recordings (days)">
            <NumberField value={form.terminal_recording_retention_days} onValueChange={(value: number | null) => set({ terminal_recording_retention_days: value ?? 30 })} min={1} max={3650} disabled={!form.terminal_recording} />
          </FormField>
        </div>
      </Section>
      <Section id="log-retention" title="Container logs" description="Defaults; a resource can lower them." layout="aside">
        <div className={styles.panel}>
          <FormField label="Keep logs (days)">
            <NumberField value={form.log_retention_days} onValueChange={(value: number | null) => set({ log_retention_days: value ?? 7 })} min={1} max={90} />
          </FormField>
          <FormField label="Size cap per resource (MB)">
            <NumberField
              value={Math.round(form.log_max_bytes_per_resource / 1024 ** 2)}
              onValueChange={(value: number | null) => set({ log_max_bytes_per_resource: (value ?? 1024) * 1024 ** 2 })}
              min={1}
              format={{ useGrouping: false }}
            />
          </FormField>
          <div>
            <Button type="submit" variant="primary" disabled={!dirty}>
              Save
            </Button>
          </div>
        </div>
      </Section>
    </form>
  )
}

export function TerminalSessionsScreen() {
  const { org } = useWorkspace()
  return (
    <>
      <PageHeader title="Security" trail={trail} />
      <SettingsBody>
        <NeedsPermission permission="audit:read">{org ? <SessionList path={`/orgs/${org.id}/terminal-sessions`} title="Container terminals" /> : null}</NeedsPermission>
      </SettingsBody>
    </>
  )
}

function SessionList({ path, title }: { path: string; title: string }) {
  const sessions = useApi<ItemList<TerminalSession>>(path)
  const [open, setOpen] = useState<TerminalSession | null>(null)
  return (
    <Section id={`sessions-${title}`} title={title} description="Who opened what, when; recordings when turned on">
      {sessions.error ? (
        <LoadError error={sessions.error} onRetry={() => sessions.reload()} what="sessions" />
      ) : (
        <DataTable<TerminalSession>
          label={title}
          rows={sessions.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={sessions.loading && !sessions.data}
          empty="No sessions yet."
          onRowSelect={setOpen}
          columns={[
            { key: "who", header: "Who", cell: (row) => row.user_label },
            { key: "target", header: "Target", cell: (row) => row.container ?? "Host", mono: true, muted: true },
            { key: "when", header: "Opened", cell: (row) => formatDateTime(row.started_at), muted: true, hideOnNarrow: true },
            { key: "state", header: "State", cell: (row) => <SessionState session={row} /> },
            { key: "took", header: "Length", cell: (row) => sessionLength(row), align: "end", muted: true, hideOnNarrow: true },
            { key: "from", header: "From", cell: (row) => row.ip ?? "—", mono: true, muted: true, hideOnNarrow: true },
            { key: "recorded", header: "Recording", cell: (row) => (row.recorded ? "Recorded" : "—"), muted: true },
          ]}
        />
      )}
      {open ? <SessionPanel session={open} onClose={() => setOpen(null)} /> : null}
    </Section>
  )
}

function SessionState({ session }: { session: TerminalSession }) {
  if (session.state === "open") return <Status tone="progress" label="Open" />
  return <Status tone="idle" label={`Closed${session.exit_code !== null && session.exit_code !== undefined ? `, exit ${session.exit_code}` : ""}`} />
}

function sessionLength(session: TerminalSession) {
  return `${Math.round(session.duration_seconds / 60)} min`
}

function SessionPanel({ session, onClose }: { session: TerminalSession; onClose: () => void }) {
  const cast = useApi<string>(session.recorded ? `/terminal-sessions/${session.id}/recording` : null)
  return (
    <SidePanel open onOpenChange={(next) => (next ? undefined : onClose())} title="Terminal session">
      <div className={styles.panel}>
        <DetailList
          label="Session"
          items={[
            { term: "Who", value: session.user_label },
            { term: "Target", value: session.container ? <span className="mono">{session.container}</span> : "Host" },
            { term: "Opened", value: formatDateTime(session.started_at) },
            { term: "State", value: <SessionState session={session} /> },
            { term: "Length", value: sessionLength(session) },
            { term: "From", value: session.ip ? <span className="mono">{session.ip}</span> : "—" },
          ]}
        />
        {!session.recorded ? (
          <p className={styles.reason}>Not recorded. Recording was off when this session opened.</p>
        ) : cast.error ? (
          <LoadError error={cast.error} onRetry={() => cast.reload()} what="the recording" />
        ) : typeof cast.data !== "string" ? (
          <SkeletonLines lines={6} label="Loading the recording…" />
        ) : (
          <div className={styles.terminal}>
            <RecordingPlayer cast={cast.data} target={[session.user_label, session.container ?? "host"]} />
            <p className={styles.note}>Reading the recording is audited.</p>
          </div>
        )}
      </div>
    </SidePanel>
  )
}
