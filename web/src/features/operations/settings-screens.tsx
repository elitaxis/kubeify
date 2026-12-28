import { useSelector } from "@tanstack/react-form"
import { useState, type ReactNode } from "react"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Button } from "@/components/ui/button"
import { DataTable } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { NumberField, Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SidePanel } from "@/components/ui/side-panel"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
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
import { linkTo } from "@/lib/links"
import { RecordingPlayer } from "./terminal-session"
import styles from "./operations.module.css"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

// These forms say what went wrong on their save row, not at a field.
const onTheRow = () => ({})

function NeedsPermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  if (perms.loading) return <SkeletonLines lines={4} label="Checking your access…" />
  if (!perms.can(permission)) return <Notice title="You don’t have access to this.">Ask an organization admin.</Notice>
  return children
}

export function OrgRegistryScreen() {
  return (
    <>
      <PageHeader title="Image registry and Git" trail={trail} />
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
  return <KeepDraft version={JSON.stringify(registry.data)}><OrgRegistryForm data={registry.data} path={key} /></KeepDraft>
}

function OrgRegistryForm({ data, path }: { data: OrgRegistry; path: string }) {
  const saved = { mode: data.mode, external_url: data.external_url ?? "", external_username: data.external_username ?? "", external_password: "" }
  const form = useAppForm({
    defaultValues: saved,
    onSubmit: async ({ value: { mode, external_url, external_username, external_password } }) => {
      await api.put(path, mode === "managed" ? { mode } : { mode, external_url: external_url.trim(), external_username: external_username.trim(), external_password: external_password || null })
      form.setFieldValue("external_password", "")
      void invalidate(path)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = values.mode !== saved.mode || values.external_url !== saved.external_url || values.external_username !== saved.external_username || Boolean(values.external_password)
  return (
    <Section id="registry" title="Image registry" description="Where built app images are stored." layout="aside">
      <form className={styles.panel} onSubmit={saveForm(form, { errorsFor: onTheRow, note: "The next build pushes there." })}>
        <form.AppField name="mode">
          {(field) => (
            <Segmented
              aria-label="Registry"
              value={field.state.value}
              onValueChange={(value) => field.handleChange(String(value))}
              options={[
                { value: "managed", label: "Kubeify’s registry" },
                { value: "external", label: "Your own registry" },
              ]}
            />
          )}
        </form.AppField>
        {values.mode === "managed" ? (
          <p className={styles.muted}>Images stay on the private network, in the registry Kubeify runs for you.</p>
        ) : (
          <>
            <form.AppField name="external_url">
              {(field) => <field.Text label="Registry address" description="The registry’s address, with a folder if you use one." mono placeholder="ghcr.io/acme" spellCheck={false} required />}
            </form.AppField>
            <form.AppField name="external_username">{(field) => <field.Text label="Username" />}</form.AppField>
            <form.AppField name="external_password">
              {(field) => (
                <field.Text
                  label={data.has_password ? "New password or token" : "Password or token"}
                  description={data.has_password ? "A password is stored. Leave empty to keep it." : "Saved encrypted and never shown again."}
                  type="password"
                  autoComplete="new-password"
                />
              )}
            </form.AppField>
          </>
        )}
        <SaveBar dirty={dirty} pending={pending} primary />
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
    <Section id="host-keys" title="Git server keys" description="Kubeify remembers each Git server’s key the first time it connects. If the key changes, builds from that server stop until you forget the old one.">
      {keys.error ? (
        <LoadError error={keys.error} onRetry={() => keys.reload()} what="Git server keys" />
      ) : (
        <DataTable<HostKey>
          label="Git server keys"
          rows={keys.data?.items ?? []}
          rowKey={(row) => `${row.host}:${row.port}:${row.key_type}`}
          loading={keys.loading && !keys.data}
          empty="No Git servers contacted yet."
          columns={[
            { key: "host", header: "Git server", cell: (row) => (row.port === 22 ? row.host : `${row.host}:${row.port}`), mono: true },
            { key: "type", header: "Key type", cell: (row) => row.key_type, mono: true, muted: true, hideOnNarrow: true },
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
          resourceKind="Git server"
          actionLabel="Forget keys of"
          description="Do this only when you know the server changed its keys on purpose."
          consequences={[`Every recorded key of ${forgetting.host}:${forgetting.port} is forgotten.`, "The next connection trusts whatever key the server shows and remembers it again."]}
          onConfirm={async () => {
            await api.post(`/orgs/${org?.id}/git-host-keys/forget`, { host: forgetting.host, port: forgetting.port, confirm: forgetting.host })
            announce(`Forgot the keys of ${forgetting.host}`)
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
      <PageHeader title="Image registry" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission permission="instance:servers" title="You can’t manage the registry." reason="Kubeify admins manage it.">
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
      <Section id="registry-status" title="Status" layout="aside" description="Builds store images here unless an organization uses its own registry.">
        <div className={styles.panel}>
          <DetailList
            termWidth="9rem"
            items={[
              { term: "State", value: data.last_error ? <Status tone="danger" label="Not working" /> : data.enabled ? <Status tone={data.address ? "success" : "pending"} label={data.address ? "Running" : "Starting"} /> : <Status tone="idle" label="Off" /> },
              { term: "Address", value: data.address ? <span className="mono">{data.address}</span> : "—" },
              { term: "Runs on", value: data.running_on ?? "—" },
              { term: "HTTPS certificate", value: data.tls_not_after ? `Valid until ${formatDateTime(data.tls_not_after)}` : "—" },
              { term: "Last check", value: formatRelative(data.ensured_at) },
              { term: "Last clean-up", value: data.gc_started_at ? "Running now" : data.gc_finished_at ? `${formatRelative(data.gc_finished_at)}${result?.deleted_tags ? ` · ${result.deleted_tags.length} version tags deleted` : ""}` : "Never" },
            ]}
          />
          {data.last_error ? <Notice tone="danger" title="What went wrong">{data.last_error}</Notice> : null}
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
              pending={planning}
              disabledReason={data.gc_started_at ? "A clean-up is running now." : null}
              onClick={async () => {
                setPlanning(true)
                try {
                  setGc(await apiFetch<RegistryGcPlan>("/instance/registry/gc"))
                } catch (caught) {
                  notify.error("Couldn’t check what to clean up", { description: errorMessage(caught) })
                } finally {
                  setPlanning(false)
                }
              }}
            >
              Clean up old images…
            </Button>
          </div>
        </div>
      </Section>
      <KeepDraft version={`${data.enabled}-${data.server_id}-${data.port}`}><ManagedRegistryForm data={data} servers={servers.data ?? []} /></KeepDraft>
      <TaskDialog
        open={gc !== null}
        onOpenChange={(open) => (open ? undefined : setGc(null))}
        size="lg"
        title="Clean up old images?"
        description={gc?.delete.length ? `${gc.delete.length} version tags that no deploy can use anymore are deleted, then the files only they used.` : "Nothing to delete right now."}
        submitLabel="Delete old images"
        submitDisabled={!gc?.delete.length}
        onSubmit={async () => {
          await api.post<QueuedJob>("/instance/registry/gc")
          notify.success("Cleaning up old images", { description: "It runs in the background." })
          await registry.reload()
        }}
      >
        {gc?.delete.length ? (
          <ul className={styles.panel} aria-label="Version tags to delete">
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
  const saved = { enabled: data.enabled, server_id: data.server_id ?? "control", port: data.port as number | null }
  const form = useAppForm({
    defaultValues: saved,
    onSubmit: async ({ value: { enabled, server_id, port } }) => {
      await api.put("/instance/registry", { enabled, server_id: server_id === "control" ? null : server_id, port })
      void invalidate("/instance/registry")
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = values.enabled !== saved.enabled || values.server_id !== saved.server_id || values.port !== saved.port
  const choices = [{ value: "control", label: "The main Kubeify server" }, ...servers.filter((server) => !server.removed_at).map((server) => ({ value: server.id, label: server.name }))]
  return (
    <Section id="registry-placement" title="Where it runs" description="Moving it doesn’t move stored images. The next deploys build them again." layout="aside">
      <form className={styles.panel} onSubmit={saveForm(form, { errorsFor: onTheRow })}>
        <form.AppField name="enabled">{(field) => <field.Switch label="Run Kubeify’s registry" />}</form.AppField>
        <form.AppField name="server_id">{(field) => <field.Select label="Server" options={choices} fallback="control" />}</form.AppField>
        <form.AppField name="port">{(field) => <field.Number label="Port" description="On the server’s private-network address." min={1} max={65535} format={{ useGrouping: false }} />}</form.AppField>
        <SaveBar dirty={dirty} pending={saving} primary />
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
        <RequireInstancePermission permission="instance:settings" title="You can’t change these settings." reason="Kubeify admins change them.">
          <OperationsSettingsForm />
        </RequireInstancePermission>
        {audit ? <SessionList path="/instance/terminal-sessions" title="Server terminal sessions" /> : null}
      </SettingsBody>
    </>
  )
}

function OperationsSettingsForm() {
  const settings = useApi<OperationsSettings>("/instance/operations")
  if (settings.error && !settings.data) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="the settings" />
  if (!settings.data) return <SkeletonLines lines={5} label="Loading settings…" />
  return <KeepDraft version={JSON.stringify(settings.data)}><OperationsForm data={settings.data} /></KeepDraft>
}

function OperationsForm({ data }: { data: OperationsSettings }) {
  const form = useAppForm({
    defaultValues: data,
    onSubmit: async ({ value }) => {
      await api.put("/instance/operations", value)
      void invalidate("/instance/operations")
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = JSON.stringify(values) !== JSON.stringify(data)
  return (
    <form onSubmit={saveForm(form, { errorsFor: onTheRow })}>
      <Section id="host-shell" title="Server terminal" description="Full administrator access to a server from the browser, for Kubeify admins who confirm it’s them." layout="aside">
        <form.AppField name="host_shell_enabled">{(field) => <field.Switch label="Allow the server terminal" />}</form.AppField>
      </Section>
      <Section id="recording" title="Session recording" description="Records terminal output (encrypted) for later review. Off by default." layout="aside">
        <div className={styles.panel}>
          <form.AppField name="terminal_recording">{(field) => <field.Switch label="Record terminal sessions" />}</form.AppField>
          <form.AppField name="terminal_recording_retention_days">
            {(field) => (
              <field.Box label="Keep recordings">
                <NumberField unit="days" value={field.state.value} onValueChange={(value: number | null) => field.handleChange(value ?? 30)} min={1} max={3650} disabled={!values.terminal_recording} />
              </field.Box>
            )}
          </form.AppField>
        </div>
      </Section>
      <Section id="log-retention" title="App logs" description="Defaults for every app. An app can set lower limits." layout="aside">
        <div className={styles.panel}>
          <form.AppField name="log_retention_days">
            {(field) => (
              <field.Box label="Keep logs">
                <NumberField unit="days" value={field.state.value} onValueChange={(value: number | null) => field.handleChange(value ?? 7)} min={1} max={90} />
              </field.Box>
            )}
          </form.AppField>
          <form.AppField name="log_max_bytes_per_resource">
            {(field) => (
              <field.Box label="Size limit per app">
                <NumberField
                  unit="MB"
                  value={Math.round(field.state.value / 1024 ** 2)}
                  onValueChange={(value: number | null) => field.handleChange((value ?? 1024) * 1024 ** 2)}
                  min={1}
                  format={{ useGrouping: false }}
                />
              </field.Box>
            )}
          </form.AppField>
          <SaveBar dirty={dirty} pending={saving} primary />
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
        <NeedsPermission permission="audit:read">{org ? <SessionList path={`/orgs/${org.id}/terminal-sessions`} title="App terminals" /> : null}</NeedsPermission>
      </SettingsBody>
    </>
  )
}

function SessionList({ path, title }: { path: string; title: string }) {
  const sessions = useApi<ItemList<TerminalSession>>(path)
  const [open, setOpen] = useState<TerminalSession | null>(null)
  return (
    <Section id={`sessions-${title}`} title={title} description="Who opened a terminal, and when. Recordings are listed when turned on.">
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
            { key: "target", header: "Target", cell: (row) => row.container ?? "Server", mono: true, muted: true },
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
  return <Status tone="idle" label={session.exit_code ? `Closed, finished with an error (code ${session.exit_code})` : "Closed"} />
}

function sessionLength(session: TerminalSession) {
  const minutes = Math.round(session.duration_seconds / 60)
  return minutes === 1 ? "1 minute" : `${minutes} minutes`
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
            { term: "Target", value: session.container ? <span className="mono">{session.container}</span> : "Server" },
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
            <p className={styles.note}>Reading a recording is recorded in the audit log.</p>
          </div>
        )}
      </div>
    </SidePanel>
  )
}
