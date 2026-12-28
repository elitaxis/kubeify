import { useSelector } from "@tanstack/react-form"
import { Toggle, ToggleGroup } from "@ui-sdk/react/toggle"
import { X } from "lucide-react"
import { useMemo, useState } from "react"
import { saveForm, showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { FieldRow, FormField, LabelsInput, Segmented, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { AllowedSources, Environment, EnvironmentBuildSettings, FreezeSchedule, FreezeWindow, FreezeWindowList, ItemList, ProtectionView, RepositoryRule, Role, Weekday } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { durationLabel, formatRange, formatWhen, weekdays } from "./model"
import { QuotaSection } from "./quota"
import styles from "./controls.module.css"

export function DeployControls({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  return (
    <div>
      {!canEdit ? (
        <Notice title="You can read these settings but not change them.">Ask an organization admin to change them.</Notice>
      ) : null}
      <ProtectionSection environment={environment} canEdit={canEdit} />
      <FreezeWindowsSection environment={environment} canEdit={canEdit} />
      <AllowedSourcesSection environment={environment} canEdit={canEdit} />
      <BuildsSection environment={environment} canEdit={canEdit} />
      <QuotaSection path={`/environments/${environment.id}/quota`} scopeLabel="environment" canEdit={canEdit} />
    </div>
  )
}

// Where builds run (n54): on a dedicated build server when one is online, else on the app's own server, unless this
// environment requires a build server. The API keeps the older name, builds_on_app_servers, which is the opposite.
function BuildsSection({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const path = `/environments/${environment.id}/build-settings`
  const settings = useApi<EnvironmentBuildSettings>(path)
  const [pending, setPending] = useState(false)
  return (
    <Section id="builds" title="Builds" layout="aside" description="Builds use a dedicated build server when one is online, otherwise the app’s own server.">
      {settings.error && !settings.data ? (
        <LoadError error={settings.error} onRetry={() => settings.reload()} what="the build settings" />
      ) : !settings.data ? (
        <SkeletonLines lines={1} label="Loading build settings…" />
      ) : (
        <div className={styles.form}>
        <SwitchField
          label="Require a build server"
          description="Builds wait for a build server instead of running on the servers that run your apps."
          checked={!settings.data.builds_on_app_servers}
          disabled={!canEdit || pending}
          onCheckedChange={async (checked: boolean) => {
            setPending(true)
            try {
              await api.put(path, { builds_on_app_servers: !checked })
              announce(checked ? "Builds here now need a build server" : "Builds here may run on the app’s server")
              await invalidate(path)
            } catch (caught) {
              notify.error("Couldn’t save the build settings", { description: errorMessage(caught) })
            } finally {
              setPending(false)
            }
          }}
        />
        </div>
      )}
    </Section>
  )
}

const lifetimes = [3600, 4 * 3600, 86_400, 3 * 86_400, 7 * 86_400, 30 * 86_400]

function ProtectionSection({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const path = `/environments/${environment.id}/protection`
  const protection = useApi<ProtectionView>(path)
  const roles = useApi<ItemList<Role>>(`/orgs/${environment.org_id}/roles`)
  return (
    <Section id="protection" title="Protection" layout="aside" description="Have someone approve deploys before they start.">
      {protection.error && !protection.data ? (
        <LoadError error={protection.error} onRetry={() => protection.reload()} what="the protection settings" />
      ) : !protection.data ? (
        <SkeletonLines lines={5} label="Loading protection…" />
      ) : (
        <KeepDraft version={JSON.stringify(protection.data)}><ProtectionForm data={protection.data} roles={roles.data?.items ?? []} path={path} environment={environment} canEdit={canEdit} /></KeepDraft>
      )}
    </Section>
  )
}

interface ProtectionDraft {
  protected: boolean
  required_approvals: number | null
  // A role's ID, "any", or "missing" when the stored role was deleted.
  approver_role_id: string
  request_ttl_seconds: string
  supersede_pending: boolean
}

function protectionOf(draft: ProtectionDraft) {
  const role = draft.approver_role_id
  return {
    protected: draft.protected,
    required_approvals: draft.required_approvals ?? 1,
    approver_role_id: role === "any" || role === "missing" ? null : role,
    request_ttl_seconds: Number(draft.request_ttl_seconds),
    supersede_pending: draft.supersede_pending,
  }
}

function ProtectionForm({ data, roles, path, environment, canEdit }: { data: ProtectionView; roles: Role[]; path: string; environment: Environment; canEdit: boolean }) {
  const form = useAppForm({
    defaultValues: {
      protected: data.protected,
      required_approvals: data.required_approvals as number | null,
      approver_role_id: data.approver_role_missing ? "missing" : (data.approver_role?.id ?? "any"),
      request_ttl_seconds: String(data.request_ttl_seconds),
      supersede_pending: data.supersede_pending,
    },
    onSubmit: async ({ value }) => {
      const body = protectionOf(value)
      await api.put(path, value.approver_role_id === "missing" ? { ...body, approver_role_id: undefined } : body)
      void invalidate(path, `/projects/${environment.project_id}`)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)

  const approverRoles = roles.filter((item) => item.permissions.includes("deploy:approve"))
  const roleOptions = [
    { value: "any", label: "Anyone who can approve deploys" },
    ...approverRoles.map((item) => ({ value: item.id, label: item.builtin ? `${item.name} or above` : `${item.name} (custom)` })),
    ...(data.approver_role_missing ? [{ value: "missing", label: "Deleted role", disabled: true }] : []),
  ]
  const ttlOptions = [...new Set([...lifetimes, data.request_ttl_seconds])].sort((a, b) => a - b).map((value) => ({ value: String(value), label: durationLabel(value) }))
  const body = protectionOf(values)
  const locked = !canEdit || !values.protected
  const dirty =
    body.protected !== data.protected ||
    body.required_approvals !== data.required_approvals ||
    (values.approver_role_id !== "missing" && body.approver_role_id !== (data.approver_role?.id ?? null)) ||
    body.request_ttl_seconds !== data.request_ttl_seconds ||
    body.supersede_pending !== data.supersede_pending

  return (
    <form className={styles.form} aria-label="Protection" onSubmit={saveForm(form)}>
      {data.approver_role_missing ? (
        <Notice tone="warning" title="The approver role was deleted.">Nobody can approve deploys here until you choose who can approve.</Notice>
      ) : null}
      <form.AppField name="protected">
        {(field) => <field.Switch label="Require approval to deploy" description="Applies to deploys and rollbacks. Restart, stop, start and scale never wait." disabled={!canEdit} />}
      </form.AppField>
      <FieldRow className={styles.pairWide}>
        <form.AppField name="required_approvals">
          {(field) => <field.Number label="Approvals needed" description="Different people, 1 to 10. You can’t approve your own deploy." min={1} max={10} disabled={locked} />}
        </form.AppField>
        <form.AppField name="approver_role_id">{(field) => <field.Select label="Who can approve" fallback="any" options={roleOptions} disabled={locked} />}</form.AppField>
      </FieldRow>
      <form.AppField name="request_ttl_seconds">{(field) => <field.Select label="Requests expire after" fallback="86400" options={ttlOptions} disabled={locked} />}</form.AppField>
      <form.AppField name="supersede_pending">
        {(field) => (
          <field.Switch
            label="Newer requests replace older ones"
            description="A new request for the same app or database cancels its older open ones, so approvers only see the latest."
            disabled={locked}
          />
        )}
      </form.AppField>
      <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} primary saveLabel="Save protection" />
    </form>
  )
}

function describeSchedule(schedule: FreezeSchedule | null | undefined): string {
  if (!schedule) return "—"
  if (schedule.kind === "one_off") return `${formatWhen(schedule.starts_at)} → ${formatWhen(schedule.ends_at)}`
  const days = weekdays.filter((day) => schedule.weekdays.includes(day.value)).map((day) => day.short)
  const hours = Math.floor(schedule.duration_minutes / 60)
  const minutes = schedule.duration_minutes % 60
  const length = [hours ? `${hours} h` : "", minutes ? `${minutes} min` : ""].filter(Boolean).join(" ")
  return `${days.join(", ") || "No days"} at ${schedule.start_time} for ${length} (${schedule.timezone})`
}

function FreezeWindowsSection({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const path = `/environments/${environment.id}/freeze-windows`
  const list = useApi<FreezeWindowList>(path)
  const [editing, setEditing] = useState<FreezeWindow | "new" | null>(null)
  const [deleting, setDeleting] = useState<FreezeWindow | null>(null)
  const frozen = list.data?.frozen

  const setEnabled = async (window: FreezeWindow, enabled: boolean) => {
    try {
      await api.patch(`/freeze-windows/${window.id}`, { enabled })
      announce(enabled ? `${window.name} is on` : `${window.name} is off`)
      await invalidate(path)
    } catch (caught) {
      notify.error("Couldn’t change the deploy freeze", { description: errorMessage(caught) })
    }
  }

  return (
    <Section
      id="freeze-windows"
      title="Deploy freezes"
      layout="aside"
      description="Times when deploys, redeploys and rollbacks are blocked. Restart, stop and scale still work, and approved requests wait for the freeze to end."
    >
      <div className={styles.form}>
        {frozen ? (
          <Notice tone="warning" title={`Frozen until ${formatWhen(frozen.frozen_until)}`} live>
            {frozen.name}
            {frozen.reason ? `: ${frozen.reason}` : ""}
          </Notice>
        ) : null}
        {list.error && !list.data ? (
          <LoadError error={list.error} onRetry={() => list.reload()} what="deploy freezes" />
        ) : (
          <DataTable<FreezeWindow>
            label="Deploy freezes"
            rows={list.data?.items ?? []}
            rowKey={(row) => row.id}
            loading={!list.data}
            empty="No deploy freezes. Deploys are allowed at any time."
            columns={[
              { key: "name", header: "Name", cell: (row) => <StackedCell primary={row.name} secondary={describeSchedule(row.schedule)} hideSecondaryOnNarrow /> },
              {
                key: "status",
                header: "Status",
                cell: (row) =>
                  !row.enabled ? (
                    <Status tone="idle" label="Off" />
                  ) : row.active ? (
                    <Status tone="warning" label="Active now" detail={row.next_ends_at ? `until ${formatWhen(row.next_ends_at)}` : undefined} />
                  ) : row.next_starts_at ? (
                    <Status tone="idle" label={`Next: ${formatRange(row.next_starts_at, row.next_ends_at)}`} />
                  ) : (
                    <Status tone="idle" label="Nothing coming up" />
                  ),
              },
              ...(canEdit
                ? [
                    {
                      key: "actions",
                      header: "",
                      align: "end" as const,
                      width: "3rem",
                      cell: (row: FreezeWindow) => (
                        <ActionMenu
                          label={`Actions for ${row.name}`}
                          items={[
                            { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                            { id: "toggle", label: row.enabled ? "Turn off" : "Turn on", onSelect: () => void setEnabled(row, !row.enabled) },
                            { id: "delete", label: "Delete…", danger: true, separated: true, onSelect: () => setDeleting(row) },
                          ]}
                        />
                      ),
                    },
                  ]
                : []),
            ]}
          />
        )}
        {canEdit ? (
          <div className={styles.actions}>
            <Button onClick={() => setEditing("new")}>Add deploy freeze</Button>
          </div>
        ) : null}
      </div>
      {editing ? (
        <FreezeWindowDialog
          key={editing === "new" ? "new" : editing.id}
          environment={environment}
          window={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => invalidate(path)}
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Delete ${deleting.name}?`}
          description="Deploys are no longer blocked during this freeze."
          confirmLabel="Delete deploy freeze"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/freeze-windows/${deleting.id}`)
            announce(`Deleted ${deleting.name}`)
            setDeleting(null)
            await invalidate(path)
          }}
        />
      ) : null}
    </Section>
  )
}

function localInput(value: string | null | undefined): string {
  if (!value) return ""
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function browserZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"
  } catch {
    return "UTC"
  }
}

function timeZones(): string[] {
  try {
    return Intl.supportedValuesOf("timeZone")
  } catch {
    return ["UTC"]
  }
}

interface FreezeDraft {
  kind: FreezeSchedule["kind"]
  starts_at: string
  ends_at: string
  weekdays: Weekday[]
  start_time: string
  hours: number | null
  minutes: number | null
  timezone: string | null
}

// Null without a start and an end.
function scheduleOf(draft: FreezeDraft): FreezeSchedule | null {
  if (draft.kind === "one_off") {
    const a = new Date(draft.starts_at)
    const b = new Date(draft.ends_at)
    if (Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return null
    return { kind: "one_off", starts_at: a.toISOString(), ends_at: b.toISOString() }
  }
  return { kind: "recurring", timezone: draft.timezone ?? "UTC", weekdays: draft.weekdays, start_time: draft.start_time, duration_minutes: (draft.hours ?? 0) * 60 + (draft.minutes ?? 0) }
}

// The length is one number for the API and two fields here: what's wrong with it shows at the hours.
function freezeErrors(error: unknown) {
  const byField = fieldErrors(error)
  return { ...byField, hours: byField.duration_minutes }
}

function FreezeWindowDialog({ environment, window, onClose, onSaved }: { environment: Environment; window: FreezeWindow | null; onClose: () => void; onSaved: () => Promise<void> }) {
  const schedule = window?.schedule
  const form = useAppForm({
    defaultValues: {
      name: window?.name ?? "",
      reason: window?.reason ?? "",
      kind: (schedule?.kind ?? "recurring") as FreezeSchedule["kind"],
      starts_at: schedule?.kind === "one_off" ? localInput(schedule.starts_at) : "",
      ends_at: schedule?.kind === "one_off" ? localInput(schedule.ends_at) : "",
      weekdays: (schedule?.kind === "recurring" ? schedule.weekdays : ["fri"]) as Weekday[],
      start_time: schedule?.kind === "recurring" ? schedule.start_time : "18:00",
      hours: (schedule?.kind === "recurring" ? Math.floor(schedule.duration_minutes / 60) : 62) as number | null,
      minutes: (schedule?.kind === "recurring" ? schedule.duration_minutes % 60 : 0) as number | null,
      timezone: (schedule?.kind === "recurring" ? schedule.timezone : browserZone()) as string | null,
    },
    onSubmit: async ({ value }) => {
      const body = { name: value.name.trim(), reason: value.reason.trim(), schedule: scheduleOf(value) }
      if (window) await api.patch(`/freeze-windows/${window.id}`, body)
      else await api.post(`/environments/${environment.id}/freeze-windows`, body)
      announce(window ? `Saved ${body.name}` : `Added ${body.name}`)
      await onSaved()
    },
  })
  const kind = useSelector(form.store, (state) => state.values.kind)
  const zones = useMemo(() => timeZones().map((value) => ({ value, label: value })), [])

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={window ? `Edit ${window.name}` : "Add deploy freeze"}
      description={`Deploys to ${environment.name} are blocked while this is active. People allowed to override a freeze can still deploy, with a reason.`}
      submitLabel={window ? "Save" : "Add deploy freeze"}
      onSubmit={() => {
        if (!scheduleOf(form.state.values)) {
          showFieldErrors(form, { starts_at: "Enter a start and an end." })
          return false
        }
        return submitDialog(form, { errorsFor: freezeErrors })
      }}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" placeholder="Weekend freeze" required maxLength={100} />}</form.AppField>
      <form.AppField name="reason">
        {(field) => <field.Text label="Reason" description="Shown to anyone whose deploy is blocked." placeholder="No releases while the on-call team is off" maxLength={500} />}
      </form.AppField>
      <form.AppField name="kind">
        {(field) => (
          <Segmented
            aria-label="Repeats"
            value={field.state.value}
            onValueChange={(value) => field.handleChange(value as FreezeSchedule["kind"])}
            options={[
              { value: "recurring", label: "Weekly" },
              { value: "one_off", label: "One-off" },
            ]}
          />
        )}
      </form.AppField>
      {kind === "one_off" ? (
        <FieldRow>
          <form.AppField name="starts_at">{(field) => <field.Text label="Starts" description="In your time zone." type="datetime-local" required />}</form.AppField>
          <form.AppField name="ends_at">{(field) => <field.Text label="Ends" type="datetime-local" required />}</form.AppField>
        </FieldRow>
      ) : (
        <>
          <form.AppField name="weekdays">
            {(field) => (
              <>
                <fieldset className={styles.days}>
                  <legend>Starts on</legend>
                  <ToggleGroup multiple aria-label="Weekdays" value={field.state.value} onValueChange={(value) => field.handleChange(value as Weekday[])} className={styles.inline}>
                    {weekdays.map((day) => (
                      <Toggle key={day.value} value={day.value} className={styles.day}>
                        <span aria-hidden="true">{day.short}</span>
                        <span className="visually-hidden">{day.label}</span>
                      </Toggle>
                    ))}
                  </ToggleGroup>
                </fieldset>
                {field.state.meta.errors[0] ? <p className={styles.note}>{field.state.meta.errors[0]}</p> : null}
              </>
            )}
          </form.AppField>
          <FieldRow>
            <form.AppField name="start_time">{(field) => <field.Text label="Start time" type="time" required />}</form.AppField>
            <form.AppField name="hours">{(field) => <field.Number label="Lasts for (hours)" min={0} max={168} />}</form.AppField>
            <form.AppField name="minutes">{(field) => <field.Number label="Plus (minutes)" min={0} max={59} step={15} />}</form.AppField>
          </FieldRow>
          <form.AppField name="timezone">
            {(field) => (
              <field.Box label="Time zone" description="Start times follow this zone, including daylight saving changes.">
                <ComboInput options={zones} value={field.state.value} onValueChange={(value) => field.handleChange(value)} placeholder="Europe/Berlin" />
              </field.Box>
            )}
          </form.AppField>
        </>
      )}
    </TaskDialog>
  )
}

function AllowedSourcesSection({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const path = `/environments/${environment.id}/allowed-sources`
  const sources = useApi<AllowedSources>(path)
  return (
    <Section id="allowed-sources" title="Allowed sources" layout="aside" description="Which repositories, branches and images may deploy here. Patterns without a host mean github.com.">
      {sources.error && !sources.data ? (
        <LoadError error={sources.error} onRetry={() => sources.reload()} what="allowed sources" />
      ) : !sources.data ? (
        <SkeletonLines lines={4} label="Loading allowed sources…" />
      ) : (
        <KeepDraft version={JSON.stringify(sources.data)}><AllowedSourcesForm data={sources.data} path={path} canEdit={canEdit} /></KeepDraft>
      )}
    </Section>
  )
}

interface RuleDraft extends RepositoryRule {
  id: string
}

interface SourcesDraft {
  restrict_repositories: boolean
  repositories: RuleDraft[]
  allow_fork_pull_requests: boolean
  restrict_images: boolean
  images: string[]
}

function sourcesOf(draft: SourcesDraft): AllowedSources {
  return {
    ...draft,
    repositories: draft.repositories.filter((rule) => rule.repository.trim()).map((rule) => ({ repository: rule.repository.trim(), branches: rule.branches })),
  }
}

function AllowedSourcesForm({ data, path, canEdit }: { data: AllowedSources; path: string; canEdit: boolean }) {
  // Told by the rule's place in the list, or for all of them: kept beside the form, which has one field for the list.
  const [ruleErrors, setRuleErrors] = useState<Record<string, string>>({})
  const form = useAppForm({
    defaultValues: {
      restrict_repositories: Boolean(data.restrict_repositories),
      repositories: (data.repositories ?? []).map((rule, index): RuleDraft => ({ ...rule, branches: rule.branches ?? [], id: `r${index}` })),
      allow_fork_pull_requests: Boolean(data.allow_fork_pull_requests),
      restrict_images: Boolean(data.restrict_images),
      images: data.images ?? [],
    },
    onSubmit: async ({ value }) => {
      setRuleErrors({})
      try {
        await api.put(path, sourcesOf(value))
      } catch (caught) {
        setRuleErrors(fieldErrors(caught))
        throw caught
      }
      void invalidate(path)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const rules = values.repositories
  const initial: AllowedSources = {
    restrict_repositories: Boolean(data.restrict_repositories),
    repositories: (data.repositories ?? []).map((rule) => ({ repository: rule.repository, branches: rule.branches ?? [] })),
    allow_fork_pull_requests: Boolean(data.allow_fork_pull_requests),
    restrict_images: Boolean(data.restrict_images),
    images: data.images ?? [],
  }
  const dirty = JSON.stringify(sourcesOf(values)) !== JSON.stringify(initial)
  const update = (id: string, patch: Partial<RuleDraft>) =>
    form.setFieldValue("repositories", (current) => current.map((rule) => (rule.id === id ? { ...rule, ...patch } : rule)))

  return (
    <form className={styles.form} aria-label="Allowed sources" onSubmit={saveForm(form)}>
      <form.AppField name="restrict_repositories">
        {(field) => <field.Switch label="Only listed repositories" description="Builds and GitHub deploys from other repositories or branches are blocked." disabled={!canEdit} />}
      </form.AppField>
      {values.restrict_repositories ? (
        <>
          {rules.length === 0 ? <p className={styles.muted}>No repositories listed yet, so nothing built from a repository can deploy.</p> : null}
          <ul className={styles.rules} aria-label="Repository rules">
            {rules.map((rule, index) => (
              <li key={rule.id} className={styles.rule}>
                <FormField label="Repository" error={ruleErrors.repository ?? ruleErrors[`${index}`]} disabled={!canEdit}>
                  <TextInput mono value={rule.repository} onValueChange={(value: string) => update(rule.id, { repository: value })} placeholder="acme/* or github.com/acme/api" disabled={!canEdit} />
                </FormField>
                <FormField label="Branches" description="Leave empty for any branch. Patterns like release/* work." disabled={!canEdit}>
                  <LabelsInput defaultValue={rule.branches ?? []} onValueChange={(branches) => update(rule.id, { branches })} placeholder="main release/*" disabled={!canEdit} />
                </FormField>
                {canEdit ? (
                  <Button variant="ghost" iconOnly aria-label={`Remove rule ${rule.repository || index + 1}`} onClick={() => form.setFieldValue("repositories", (current) => current.filter((item) => item.id !== rule.id))}>
                    <X aria-hidden="true" />
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
          {canEdit ? (
            <div>
              <Button size="sm" onClick={() => form.setFieldValue("repositories", (current) => [...current, { id: `n${Date.now()}`, repository: "", branches: [] }])}>
                Add repository
              </Button>
            </div>
          ) : null}
        </>
      ) : null}
      <form.AppField name="allow_fork_pull_requests">
        {(field) => (
          <field.Switch
            label="Allow pull requests from forks"
            description="Fork pull requests run code from outside your organization on your servers. They never receive secrets."
            disabled={!canEdit}
          />
        )}
      </form.AppField>
      <form.AppField name="restrict_images">
        {(field) => <field.Switch label="Only listed images" description="Applies to images pulled from a registry, including those used by Docker Compose apps." disabled={!canEdit} />}
      </form.AppField>
      {values.restrict_images ? (
        <form.AppField name="images">
          {(field) => (
            <field.Box label="Image patterns" description="Patterns like ghcr.io/acme/* or nginx. Use managed for images in Kubeify’s own registry." disabled={!canEdit}>
              <LabelsInput defaultValue={field.state.value} onValueChange={(images) => field.handleChange(images)} placeholder="ghcr.io/acme/* managed" disabled={!canEdit} />
            </field.Box>
          )}
        </form.AppField>
      ) : null}
      <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} primary saveLabel="Save allowed sources" />
    </form>
  )
}
