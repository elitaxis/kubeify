"use client"

import { Toggle, ToggleGroup } from "@ui-sdk/react/toggle"
import { Plus, X } from "lucide-react"
import { useMemo, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { FormField, LabelsInput, NumberField, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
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
        <Notice title="You can read these settings but not change them.">Changing deploy controls needs settings:manage on this environment.</Notice>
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
    <Section id="builds" title="Builds" layout="aside" description="Builds run on a dedicated build server when you have one, else on the app’s own server.">
      {settings.error && !settings.data ? (
        <LoadError error={settings.error} onRetry={() => settings.reload()} what="the build settings" />
      ) : !settings.data ? (
        <SkeletonLines lines={1} label="Loading build settings…" />
      ) : (
        <SwitchField
          label="Require a build server"
          description="Builds wait for a dedicated build server and never run on the servers that run your apps."
          checked={!settings.data.builds_on_app_servers}
          disabled={!canEdit || pending}
          onCheckedChange={async (checked: boolean) => {
            setPending(true)
            try {
              await api.put(path, { builds_on_app_servers: !checked })
              notify.success(checked ? "Builds here now need a build server" : "Builds here may run on the app’s server")
              await invalidate(path)
            } catch (caught) {
              notify.error("Couldn’t save the build settings", { description: errorMessage(caught) })
            } finally {
              setPending(false)
            }
          }}
        />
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
    <Section id="protection" title="Protection" layout="aside" description="Deploys and rollbacks into a protected environment wait for approval. The requester can’t approve their own deploy.">
      {protection.error && !protection.data ? (
        <LoadError error={protection.error} onRetry={() => protection.reload()} what="the protection settings" />
      ) : !protection.data ? (
        <SkeletonLines lines={5} label="Loading protection…" />
      ) : (
        <ProtectionForm key={JSON.stringify(protection.data)} data={protection.data} roles={roles.data?.items ?? []} path={path} environment={environment} canEdit={canEdit} />
      )}
    </Section>
  )
}

function ProtectionForm({ data, roles, path, environment, canEdit }: { data: ProtectionView; roles: Role[]; path: string; environment: Environment; canEdit: boolean }) {
  const [isProtected, setProtected] = useState(data.protected)
  const [required, setRequired] = useState<number | null>(data.required_approvals)
  const [role, setRole] = useState<string>(data.approver_role_missing ? "missing" : (data.approver_role?.id ?? "any"))
  const [ttl, setTtl] = useState(String(data.request_ttl_seconds))
  const [supersede, setSupersede] = useState(data.supersede_pending)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [pending, setPending] = useState(false)

  const approverRoles = roles.filter((item) => item.permissions.includes("deploy:approve"))
  const roleOptions = [
    { value: "any", label: "Anyone who can approve deploys" },
    ...approverRoles.map((item) => ({ value: item.id, label: item.builtin ? `${item.name} or above` : `${item.name} (custom)` })),
    ...(data.approver_role_missing ? [{ value: "missing", label: "Deleted role", disabled: true }] : []),
  ]
  const ttlOptions = [...new Set([...lifetimes, data.request_ttl_seconds])].sort((a, b) => a - b).map((value) => ({ value: String(value), label: durationLabel(value) }))
  const body = {
    protected: isProtected,
    required_approvals: required ?? 1,
    approver_role_id: role === "any" || role === "missing" ? null : role,
    request_ttl_seconds: Number(ttl),
    supersede_pending: supersede,
  }
  const dirty =
    body.protected !== data.protected ||
    body.required_approvals !== data.required_approvals ||
    (role !== "missing" && body.approver_role_id !== (data.approver_role?.id ?? null)) ||
    body.request_ttl_seconds !== data.request_ttl_seconds ||
    body.supersede_pending !== data.supersede_pending

  return (
    <form
      className={styles.form}
      aria-label="Protection"
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        setPending(true)
        try {
          await api.put(path, role === "missing" ? { ...body, approver_role_id: undefined } : body)
          notify.success(isProtected ? `${environment.name} needs approval to deploy` : `${environment.name} deploys without approval`)
          await invalidate(path, `/projects/${environment.project_id}`)
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) notify.error("Couldn’t save protection", { description: errorMessage(caught) })
        } finally {
          setPending(false)
        }
      }}
    >
      {data.approver_role_missing ? (
        <Notice tone="warning" title="The approver role was deleted.">Nobody can approve deploys here until you choose another approver role.</Notice>
      ) : null}
      <SwitchField label="Require approval to deploy" description="Applies to deploys and rollbacks. Restart, stop, start and scale never wait." checked={isProtected} onCheckedChange={(checked: boolean) => setProtected(checked)} disabled={!canEdit} />
      <div className={styles.formRow}>
        <FormField label="Approvals needed" description="Distinct people, 1–10." error={errors.required_approvals} disabled={!canEdit || !isProtected}>
          <NumberField value={required} onValueChange={(value: number | null) => setRequired(value)} min={1} max={10} disabled={!canEdit || !isProtected} />
        </FormField>
        <FormField label="Who can approve" error={errors.approver_role_id} disabled={!canEdit || !isProtected}>
          <SelectInput options={roleOptions} value={role} onValueChange={(value) => setRole(value ?? "any")} disabled={!canEdit || !isProtected} />
        </FormField>
      </div>
      <FormField label="Requests expire after" error={errors.request_ttl_seconds} disabled={!canEdit || !isProtected}>
        <SelectInput options={ttlOptions} value={ttl} onValueChange={(value) => setTtl(value ?? "86400")} disabled={!canEdit || !isProtected} />
      </FormField>
      <SwitchField
        label="Newer requests replace older ones"
        description="A new deploy request for a resource cancels its older open requests, so approvers only see the latest."
        checked={supersede}
        onCheckedChange={(checked: boolean) => setSupersede(checked)}
        disabled={!canEdit || !isProtected}
      />
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save protection
          </Button>
        </div>
      ) : null}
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
      notify.success(enabled ? `${window.name} is on` : `${window.name} is off`)
      await invalidate(path)
    } catch (caught) {
      notify.error("Couldn’t change the freeze window", { description: errorMessage(caught) })
    }
  }

  return (
    <Section
      id="freeze-windows"
      title="Freeze windows"
      layout="aside"
      description="Times when new releases (deploy, redeploy, rollback) are refused. Restart, stop and scale still work. Approved requests wait for the freeze to end."
    >
      <div className={styles.form}>
        {frozen ? (
          <Notice tone="warning" title={`Frozen until ${formatWhen(frozen.frozen_until)}`} live>
            {frozen.name}
            {frozen.reason ? `: ${frozen.reason}` : ""}
          </Notice>
        ) : null}
        {list.error && !list.data ? (
          <LoadError error={list.error} onRetry={() => list.reload()} what="freeze windows" />
        ) : (
          <DataTable<FreezeWindow>
            label="Freeze windows"
            rows={list.data?.items ?? []}
            rowKey={(row) => row.id}
            loading={!list.data}
            empty="No freeze windows. Deploys are allowed at any time."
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
            <Button onClick={() => setEditing("new")}>
              <Plus aria-hidden="true" />
              Add freeze window
            </Button>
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
          description="Deploys are no longer refused during this window."
          confirmLabel="Delete freeze window"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/freeze-windows/${deleting.id}`)
            notify.success(`Deleted ${deleting.name}`)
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

function FreezeWindowDialog({ environment, window, onClose, onSaved }: { environment: Environment; window: FreezeWindow | null; onClose: () => void; onSaved: () => Promise<void> }) {
  const schedule = window?.schedule
  const [name, setName] = useState(window?.name ?? "")
  const [reason, setReason] = useState(window?.reason ?? "")
  const [kind, setKind] = useState<"one_off" | "recurring">(schedule?.kind ?? "recurring")
  const [starts, setStarts] = useState(schedule?.kind === "one_off" ? localInput(schedule.starts_at) : "")
  const [ends, setEnds] = useState(schedule?.kind === "one_off" ? localInput(schedule.ends_at) : "")
  const [days, setDays] = useState<Weekday[]>(schedule?.kind === "recurring" ? schedule.weekdays : ["fri"])
  const [startTime, setStartTime] = useState(schedule?.kind === "recurring" ? schedule.start_time : "18:00")
  const [hours, setHours] = useState<number | null>(schedule?.kind === "recurring" ? Math.floor(schedule.duration_minutes / 60) : 62)
  const [minutes, setMinutes] = useState<number | null>(schedule?.kind === "recurring" ? schedule.duration_minutes % 60 : 0)
  const [zone, setZone] = useState<string | null>(schedule?.kind === "recurring" ? schedule.timezone : browserZone())
  const [errors, setErrors] = useState<Record<string, string>>({})
  const zones = useMemo(() => timeZones().map((value) => ({ value, label: value })), [])

  const build = (): FreezeSchedule | null => {
    if (kind === "one_off") {
      const a = new Date(starts)
      const b = new Date(ends)
      if (Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return null
      return { kind: "one_off", starts_at: a.toISOString(), ends_at: b.toISOString() }
    }
    return { kind: "recurring", timezone: zone ?? "UTC", weekdays: days, start_time: startTime, duration_minutes: (hours ?? 0) * 60 + (minutes ?? 0) }
  }

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={window ? `Edit ${window.name}` : "Add freeze window"}
      description={`Deploys to ${environment.name} are refused while it’s active, except by people allowed to override a freeze (with a reason).`}
      submitLabel={window ? "Save" : "Add freeze window"}
      onSubmit={async () => {
        setErrors({})
        const built = build()
        if (!built) {
          setErrors({ starts_at: "Enter a start and an end." })
          return false
        }
        const body = { name: name.trim(), reason: reason.trim(), schedule: built }
        try {
          if (window) await api.patch(`/freeze-windows/${window.id}`, body)
          else await api.post(`/environments/${environment.id}/freeze-windows`, body)
          notify.success(window ? `Saved ${body.name}` : `Added ${body.name}`)
          await onSaved()
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return false
        }
      }}
    >
      <FormField label="Name" error={errors.name}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} placeholder="Weekend freeze" required maxLength={100} />
      </FormField>
      <FormField label="Reason" description="Shown to anyone whose deploy is refused." error={errors.reason}>
        <TextInput value={reason} onValueChange={(value: string) => setReason(value)} placeholder="No releases while the on-call team is off" maxLength={500} />
      </FormField>
      <Segmented
        aria-label="Repeats"
        value={kind}
        onValueChange={(value) => setKind(value as "one_off" | "recurring")}
        options={[
          { value: "recurring", label: "Weekly" },
          { value: "one_off", label: "One-off" },
        ]}
      />
      {kind === "one_off" ? (
        <div className={styles.formRow}>
          <FormField label="Starts" description="In your time zone." error={errors.starts_at}>
            <TextInput type="datetime-local" value={starts} onValueChange={(value: string) => setStarts(value)} required />
          </FormField>
          <FormField label="Ends" error={errors.ends_at}>
            <TextInput type="datetime-local" value={ends} onValueChange={(value: string) => setEnds(value)} required />
          </FormField>
        </div>
      ) : (
        <>
          <fieldset className={styles.days}>
            <legend>Starts on</legend>
            <ToggleGroup multiple aria-label="Weekdays" value={days} onValueChange={(value) => setDays(value as Weekday[])} className={styles.inline}>
              {weekdays.map((day) => (
                <Toggle key={day.value} value={day.value} className={styles.day}>
                  <span aria-hidden="true">{day.short}</span>
                  <span className="visually-hidden">{day.label}</span>
                </Toggle>
              ))}
            </ToggleGroup>
          </fieldset>
          {errors.weekdays ? <p className={styles.note}>{errors.weekdays}</p> : null}
          <div className={styles.formRow}>
            <FormField label="Start time" error={errors.start_time}>
              <TextInput type="time" value={startTime} onValueChange={(value: string) => setStartTime(value)} required />
            </FormField>
            <FormField label="Hours" error={errors.duration_minutes}>
              <NumberField value={hours} onValueChange={(value: number | null) => setHours(value)} min={0} max={168} />
            </FormField>
            <FormField label="Minutes">
              <NumberField value={minutes} onValueChange={(value: number | null) => setMinutes(value)} min={0} max={59} step={15} />
            </FormField>
          </div>
          <FormField label="Time zone" description="Start times follow this zone, including daylight saving changes." error={errors.timezone}>
            <ComboInput options={zones} value={zone} onValueChange={setZone} placeholder="Europe/Berlin" />
          </FormField>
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
        <AllowedSourcesForm key={JSON.stringify(sources.data)} data={sources.data} path={path} canEdit={canEdit} />
      )}
    </Section>
  )
}

interface RuleDraft extends RepositoryRule {
  id: string
}

function AllowedSourcesForm({ data, path, canEdit }: { data: AllowedSources; path: string; canEdit: boolean }) {
  const [restrictRepos, setRestrictRepos] = useState(Boolean(data.restrict_repositories))
  const [rules, setRules] = useState<RuleDraft[]>(() => (data.repositories ?? []).map((rule, index) => ({ ...rule, branches: rule.branches ?? [], id: `r${index}` })))
  const [forks, setForks] = useState(Boolean(data.allow_fork_pull_requests))
  const [restrictImages, setRestrictImages] = useState(Boolean(data.restrict_images))
  const [images, setImages] = useState<string[]>(data.images ?? [])
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [pending, setPending] = useState(false)

  const body: AllowedSources = {
    restrict_repositories: restrictRepos,
    repositories: rules.filter((rule) => rule.repository.trim()).map((rule) => ({ repository: rule.repository.trim(), branches: rule.branches })),
    allow_fork_pull_requests: forks,
    restrict_images: restrictImages,
    images,
  }
  const initial: AllowedSources = {
    restrict_repositories: Boolean(data.restrict_repositories),
    repositories: (data.repositories ?? []).map((rule) => ({ repository: rule.repository, branches: rule.branches ?? [] })),
    allow_fork_pull_requests: Boolean(data.allow_fork_pull_requests),
    restrict_images: Boolean(data.restrict_images),
    images: data.images ?? [],
  }
  const dirty = JSON.stringify(body) !== JSON.stringify(initial)
  const update = (id: string, patch: Partial<RuleDraft>) => setRules((current) => current.map((rule) => (rule.id === id ? { ...rule, ...patch } : rule)))

  return (
    <form
      className={styles.form}
      aria-label="Allowed sources"
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        setPending(true)
        try {
          await api.put(path, body)
          notify.success("Allowed sources saved")
          await invalidate(path)
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (Object.keys(byField).length === 0) notify.error("Couldn’t save allowed sources", { description: errorMessage(caught) })
        } finally {
          setPending(false)
        }
      }}
    >
      <SwitchField
        label="Only listed repositories"
        description="Builds and GitHub deploys from other repositories or branches are refused."
        checked={restrictRepos}
        onCheckedChange={(checked: boolean) => setRestrictRepos(checked)}
        disabled={!canEdit}
      />
      {restrictRepos ? (
        <>
          {rules.length === 0 ? <p className={styles.muted}>No repositories listed yet: nothing built from a repository can deploy.</p> : null}
          <ul className={styles.rules} aria-label="Repository rules">
            {rules.map((rule, index) => (
              <li key={rule.id} className={styles.rule}>
                <FormField label="Repository" error={errors.repository ?? errors[`${index}`]} disabled={!canEdit}>
                  <TextInput mono value={rule.repository} onValueChange={(value: string) => update(rule.id, { repository: value })} placeholder="acme/* or github.com/acme/api" disabled={!canEdit} />
                </FormField>
                <FormField label="Branches" description="Empty: any branch. Globs like release/*." disabled={!canEdit}>
                  <LabelsInput defaultValue={rule.branches ?? []} onValueChange={(branches) => update(rule.id, { branches })} placeholder="main release/*" disabled={!canEdit} />
                </FormField>
                {canEdit ? (
                  <Button variant="ghost" iconOnly aria-label={`Remove rule ${rule.repository || index + 1}`} onClick={() => setRules((current) => current.filter((item) => item.id !== rule.id))}>
                    <X aria-hidden="true" />
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
          {canEdit ? (
            <div>
              <Button size="sm" onClick={() => setRules((current) => [...current, { id: `n${Date.now()}`, repository: "", branches: [] }])}>
                <Plus aria-hidden="true" />
                Add repository
              </Button>
            </div>
          ) : null}
        </>
      ) : null}
      <SwitchField
        label="Allow pull requests from forks"
        description="Fork pull requests run code from outside your organization on your servers. They never receive secrets."
        checked={forks}
        onCheckedChange={(checked: boolean) => setForks(checked)}
        disabled={!canEdit}
      />
      <SwitchField label="Only listed images" description="Applies to pulled images, including compose services’ images." checked={restrictImages} onCheckedChange={(checked: boolean) => setRestrictImages(checked)} disabled={!canEdit} />
      {restrictImages ? (
        <FormField label="Image patterns" description="Globs like ghcr.io/acme/*, nginx. managed means Kubeify’s registry." error={errors.images} disabled={!canEdit}>
          <LabelsInput defaultValue={images} onValueChange={setImages} placeholder="ghcr.io/acme/* managed" disabled={!canEdit} />
        </FormField>
      ) : null}
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save allowed sources
          </Button>
        </div>
      ) : null}
    </form>
  )
}
