import { useSelector } from "@tanstack/react-form"
import { useSearch } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { showFieldErrors, submitDialog, useAppForm, useFilters } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import formStyles from "@/components/ui/forms.module.css"
import { isNotFound, LoadError, NotFoundNotice } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { Resource } from "@/lib/api/types"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { usePermissions } from "@/lib/workspace"
import { kindLabel } from "@/features/resources/model"
import { resourceLink } from "@/features/resources/pages"
import { useKubernetes } from "@/features/resources/kubernetes"
import { pathErrors } from "@/features/resources/spec-fields"
import { useNow } from "@/lib/clock"
import { RestoresTable } from "./backup-detail"
import { NoDestinationNotice, useDestinations } from "./destinations"
import { BackupsTable } from "./history"
import {
  backupRoutes,
  healthByResource,
  healthLine,
  lastTest,
  running,
  type Backup,
  type BackupList,
  type BackupMethod,
  type Destination,
  type Policy,
  type PolicyList,
  type RestoreList,
  type SourceKind,
} from "./model"
import { canBackUp, SchedulesSection, SNAPSHOT_NOTE, volumesOf } from "./schedules"
import styles from "./backups.module.css"

const statusFilters = [
  { value: "", label: "Any status" },
  { value: "succeeded", label: "Stored" },
  { value: "partial", label: "Missing a copy" },
  { value: "failed", label: "Failed" },
  { value: "running", label: "Running" },
]

export function ResourceBackupsScreen({ resourceId }: { resourceId: string }) {
  const search = useSearch({ from: "/_app/backups/resources/$resourceId" })
  const resource = useApi<Resource>(`/resources/${resourceId}`)
  const r = resource.data
  const perms = usePermissions({ orgId: r?.org_id, projectId: r?.project_id, environmentId: r?.environment_id })
  const destinations = useDestinations(r ? { kind: "org", orgId: r.org_id } : null)
  const policies = useApi<PolicyList>(r ? `/resources/${resourceId}/backup-policies` : null)
  const [{ status, policyId }, setFilter] = useFilters({ status: "", policyId: "" })
  const [pages, setPages] = useState<Backup[][]>([])
  const historyKey = r ? apiKey(`/resources/${resourceId}/backups`, { limit: 50, status: status || undefined, policy_id: policyId || undefined }) : null
  const history = useApi<BackupList>(historyKey)
  const restores = useApi<RestoreList>(r ? `/resources/${resourceId}/restores` : null)
  const k8s = useKubernetes(resourceId)
  const now = useNow(30_000)
  const [creating, setCreating] = useState(search.new === "1")
  const [backingUp, setBackingUp] = useState(false)
  const busy = history.data?.items.some((item) => running(item.status)) ?? false
  usePolling(historyKey, busy ? 3000 : 30_000)
  usePolling(r ? `/resources/${resourceId}/backup-policies` : null, busy ? 5000 : 60_000)

  const rows = useMemo(() => [...(history.data?.items ?? []), ...pages.flat()], [history.data, pages])
  const nextBefore = pages.length ? null : history.data?.next_before
  const loadMore = async (before: string) => {
    const page = await api.get<BackupList>(`/resources/${resourceId}/backups`, { query: { limit: 50, before, status: status || undefined, policy_id: policyId || undefined } })
    setPages((current) => [...current, page.items])
  }

  if (!r) {
    const missing = isNotFound(resource.error)
    return (
      <>
        <PageHeader title={missing ? "Resource not found" : "Backups"} trail={missing ? [{ label: "Backups", link: backupRoutes.overview }] : undefined} />
        {resource.error ? missing ? <NotFoundNotice link={backupRoutes.overview} label="Go to Backups" /> : <LoadError error={resource.error} onRetry={() => resource.reload()} what="this resource" /> : <SkeletonLines lines={6} label="Loading…" />}
      </>
    )
  }

  const health = healthByResource(history.data?.items ?? [])[0]
  const line = health ? healthLine(health, now || undefined) : { tone: "idle" as const, label: "Never backed up" }
  const backupable = canBackUp(r)
  const policyName = (id: string | null | undefined) => policies.data?.items.find((policy) => policy.id === id)?.name
  const orgDestinations = destinations.data?.items ?? []
  // Archives need somewhere to go. Until there is a destination, the page is one step: add one. (Kubernetes CSI
  // snapshots stay in the cluster, so a Kubernetes resource keeps the whole page and the notice.)
  const needsDestination = backupable && !k8s.kubernetes && Boolean(destinations.data) && orgDestinations.length === 0
  const hasHistory = (history.data?.items.length ?? 0) > 0 || Boolean(status || policyId)
  const hasRestores = (restores.data?.items.length ?? 0) > 0

  return (
    <>
      <PageHeader
        title={r.name}
        trail={[{ label: "Backups", link: backupRoutes.overview }]}
        status={<Status tone={line.tone} label={line.label} />}
        meta={
          <>
            <span>{kindLabel[r.kind]}</span>
            <Link className="link" {...resourceLink(r.id)}>
              Open {r.name}
            </Link>
            {k8s.kubernetes ? <span className="hide-narrow">Kubernetes</span> : null}
          </>
        }
        actions={
          perms.can("backup:create") && backupable && !needsDestination ? (
            <Button variant="primary" onClick={() => setBackingUp(true)} pending={busy}>
              Back up now
            </Button>
          ) : undefined
        }
      />
      <div className={styles.page}>
        {!backupable ? (
          <Notice title="Nothing to back up here.">This app has no storage of its own. Back up shared storage from its own page.</Notice>
        ) : needsDestination ? (
          <EmptyState
            id="needs-destination"
            title="Add a destination first"
            action={
              perms.can("provider:manage")
                ? { label: "Add destination", link: backupRoutes.addDestination }
                : { label: "Add destination", unavailableReason: "Ask an organization admin to add one." }
            }
          >
            Backups of {r.name} need somewhere to go: S3-compatible storage, an SFTP server or a local folder.
          </EmptyState>
        ) : destinations.data && orgDestinations.length === 0 ? (
          <NoDestinationNotice canManage={perms.can("provider:manage")} />
        ) : null}
        {needsDestination ? null : policies.error ? (
          <LoadError error={policies.error} onRetry={() => policies.reload()} what="schedules" />
        ) : backupable ? (
          <SchedulesSection
            resource={r}
            policies={policies.data?.items ?? []}
            loading={policies.loading && !policies.data}
            destinations={orgDestinations}
            kubernetes={k8s.kubernetes}
            canManage={perms.can("backup:manage")}
            canRun={perms.can("backup:create")}
            now={now || undefined}
            creating={creating}
            onCreatingChange={setCreating}
          />
        ) : null}
        {needsDestination && !hasHistory ? null : (
        <Section
          id="history"
          title="Backups"
          description="Newest first. Open one to restore it."
          actions={
            <div className={styles.filters}>
              <SelectInput aria-label="Status" options={statusFilters} value={status} onValueChange={(value) => { setFilter("status", value ?? ""); setPages([]) }} />
              {policies.data && policies.data.items.length > 0 ? (
                <SelectInput
                  aria-label="Schedule"
                  options={[{ value: "", label: "Any schedule" }, ...policies.data.items.map((policy) => ({ value: policy.id, label: policy.name }))]}
                  value={policyId}
                  onValueChange={(value) => { setFilter("policyId", value ?? ""); setPages([]) }}
                />
              ) : null}
            </div>
          }
        >
          {history.error ? (
            <LoadError error={history.error} onRetry={() => history.reload()} what="backups" />
          ) : (
            <BackupsTable
              label={`Backups of ${r.name}`}
              rows={rows}
              loading={history.loading && !history.data}
              now={now || undefined}
              policyName={policyName}
              empty={status || policyId ? "No backups match." : "No backups yet."}
              footer={
                nextBefore ? (
                  <Button size="sm" variant="ghost" onClick={() => void loadMore(nextBefore)}>
                    Show older
                  </Button>
                ) : undefined
              }
            />
          )}
        </Section>
        )}
        {needsDestination && !hasRestores ? null : (
          <Section id="restores" title="Restores into this resource" description={restores.data?.items.length ? String(restores.data.items.length) : undefined}>
            {restores.error ? <LoadError error={restores.error} onRetry={() => restores.reload()} what="restores" /> : <RestoresTable rows={restores.data?.items ?? []} loading={restores.loading && !restores.data} now={now || undefined} empty="Nothing restored into it yet." showBackup />}
          </Section>
        )}
      </div>
      {backingUp ? <BackUpNowDialog resource={r} destinations={orgDestinations} policies={policies.data?.items ?? []} kubernetes={k8s.kubernetes} onClose={() => setBackingUp(false)} /> : null}
    </>
  )
}

export function BackUpNowDialog({ resource, destinations, policies, kubernetes, onClose }: { resource: Resource; destinations: readonly Destination[]; policies: readonly Policy[]; kubernetes: boolean; onClose: () => void }) {
  const volumes = volumesOf(resource)
  const fromPolicy = policies.find((policy) => policy.method === "archive")
  // Kept from when it opened: schedules and destinations behind the dialog are polled.
  const [defaultValues] = useState(() => ({
    source: (resource.kind === "database" ? "database" : "volume") as SourceKind,
    volume: (resource.kind === "database" ? "data" : (volumes[0] ?? null)) as string | null,
    method: "archive" as BackupMethod,
    destination_ids: fromPolicy?.destination_ids.filter((id) => destinations.some((item) => item.id === id)) ?? (destinations.length === 1 ? [destinations[0]!.id] : []),
    restore_test: false,
  }))
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      await api.post(`/resources/${resource.id}/backups`, {
        source: value.source,
        volume: value.source === "volume" && resource.kind !== "volume" ? value.volume : null,
        method: value.source === "volume" ? value.method : "archive",
        destination_ids: snapshot ? undefined : value.destination_ids,
        restore_test: snapshot ? false : value.restore_test,
      })
      announce(`Backing up ${resource.name}`)
      await invalidate(`/resources/${resource.id}/backups`, `/resources/${resource.id}/backup-policies`)
    },
  })
  const { source, method, destination_ids: chosen } = useSelector(form.store, (state) => state.values)
  const snapshot = source === "volume" && method === "snapshot"
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title={`Back up ${resource.name} now`}
      description="Not part of a schedule, so nothing deletes it automatically. Delete it when you no longer need it."
      submitLabel="Back up now"
      onSubmit={() => {
        if (!snapshot && chosen.length === 0) {
          showFieldErrors(form, { destination_ids: "Choose at least one destination." })
          return false
        }
        return submitDialog(form, { errorsFor: pathErrors })
      }}
    >
      {resource.kind === "database" ? (
        <form.AppField name="source">
          {(field) => (
            <field.Segments
              label="What to back up"
              options={[
                { value: "database", label: "Database export" },
                { value: "volume", label: "Copy of the files" },
              ]}
            />
          )}
        </form.AppField>
      ) : resource.kind !== "volume" ? (
        <form.AppField name="volume">{(field) => <field.Select label="Storage volume" options={volumes.map((name) => ({ value: name, label: name }))} />}</form.AppField>
      ) : null}
      {source === "volume" && kubernetes ? (
        <form.AppField name="method">
          {(field) => (
            <field.Segments
              label="Method"
              description={snapshot ? SNAPSHOT_NOTE : "Compressed, encrypted and written to your destinations."}
              options={[
                { value: "archive", label: "Copy of the files" },
                { value: "snapshot", label: "Cluster snapshot" },
              ]}
            />
          )}
        </form.AppField>
      ) : null}
      {snapshot ? null : (
        <fieldset className={styles.fieldset}>
          <legend className={styles.legend}>Destinations</legend>
          <div className={styles.checks}>
            {destinations.map((destination) => {
              const test = lastTest(destination)
              return (
                <CheckboxField
                  key={destination.id}
                  label={destination.name}
                  description={test.label}
                  checked={chosen.includes(destination.id)}
                  onCheckedChange={(checked) => form.setFieldValue("destination_ids", (current) => (checked ? [...current, destination.id] : current.filter((id) => id !== destination.id)))}
                />
              )
            })}
          </div>
          <form.AppField name="destination_ids">
            {(field) =>
              field.state.meta.errors[0] ? (
                <p className={formStyles.error} role="alert">
                  {field.state.meta.errors[0]}
                </p>
              ) : null
            }
          </form.AppField>
        </fieldset>
      )}
      {snapshot ? null : <form.AppField name="restore_test">{(field) => <field.Switch label="Test it afterwards" description="Restores it into a temporary copy to check that it opens." />}</form.AppField>}
    </TaskDialog>
  )
}
