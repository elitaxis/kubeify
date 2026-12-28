import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { Status, StatusDot } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import formStyles from "@/components/ui/forms.module.css"
import { api } from "@/lib/api"
import type { Resource, Server } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime } from "@/lib/format"
import { resourceLink } from "@/features/resources/pages"
import { pathErrors } from "@/features/resources/spec-fields"
import { EnvironmentPicker, ResourceSelect, type Place } from "./pickers"
import { volumesOf } from "./schedules"
import { engineLabel, restoreStatus, running, sentence, sourceWords, type Backup, type Restore, type RestoreMode, type RestoreRequest } from "./model"
import styles from "./backups.module.css"

const REDIS = new Set(["redis", "valkey"])
// Typed to restore a volume or Redis backup over live data without a safety backup (the server checks it).
const NO_SAFETY_PHRASE = "no safety backup"

// What replacing the data does to the running resource, in the order it happens.
export function downtimeLines(backup: Pick<Backup, "source" | "engine" | "method" | "kubernetes">, kubernetes: boolean): string[] {
  const lines = ["Nothing changes until Kubeify has checked that the backup is intact."]
  if (backup.method === "snapshot") {
    lines.push("A safety snapshot is taken, then the storage is replaced by one restored from this snapshot.")
    lines.push("Apps using this storage are stopped during the restore.")
    return lines
  }
  const claim = backup.source === "volume" || REDIS.has(backup.engine ?? "")
  if (claim && kubernetes) {
    lines.push("Apps using this storage are stopped before the backup is downloaded and started again afterwards.")
  } else if (claim) {
    lines.push("The app stops while its data is rewritten, then starts again.")
  } else {
    lines.push("Existing tables or collections in the running database are dropped and replaced. Apps may see errors until it finishes.")
  }
  return lines
}

interface RestoreTargetResource {
  id: string
  slug: string
  name: string
}

// The resource picked to restore into, with the volumes to choose from.
interface PickedTarget extends RestoreTargetResource {
  kind: Resource["kind"]
  volumes: string[]
}

// The API nests the new resource's fields; the place is asked as project, then environment.
function errorsFor(error: unknown) {
  const byPath = pathErrors(error)
  return { ...byPath, place: byPath["new/environment_id"], name: byPath["new/name"] ?? byPath.name, server_id: byPath["new/server_id"], target: byPath.target_resource_id }
}

export interface RestoreDialogProps {
  backup: Backup
  // Kubernetes mode of the backup's environment (decides the downtime wording).
  kubernetes: boolean
  onClose: () => void
}

export function RestoreDialog({ backup, kubernetes, onClose }: RestoreDialogProps) {
  const source = useApi<Resource>(backup.resource_id ? `/resources/${backup.resource_id}` : null)
  const servers = useApi<Server[]>("/servers")
  const snapshot = backup.method === "snapshot"
  const isVolume = backup.source === "volume"
  const stored = backup.copies.filter((copy) => copy.status === "stored")
  const live = source.data && !source.data.deleted_at ? source.data : null

  // How the backup was made can be refused, and has no field here.
  const [methodError, setMethodError] = useState<string | undefined>()
  const form = useAppForm({
    // Empty server and destination: Kubeify chooses.
    defaultValues: {
      mode: null as RestoreMode | null,
      confirm: "",
      safety_backup: true,
      confirm_no_safety_backup: "",
      place: { projectId: null, environmentId: null } as Place,
      name: `${backup.resource_name}-restored`,
      server_id: "",
      target: null as PickedTarget | null,
      target_volume: null as string | null,
      destination_id: "",
    },
    onSubmit: async ({ value }) => {
      if (!value.mode) return
      const body: RestoreRequest = { mode: value.mode, destination_id: value.destination_id || null }
      if (value.mode === "same" || value.mode === "other") {
        body.confirm = value.confirm.trim()
        body.safety_backup = value.safety_backup
        if (needsNoSafetyPhrase) body.confirm_no_safety_backup = value.confirm_no_safety_backup.trim()
      }
      if (value.mode === "other") {
        body.target_resource_id = value.target?.id ?? null
        if (isVolume) body.target_volume = value.target_volume
      }
      if (value.mode === "new") {
        body.new = { environment_id: snapshot ? (live?.environment_id ?? "") : (value.place.environmentId ?? ""), name: value.name.trim(), server_id: value.server_id || null }
      }
      try {
        const restore = await api.post<Restore>(`/backups/${backup.id}/restore`, body)
        await invalidate(`/backups/${backup.id}`, "/resources")
        setStarted(restore)
      } catch (caught) {
        setMethodError(pathErrors(caught).method)
        throw caught
      }
    },
  })
  const { mode, confirm: typed, safety_backup: safety, confirm_no_safety_backup: noSafetyTyped, place, name, target, target_volume: targetVolume } = useSelector(form.store, (state) => state.values)
  const [started, setStarted] = useState<Restore | null>(null)

  const options = useMemo(() => {
    const out: { value: RestoreMode; label: string; description: string; disabled?: boolean }[] = []
    out.push({
      value: "same",
      label: "Replace this resource’s data",
      description: live ? `Overwrites ${live.name} with this backup.` : "The resource it came from no longer exists.",
      disabled: !live,
    })
    out.push({
      value: "new",
      label: isVolume ? "Restore into new storage" : "Restore into a new database",
      description: isVolume
        ? "Creates a new storage volume. Only in Kubernetes environments."
        : `Creates a ${engineLabel(backup.engine ?? "database")} database of the same version, in any environment and on any server.`,
      disabled: snapshot && !live,
    })
    if (!snapshot) {
      out.push({ value: "other", label: "Restore into another resource", description: isVolume ? "Replaces the data in another app’s storage volume." : "Replaces the data of another database of the same type, in any environment." })
    }
    return out
  }, [live, isVolume, snapshot, backup.engine])

  const confirmTarget: RestoreTargetResource | null = mode === "same" ? live : mode === "other" ? target : null
  // The one volume the safety backup reads and the restore overwrites.
  const overwritten = isVolume ? (mode === "same" ? (backup.volume ?? null) : mode === "other" ? targetVolume : null) : null
  // Replaced in place: without a safety backup the current data is gone for good.
  const unrecoverable = !snapshot && (isVolume || REDIS.has(backup.engine ?? ""))
  const needsNoSafetyPhrase = Boolean(confirmTarget) && unrecoverable && !safety
  const armed =
    mode === "new"
      ? Boolean((snapshot ? live?.environment_id : place.environmentId) && name.trim())
      : Boolean(confirmTarget && typed.trim() === confirmTarget.slug && (!isVolume || mode === "same" || targetVolume) && (!needsNoSafetyPhrase || noSafetyTyped.trim() === NO_SAFETY_PHRASE))

  if (started) return <RestoreProgress restore={started} onClose={onClose} />

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={`Restore ${backup.resource_name}`}
      description={`${sourceWords(backup)} from ${formatDateTime(backup.created_at)}.`}
      submitLabel={mode === "new" ? "Restore into new resource" : "Restore and replace data"}
      submitDisabled={!armed}
      onSubmit={() => (mode && armed ? submitDialog(form, { errorsFor, keepOpen: true }) : false)}
    >
      <form.AppField
        name="mode"
        listeners={{
          onChange: () => {
            form.setFieldValue("confirm", "")
            form.setErrorMap({ onSubmit: { fields: {} } })
            setMethodError(undefined)
          },
        }}
      >
        {(field) => <field.Radio label="Where to" name="restore-mode" options={options} />}
      </form.AppField>

      {mode === "new" ? (
        <div className={styles.choice}>
          {snapshot ? (
            <p className={styles.muted}>Snapshots restore only within their own environment.</p>
          ) : (
            <form.AppField name="place">
              {(field) => <EnvironmentPicker value={field.state.value} onChange={(next) => field.handleChange(next)} environmentError={field.state.meta.errors[0]} />}
            </form.AppField>
          )}
          <div className={styles.formRow}>
            <form.AppField name="name">{(field) => <field.Text label="Name" mono name="restore-name" spellCheck={false} />}</form.AppField>
            {isVolume ? null : (
              <form.AppField name="server_id">
                {(field) => (
                  <field.Select
                    label="Server"
                    description="Leave empty to let Kubeify place it."
                    options={[{ value: "", label: "Let Kubeify choose" }, ...(servers.data ?? []).filter((server) => !server.removed_at).map((server) => ({ value: server.id, label: server.name }))]}
                  />
                )}
              </form.AppField>
            )}
          </div>
          <p className={styles.note}>Nothing existing is overwritten.</p>
        </div>
      ) : null}

      {mode === "other" ? (
        <div className={styles.choice}>
          <EnvironmentPicker
            value={place}
            onChange={(next) => {
              form.setFieldValue("place", next)
              form.setFieldValue("target", null)
              form.setFieldValue("confirm", "")
            }}
          />
          <form.AppField name="target">
            {(field) => (
              <ResourceSelect
                label={isVolume ? "App or storage" : "Database"}
                environmentId={place.environmentId}
                value={target?.id ?? null}
                onChange={(resource) => {
                  const volumes = resource ? volumesOf(resource) : []
                  field.handleChange(resource ? { id: resource.id, slug: resource.slug, name: resource.name, kind: resource.kind, volumes } : null)
                  form.setFieldValue("target_volume", volumes[0] ?? null)
                  form.setFieldValue("confirm", "")
                }}
                filter={isVolume ? (resource) => volumesOf(resource).length > 0 : (resource) => resource.kind === "database"}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.AppField>
          {isVolume && target && target.kind !== "volume" ? (
            <form.AppField name="target_volume">{(field) => <field.Select label="Storage volume" options={target.volumes.map((volume) => ({ value: volume, label: volume }))} />}</form.AppField>
          ) : null}
        </div>
      ) : null}

      {confirmTarget ? (
        <div className={styles.choice}>
          <Notice tone="danger" title={`${confirmTarget.name}’s current data is replaced.`}>
            {mode === "same" ? "Everything saved since this backup is lost, unless you keep the safety backup below." : "Its data is overwritten with the backup of another resource."}
            {overwritten ? (
              <>
                {" "}
                Storage volume <span className={styles.mono}>{overwritten}</span> is overwritten.
              </>
            ) : null}
          </Notice>
          <ul className={styles.affected}>
            {downtimeLines(backup, kubernetes).map((line) => (
              <li key={line}>
                <StatusDot tone="warning" />
                <span>{line}</span>
              </li>
            ))}
          </ul>
          <form.AppField name="safety_backup">
            {(field) => (
              <field.Checkbox label={snapshot ? "Take a safety snapshot first" : "Back up the current data first"} description="Recommended. If the restore isn’t what you wanted, you can restore this copy." />
            )}
          </form.AppField>
          {needsNoSafetyPhrase ? (
            <form.AppField name="confirm_no_safety_backup">
              {(field) => (
                <field.Text
                  label={`Type ${NO_SAFETY_PHRASE} to restore without a safety backup`}
                  description={`This replaces the data of ${confirmTarget.name} for good. Without a safety backup nothing can bring it back.`}
                  mono
                  name="restore-no-safety"
                  spellCheck={false}
                  autoCapitalize="off"
                />
              )}
            </form.AppField>
          ) : null}
          <form.AppField name="confirm">
            {(field) => <field.Text label={`Type ${confirmTarget.slug} to confirm`} description="The restore is recorded in the audit log." mono name="restore-confirm" spellCheck={false} autoCapitalize="off" />}
          </form.AppField>
        </div>
      ) : null}

      {mode && !snapshot && stored.length > 1 ? (
        <form.AppField name="destination_id">
          {(field) => (
            <field.Select
              label="Read from"
              description="By default Kubeify uses the best copy the server can reach."
              options={[{ value: "", label: "Best copy" }, ...stored.map((copy) => ({ value: copy.destination_id, label: copy.destination_name ?? copy.destination_id }))]}
            />
          )}
        </form.AppField>
      ) : null}
      {methodError ? (
        <p className={formStyles.error} role="alert">
          {methodError}
        </p>
      ) : null}
    </TaskDialog>
  )
}

function stepTone(state: string): "success" | "progress" | "danger" | "idle" {
  if (state === "succeeded") return "success"
  if (state === "running") return "progress"
  if (state === "failed") return "danger"
  return "idle"
}

function stepNote(state: string): string {
  if (state === "succeeded") return " (done)"
  if (state === "running") return " (current)"
  if (state === "skipped") return " (skipped)"
  if (state === "failed") return " (failed)"
  if (state === "cancelled") return " (cancelled)"
  return ""
}

// Follows GET /backup-restores/{id} until it ends; failures show the server's error verbatim.
export function RestoreProgress({ restore: initial, onClose }: { restore: Restore; onClose: () => void }) {
  const key = `/backup-restores/${initial.id}`
  const state = useApi<Restore>(key)
  const restore = state.data ?? initial
  const active = running(restore.status)
  usePolling(active ? key : null, 2000)
  const status = restoreStatus(restore.status)
  useEffect(() => {
    if (restore.status === "succeeded" || restore.status === "failed") void invalidate("/resources", "/backups", "/backup-restores")
  }, [restore.status])
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (open) return
        if (active) notify.info("The restore keeps running", { description: "Its result shows in the backup’s restores." })
        onClose()
      }}
      title={`Restoring into ${restore.target_resource_name}`}
      description={`Started ${formatDateTime(restore.created_at)}.`}
      submitLabel="Close"
      footer={<DialogDone label={active ? "Close, keep it running" : "Done"} variant={active ? "secondary" : "primary"} />}
    >
      <div className={styles.stack}>
        <Status tone={status.tone} label={status.label} live />
        <ol className={styles.steps} aria-label="Restore progress">
          {restore.steps.map((step) => (
            <li key={step.key} data-current={step.state === "running" || undefined} data-skipped={step.state === "skipped" || undefined}>
              <StatusDot tone={stepTone(step.state)} />
              <span>{step.title}</span>
              <span className="visually-hidden">{stepNote(step.state)}</span>
            </li>
          ))}
        </ol>
        {restore.recovery ? (
          <Notice tone="warning" title="The original storage is already replaced. Kubeify keeps retrying to finish the restore.">
            {sentence(restore.recovery)} The app stays stopped until the restored storage is in place.
          </Notice>
        ) : null}
        {restore.error ? <pre className={styles.error}>{restore.error}</pre> : null}
        {restore.status === "succeeded" && restore.target_resource_id ? (
          <p className={styles.muted}>
            <Link className="link" {...resourceLink(restore.target_resource_id)}>
              Open {restore.target_resource_name}
            </Link>
            {restore.safety_backup_id ? " · A safety backup of the previous data was kept." : null}
          </p>
        ) : null}
      </div>
    </TaskDialog>
  )
}
