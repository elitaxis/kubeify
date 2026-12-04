"use client"

import Link from "next/link"
import { useEffect, useMemo, useState } from "react"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, RadioField, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Status, StatusDot } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import formStyles from "@/components/ui/forms.module.css"
import { api } from "@/lib/api"
import type { Resource, Server } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime } from "@/lib/format"
import { resourceHref } from "@/features/resources/model"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import { EnvironmentPicker, ResourceSelect, type Place } from "./pickers"
import { volumesOf } from "./schedules"
import { engineLabel, restoreStatus, running, sourceWords, type Backup, type Restore, type RestoreMode, type RestoreRequest } from "./model"
import styles from "./backups.module.css"

const REDIS = new Set(["redis", "valkey"])
// Typed to restore a volume or Redis backup over live data without a safety backup (the server checks it).
const NO_SAFETY_PHRASE = "no safety backup"

// What replacing the data does to the running resource, in the order it happens.
export function downtimeLines(backup: Pick<Backup, "source" | "engine" | "method" | "kubernetes">, kubernetes: boolean): string[] {
  const lines = ["Nothing is written until the backup’s checksums and encryption tags check out."]
  if (backup.method === "snapshot") {
    lines.push("A safety snapshot is taken, then the volume’s claim is replaced by one restored from this snapshot.")
    lines.push("The workloads using this volume are scaled to zero during the restore.")
    return lines
  }
  const claim = backup.source === "volume" || REDIS.has(backup.engine ?? "")
  if (claim && kubernetes) {
    lines.push("The workloads using this volume are scaled to zero during the restore, before the backup is downloaded, and scaled back afterwards.")
  } else if (claim) {
    lines.push("Its containers stop while the data volume is rewritten, then start again.")
  } else {
    lines.push(`The dump is loaded into the running database (${engineLabel(backup.engine ?? "database")}); existing tables or collections are dropped and replaced. Apps may see errors until it finishes.`)
  }
  return lines
}

interface RestoreTargetResource {
  id: string
  slug: string
  name: string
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
  const [mode, setMode] = useState<RestoreMode | null>(null)
  const [typed, setTyped] = useState("")
  const [safety, setSafety] = useState(true)
  const [noSafetyTyped, setNoSafetyTyped] = useState("")
  const [place, setPlace] = useState<Place>({ projectId: null, environmentId: null })
  const [name, setName] = useState(`${backup.resource_name}-restored`)
  const [serverId, setServerId] = useState<string | null>(null)
  const [target, setTarget] = useState<Resource | null>(null)
  const [targetVolume, setTargetVolume] = useState<string | null>(null)
  const [destinationId, setDestinationId] = useState<string | null>(null)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [started, setStarted] = useState<Restore | null>(null)

  const snapshot = backup.method === "snapshot"
  const isVolume = backup.source === "volume"
  const stored = backup.copies.filter((copy) => copy.status === "stored")
  const live = source.data && !source.data.deleted_at ? source.data : null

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
      label: isVolume ? "Restore into a new volume" : "Restore into a new database",
      description: isVolume
        ? "Creates a volume resource with its own claim. Kubernetes environments only."
        : `Creates a ${engineLabel(backup.engine ?? "database")} database of the same version, in any environment and on any server.`,
      disabled: snapshot && !live,
    })
    if (!snapshot) {
      out.push({ value: "other", label: "Restore into another resource", description: isVolume ? "Overwrites a volume of another resource." : "Overwrites another database of the same engine, in any environment." })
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
      onSubmit={async () => {
        if (!mode || !armed) return false
        const body: RestoreRequest = { mode, destination_id: destinationId }
        if (mode === "same" || mode === "other") {
          body.confirm = typed.trim()
          body.safety_backup = safety
          if (needsNoSafetyPhrase) body.confirm_no_safety_backup = noSafetyTyped.trim()
        }
        if (mode === "other") {
          body.target_resource_id = target?.id ?? null
          if (isVolume) body.target_volume = targetVolume
        }
        if (mode === "new") {
          body.new = { environment_id: snapshot ? (live?.environment_id ?? "") : (place.environmentId ?? ""), name: name.trim(), server_id: serverId }
        }
        try {
          const restore = await api.post<Restore>(`/backups/${backup.id}/restore`, body)
          await invalidate(`/backups/${backup.id}`, "/resources")
          setStarted(restore)
          return false
        } catch (caught) {
          const byPath = pathErrors(caught)
          setErrors(byPath)
          if (Object.keys(byPath).length) return false
          throw caught
        }
      }}
    >
      <RadioField
        label="Where to"
        name="restore-mode"
        options={options}
        value={mode}
        onValueChange={(value) => {
          setMode(value as RestoreMode)
          setTyped("")
          setErrors({})
        }}
      />

      {mode === "new" ? (
        <div className={styles.choice}>
          {snapshot ? (
            <p className={styles.muted}>Snapshots restore only within their own environment.</p>
          ) : (
            <EnvironmentPicker value={place} onChange={setPlace} environmentError={errors["new/environment_id"]} />
          )}
          <div className={styles.formRow}>
            <FormField label="Name" error={errors["new/name"] ?? errors.name}>
              <TextInput mono value={name} onValueChange={(value: string) => setName(value)} name="restore-name" spellCheck={false} />
            </FormField>
            {isVolume ? null : (
              <FormField label="Server" description="Leave empty to let Kubeify place it." error={errors["new/server_id"]}>
                <SelectInput
                  options={[{ value: "", label: "Choose for me" }, ...(servers.data ?? []).filter((server) => !server.removed_at).map((server) => ({ value: server.id, label: server.name }))]}
                  value={serverId ?? ""}
                  onValueChange={(value) => setServerId(value ? value : null)}
                />
              </FormField>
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
              setPlace(next)
              setTarget(null)
              setTyped("")
            }}
          />
          <ResourceSelect
            label={isVolume ? "Resource" : "Database"}
            environmentId={place.environmentId}
            value={target?.id ?? null}
            onChange={(resource) => {
              setTarget(resource)
              setTargetVolume(resource ? (volumesOf(resource)[0] ?? null) : null)
              setTyped("")
            }}
            filter={isVolume ? (resource) => volumesOf(resource).length > 0 : (resource) => resource.kind === "database"}
            error={errors.target_resource_id}
          />
          {isVolume && target && target.kind !== "volume" ? (
            <FormField label="Its volume" error={errors.target_volume}>
              <SelectInput options={volumesOf(target).map((volume) => ({ value: volume, label: volume }))} value={targetVolume} onValueChange={setTargetVolume} />
            </FormField>
          ) : null}
        </div>
      ) : null}

      {confirmTarget ? (
        <div className={styles.choice}>
          <Notice tone="danger" title={`${confirmTarget.name}’s current data is replaced.`}>
            {mode === "same" ? "Changes made since this backup are lost unless the safety backup keeps them." : "Its data is overwritten with another resource’s backup."}
            {overwritten ? (
              <>
                {" "}
                Volume <span className={styles.mono}>{overwritten}</span> is backed up first and overwritten.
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
          <CheckboxField
            label={snapshot ? "Take a safety snapshot first" : "Back up the current data first"}
            description="Recommended: if the restore isn’t what you wanted, restore the safety backup."
            checked={safety}
            onCheckedChange={setSafety}
          />
          {needsNoSafetyPhrase ? (
            <FormField
              label={`Type ${NO_SAFETY_PHRASE} to restore without a safety backup`}
              error={errors.confirm_no_safety_backup}
              description={`The current data of ${confirmTarget?.name ?? "the target"} is rewritten in place; without a safety backup nothing can bring it back.`}
            >
              <TextInput mono value={noSafetyTyped} onValueChange={(value: string) => setNoSafetyTyped(value)} name="restore-no-safety" spellCheck={false} autoCapitalize="off" />
            </FormField>
          ) : null}
          <FormField
            label={`Type ${confirmTarget.slug} to confirm`}
            error={errors.confirm}
            description={
              <>
                Enter <span className={styles.mono}>{confirmTarget.slug}</span> exactly. The restore is recorded in the audit log.
              </>
            }
          >
            <TextInput mono value={typed} onValueChange={(value: string) => setTyped(value)} name="restore-confirm" spellCheck={false} autoCapitalize="off" />
          </FormField>
        </div>
      ) : null}

      {mode && !snapshot && stored.length > 1 ? (
        <FormField label="Read from" description="Default: the best copy the target’s server can reach." error={errors.destination_id}>
          <SelectInput
            options={[{ value: "", label: "Best copy" }, ...stored.map((copy) => ({ value: copy.destination_id, label: copy.destination_name ?? copy.destination_id }))]}
            value={destinationId ?? ""}
            onValueChange={(value) => setDestinationId(value ? value : null)}
          />
        </FormField>
      ) : null}
      {errors.method ? (
        <p className={formStyles.error} role="alert">
          {errors.method}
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
          <Notice tone="warning" title="The original volume is already replaced; the restore keeps retrying to finish it.">
            {restore.recovery}. The app stays stopped until the restored volume is in place.
          </Notice>
        ) : null}
        {restore.error ? <pre className={styles.error}>{restore.error}</pre> : null}
        {restore.status === "succeeded" && restore.target_resource_id ? (
          <p className={styles.muted}>
            <Link className="link" href={resourceHref(restore.target_resource_id)}>
              Open {restore.target_resource_name}
            </Link>
            {restore.safety_backup_id ? " · A safety backup of the previous data was kept." : null}
          </p>
        ) : null}
      </div>
    </TaskDialog>
  )
}
