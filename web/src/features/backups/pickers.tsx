"use client"

import { useMemo } from "react"
import { FormField, SelectInput } from "@/components/ui/forms"
import type { ProjectDetail, Resource } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { kindLabel } from "@/features/resources/model"
import styles from "./backups.module.css"

export interface Place {
  projectId: string | null
  environmentId: string | null
}

// Project, then environment: the two selects every "where" question in this section uses.
export function EnvironmentPicker({ value, onChange, environmentError, disabled }: { value: Place; onChange: (next: Place) => void; environmentError?: string; disabled?: boolean }) {
  const { projects } = useWorkspace()
  const detail = useApi<ProjectDetail>(value.projectId ? `/projects/${value.projectId}` : null)
  const environments = (detail.data?.environments ?? []).filter((env) => !env.deleted_at)
  return (
    <div className={styles.formRow}>
      <FormField label="Project" disabled={disabled}>
        <SelectInput
          options={projects.map((project) => ({ value: project.id, label: project.name }))}
          value={value.projectId}
          onValueChange={(projectId) => onChange({ projectId, environmentId: null })}
          placeholder="Choose a project"
          disabled={disabled}
        />
      </FormField>
      <FormField label="Environment" error={environmentError} disabled={disabled || !value.projectId}>
        <SelectInput
          options={environments.map((env) => ({ value: env.id, label: env.protected ? `${env.name} (protected)` : env.name }))}
          value={value.environmentId}
          onValueChange={(environmentId) => onChange({ ...value, environmentId })}
          placeholder={value.projectId ? (detail.loading && !detail.data ? "Loading…" : "Choose an environment") : "Choose a project first"}
          disabled={disabled || !value.projectId}
        />
      </FormField>
    </div>
  )
}

const BACKUPABLE = new Set(["database", "app", "service", "volume"])

// A resource in an environment, filtered (same engine for restores, backupable kinds for schedules).
export function ResourceSelect({
  environmentId,
  value,
  onChange,
  filter,
  error,
  label = "Resource",
  exclude,
}: {
  environmentId: string | null
  value: string | null
  onChange: (resource: Resource | null) => void
  filter?: (resource: Resource) => boolean
  error?: string
  label?: string
  exclude?: string | null
}) {
  const list = useApi<{ items: Resource[] }>(environmentId ? `/environments/${environmentId}/resources` : null)
  const resources = useMemo(
    () => (list.data?.items ?? []).filter((item) => !item.deleted_at && BACKUPABLE.has(item.kind) && item.id !== exclude && (!filter || filter(item))),
    [list.data, filter, exclude],
  )
  return (
    <FormField label={label} error={error} disabled={!environmentId}>
      <SelectInput
        options={resources.map((item) => ({ value: item.id, label: `${item.name} · ${kindLabel[item.kind]}` }))}
        value={value}
        onValueChange={(id) => onChange(resources.find((item) => item.id === id) ?? null)}
        placeholder={!environmentId ? "Choose an environment first" : list.loading && !list.data ? "Loading…" : resources.length ? "Choose a resource" : "Nothing here fits"}
        disabled={!environmentId || resources.length === 0}
      />
    </FormField>
  )
}
