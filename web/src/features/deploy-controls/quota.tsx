"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, NumberField } from "@/components/ui/forms"
import { UsageMeter } from "@/components/ui/meter"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { QuotaLimits, QuotaView } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { quotaDimensions } from "./model"
import styles from "./controls.module.css"

type Draft = Record<(typeof quotaDimensions)[number]["key"], number | null>

function draftFrom(limits: QuotaLimits): Draft {
  return {
    max_resources: limits.max_resources ?? null,
    max_replicas: limits.max_replicas ?? null,
    max_cpu_millicores: limits.max_cpu_millicores ?? null,
    max_memory_mb: limits.max_memory_mb ?? null,
    max_storage_mb: limits.max_storage_mb ?? null,
  }
}

// Limits per dimension (empty: unlimited) with what's used now; one PUT saves them all.
export function QuotaSection({ path, scopeLabel, canEdit, id = "quota" }: { path: string; scopeLabel: string; canEdit: boolean; id?: string }) {
  const quota = useApi<QuotaView>(path)
  return (
    <Section
      id={id}
      title="Quota"
      layout="aside"
      description={`Limits for everything in this ${scopeLabel}. Empty means unlimited; CPU and memory count limits × replicas of running workloads.`}
    >
      {quota.error && !quota.data ? (
        <LoadError error={quota.error} onRetry={() => quota.reload()} what="the quota" />
      ) : !quota.data ? (
        <SkeletonLines lines={5} label="Loading the quota…" />
      ) : (
        <QuotaForm key={JSON.stringify(quota.data.limits)} data={quota.data} path={path} canEdit={canEdit} scopeLabel={scopeLabel} />
      )}
    </Section>
  )
}

function QuotaForm({ data, path, canEdit, scopeLabel }: { data: QuotaView; path: string; canEdit: boolean; scopeLabel: string }) {
  const initial = draftFrom(data.limits)
  const [draft, setDraft] = useState<Draft>(initial)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [pending, setPending] = useState(false)
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial)
  const hasQuota = Object.values(initial).some((value) => value !== null)

  const save = async (body: Draft, message: string) => {
    setPending(true)
    setErrors({})
    try {
      await api.put(path, body)
      notify.success(message)
      await invalidate(path)
    } catch (caught) {
      const byField = fieldErrors(caught)
      setErrors(byField)
      if (Object.keys(byField).length === 0) notify.error("Couldn’t save the quota", { description: errorMessage(caught) })
    } finally {
      setPending(false)
    }
  }

  return (
    <form
      className={styles.form}
      aria-label={`Quota of this ${scopeLabel}`}
      onSubmit={(event) => {
        event.preventDefault()
        void save(draft, "Quota saved")
      }}
    >
      <div className={styles.meters}>
        {quotaDimensions.map((dimension) => {
          const used = Number(data.usage[dimension.usage] ?? 0)
          const limit = draft[dimension.key]
          const label = dimension.unit ? `${dimension.label} (${dimension.unit})` : dimension.label
          return (
            <div key={dimension.key} className={styles.quotaRow}>
              <FormField label={`${label} limit`} error={errors[dimension.key]} disabled={!canEdit}>
                <NumberField
                  value={limit}
                  onValueChange={(value: number | null) => setDraft((current) => ({ ...current, [dimension.key]: value }))}
                  min={0}
                  disabled={!canEdit}
                />
              </FormField>
              {initial[dimension.key] !== null ? (
                <UsageMeter label={`${dimension.label} used`} value={used} max={initial[dimension.key] ?? 0} unit={dimension.unit || (dimension.usage === "resources" ? "resources" : "replicas")} />
              ) : (
                <p className={styles.muted}>
                  {used} {dimension.unit || (dimension.usage === "resources" ? (used === 1 ? "resource" : "resources") : used === 1 ? "replica" : "replicas")} used · no limit
                </p>
              )}
            </div>
          )
        })}
      </div>
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save quota
          </Button>
          {hasQuota ? (
            <Button
              variant="ghost"
              disabled={pending}
              onClick={() =>
                void save({ max_resources: null, max_replicas: null, max_cpu_millicores: null, max_memory_mb: null, max_storage_mb: null }, "Quota removed")
              }
            >
              Remove quota
            </Button>
          ) : null}
        </div>
      ) : (
        <p className={styles.note}>Changing quotas needs settings:manage here.</p>
      )}
    </form>
  )
}
