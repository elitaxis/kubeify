import { useSelector } from "@tanstack/react-form"
import { saveForm, sendForm, showFieldErrors, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Button } from "@/components/ui/button"
import { NumberField } from "@/components/ui/forms"
import { UsageMeter } from "@/components/ui/meter"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { QuotaLimits, QuotaView } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatQuota, fromField, inGigabytes, quotaDimensions, toField } from "./model"
import styles from "./controls.module.css"

type Draft = Record<(typeof quotaDimensions)[number]["key"], number | null>

const noLimits: Draft = { max_resources: null, max_replicas: null, max_cpu_millicores: null, max_memory_mb: null, max_storage_mb: null }

function draftFrom(limits: QuotaLimits): Draft {
  return {
    max_resources: limits.max_resources ?? null,
    max_replicas: limits.max_replicas ?? null,
    max_cpu_millicores: limits.max_cpu_millicores ?? null,
    max_memory_mb: limits.max_memory_mb ?? null,
    max_storage_mb: limits.max_storage_mb ?? null,
  }
}

// Limits per dimension (empty: no limit) with what's used now; one PUT saves them all. The fields speak cores, MB and
// counts; the draft keeps the API's own values (millicores, MiB) so nothing is rounded unless it's edited.
export function QuotaSection({ path, scopeLabel, canEdit, id = "quota" }: { path: string; scopeLabel: string; canEdit: boolean; id?: string }) {
  const quota = useApi<QuotaView>(path)
  return (
    <Section
      id={id}
      title="Limits"
      layout="aside"
      description={`How much everything in this ${scopeLabel} may use. Leave empty for no limit.`}
    >
      {quota.error && !quota.data ? (
        <LoadError error={quota.error} onRetry={() => quota.reload()} what="the limits" />
      ) : !quota.data ? (
        <SkeletonLines lines={5} label="Loading the limits…" />
      ) : (
        <KeepDraft version={JSON.stringify(quota.data.limits)}><QuotaForm data={quota.data} path={path} canEdit={canEdit} scopeLabel={scopeLabel} /></KeepDraft>
      )}
    </Section>
  )
}

function QuotaForm({ data, path, canEdit, scopeLabel }: { data: QuotaView; path: string; canEdit: boolean; scopeLabel: string }) {
  const initial = draftFrom(data.limits)
  const form = useAppForm({
    defaultValues: initial,
    onSubmitMeta: { remove: false },
    onSubmit: async ({ value, meta }) => {
      await api.put(path, meta.remove ? noLimits : value)
      if (!meta.remove) {
        void invalidate(path)
        return
      }
      announce("Limits removed")
      await invalidate(path)
      // Unsaved edits would keep the old numbers in the fields (KeepDraft), as if they were still to be saved.
      form.reset(noLimits, { keepDefaultValues: true })
    },
  })
  const draft = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial)
  const hasQuota = Object.values(initial).some((value) => value !== null)

  const removeAll = async (element: HTMLFormElement | null) => {
    const attempt = startSave(element)
    try {
      await sendForm(form, { remove: true })
    } catch (caught) {
      const byField = fieldErrors(caught)
      showFieldErrors(form, byField)
      attempt.failed(errorMessage(caught), byField)
    }
  }

  return (
    <form className={styles.form} aria-label={`Limits of this ${scopeLabel}`} onSubmit={saveForm(form)}>
      <div className={styles.meters}>
        {quotaDimensions.map((dimension) => {
          const used = Number(data.usage[dimension.usage] ?? 0)
          const saved = initial[dimension.key]
          const unit = dimension.kind === "cores" ? "cores" : dimension.kind === "mb" ? "MB" : undefined
          // Memory and storage read in GB where that is exact (see inGigabytes), so the numbers agree with the field.
          const inGb = dimension.kind === "mb" && saved !== null && inGigabytes(saved)
          const shown = (value: number) => (dimension.kind === "cores" ? value / 1000 : inGb ? Math.round((value / 1024) * 100) / 100 : value)
          const shownUnit = dimension.kind === "cores" ? "cores" : dimension.kind === "mb" ? (inGb ? "GB" : "MB") : dimension.noun[1]
          return (
            <div key={dimension.key} className={styles.quotaRow}>
              <form.AppField name={dimension.key}>
                {(field) => (
                  <field.Box label={dimension.label} disabled={!canEdit}>
                    <NumberField
                      value={toField(dimension.kind, field.state.value)}
                      onValueChange={(value: number | null) => field.handleChange(fromField(dimension.kind, value))}
                      min={0}
                      // Typed values keep the API's own unit (one millicore, one MB): 0.25 cores stays 0.25 and any whole MB
                      // stays as typed. The buttons and arrow keys move by half a core or 256 MB.
                      step={dimension.kind === "cores" ? 0.001 : 1}
                      buttonStep={dimension.kind === "cores" ? 0.5 : dimension.kind === "mb" ? 256 : undefined}
                      format={{ useGrouping: false, maximumFractionDigits: dimension.kind === "cores" ? 3 : 0 }}
                      unit={unit}
                      disabled={!canEdit}
                    />
                  </field.Box>
                )}
              </form.AppField>
              {saved !== null ? (
                <UsageMeter label={`${dimension.label} in use`} value={shown(used)} max={shown(saved)} unit={shownUnit} />
              ) : (
                <p className={styles.muted}>{formatQuota(dimension.kind, used, dimension.noun)} in use, no limit</p>
              )}
            </div>
          )
        })}
      </div>
      {canEdit ? (
        <SaveBar dirty={dirty} pending={pending} primary saveLabel="Save limits">
          {hasQuota ? (
            <Button variant="ghost" disabled={pending} onClick={(event) => void removeAll(event.currentTarget.closest("form"))}>
              Remove all limits
            </Button>
          ) : null}
        </SaveBar>
      ) : (
        <p className={styles.note}>Ask an organization admin to change limits.</p>
      )}
    </form>
  )
}
