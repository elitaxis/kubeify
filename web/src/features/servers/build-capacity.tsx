"use client"

import { SaveBar } from "@/components/ui/save-bar"
import { useState } from "react"
import { DetailList } from "@/components/ui/detail-list"
import { FieldRow, FormField, NumberField } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { startSave } from "@/components/ui/save-result"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Server } from "@/lib/api/types"
import { invalidate, setCached } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"
import { MANAGE_REASON } from "./access"
import { autoConcurrency, checkDraft, concurrencyLine, draftFrom, MAX_CONCURRENCY, payloadOf, platformsLine, sameDraft, usageLine, type BuildDraft } from "./build-capacity-model"

// How many builds this server runs at once and what its build daemons may use (decision n86). Builds beyond the
// limit wait for a free slot, and the deployment says how many are ahead.
export function BuildCapacitySection({ server, canManage }: { server: Server; canManage: boolean }) {
  const initial = draftFrom(server.build)
  const [draft, setDraft] = useState<BuildDraft>(initial)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const cores = server.facts?.cpu_cores ?? null
  const set = (patch: Partial<BuildDraft>) => setDraft((current) => ({ ...current, ...patch }))
  return (
    <Section
      id="server-builds"
      title="Builds"
      description={canManage ? "Builds beyond the limit wait for a free slot, in the order they started." : MANAGE_REASON}
      layout="aside"
    >
      <DetailList
        label="Build capacity"
        items={[
          { term: "Capacity", value: concurrencyLine(server.build, cores) },
          { term: "Running now", value: usageLine(server.build) },
          { term: "Platforms", value: platformsLine(server.build) },
        ]}
      />
      <form
        className={shared.form}
        onSubmit={async (event) => {
          event.preventDefault()
          if (!canManage) return
          const found = checkDraft(draft)
          setErrors(found)
          if (Object.keys(found).length > 0) return
          const attempt = startSave(event)
          setSaving(true)
          try {
            const next = await api.patch<Server>(`/servers/${server.id}`, { build: payloadOf(draft) })
            setCached(`/servers/${server.id}`, next)
            attempt.saved("Limits apply once no build is running on this server.")
            await invalidate("/servers")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            attempt.failed(errorMessage(caught), byField)
          } finally {
            setSaving(false)
          }
        }}
      >
        <FormField
          label="Builds at once"
          description={`Leave empty for automatic: ${autoConcurrency(cores)} for this server (half its CPU cores, 1 to 8).`}
          error={errors["build/concurrency"] ?? errors.concurrency}
          disabled={!canManage}
        >
          <NumberField value={draft.concurrency} onValueChange={(value: number | null) => set({ concurrency: value })} min={1} max={MAX_CONCURRENCY} step={1} placeholder="Automatic" format={{ useGrouping: false }} disabled={!canManage} />
        </FormField>
        <FieldRow>
          <FormField label="CPU limit" description="For each build engine on this server." error={errors["build/cpus"] ?? errors.cpus} disabled={!canManage}>
            <NumberField value={draft.cpus} onValueChange={(value: number | null) => set({ cpus: value })} min={0.1} step={0.001} arrowStep={0.5} unit="cores" placeholder="No limit" format={{ useGrouping: false, maximumFractionDigits: 3 }} disabled={!canManage} />
          </FormField>
          <FormField label="Memory limit" description="For each build engine on this server." error={errors["build/memory_mb"] ?? errors.memory_mb} disabled={!canManage}>
            <NumberField value={draft.memoryMb} onValueChange={(value: number | null) => set({ memoryMb: value })} min={512} step={1} arrowStep={512} unit="MB" placeholder="No limit" format={{ useGrouping: false }} disabled={!canManage} />
          </FormField>
        </FieldRow>
        <SaveBar canEdit={canManage} dirty={!sameDraft(draft, initial)} pending={saving} primary onDiscard={() => setDraft(initial)} />
      </form>
    </Section>
  )
}
