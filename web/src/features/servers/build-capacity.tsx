"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DetailList } from "@/components/ui/detail-list"
import { FormField, NumberField } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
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
      description={canManage ? "Builds beyond the limit wait for a free slot, first come, first served." : MANAGE_REASON}
      layout="aside"
    >
      <DetailList
        label="Build capacity"
        items={[
          { term: "Runs", value: concurrencyLine(server.build, cores) },
          { term: "Now", value: usageLine(server.build) },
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
          setSaving(true)
          try {
            const next = await api.patch<Server>(`/servers/${server.id}`, { build: payloadOf(draft) })
            setCached(`/servers/${server.id}`, next)
            notify.success(`Saved the build settings of ${next.name}`, { description: "Daemon limits apply once no build of an org runs there." })
            await invalidate("/servers")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            if (Object.keys(byField).length === 0) notify.error("Couldn’t save", { description: errorMessage(caught) })
          } finally {
            setSaving(false)
          }
        }}
      >
        <FormField
          label="Builds at once"
          description={`Empty: automatic, ${autoConcurrency(cores)} for this server (half its CPU cores, 1 to 8).`}
          error={errors["build/concurrency"] ?? errors.concurrency}
          disabled={!canManage}
        >
          <NumberField value={draft.concurrency} onValueChange={(value: number | null) => set({ concurrency: value })} min={1} max={MAX_CONCURRENCY} step={1} format={{ useGrouping: false }} disabled={!canManage} />
        </FormField>
        <FormField label="CPUs per build daemon" description="Empty: no limit." error={errors["build/cpus"] ?? errors.cpus} disabled={!canManage}>
          <NumberField value={draft.cpus} onValueChange={(value: number | null) => set({ cpus: value })} min={0.1} step={0.5} format={{ useGrouping: false, maximumFractionDigits: 3 }} disabled={!canManage} />
        </FormField>
        <FormField label="Memory per build daemon (MB)" description="Empty: no limit." error={errors["build/memory_mb"] ?? errors.memory_mb} disabled={!canManage}>
          <NumberField value={draft.memoryMb} onValueChange={(value: number | null) => set({ memoryMb: value })} min={512} step={512} format={{ useGrouping: false }} disabled={!canManage} />
        </FormField>
        {canManage ? (
          <div className={shared.formActions}>
            <Button type="submit" variant="primary" disabled={sameDraft(draft, initial) || saving} aria-busy={saving || undefined}>
              Save
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  )
}
