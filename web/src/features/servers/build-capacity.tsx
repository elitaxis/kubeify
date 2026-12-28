import { useSelector } from "@tanstack/react-form"
import { saveForm, showFieldErrors, useAppForm } from "@/components/ui/app-form"
import { SaveBar } from "@/components/ui/save-bar"
import { DetailList } from "@/components/ui/detail-list"
import { Section } from "@/components/ui/section"
import { api } from "@/lib/api"
import type { Server } from "@/lib/api/types"
import { invalidate, setCached } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"
import { MANAGE_REASON } from "./access"
import { autoConcurrency, checkDraft, concurrencyLine, draftFrom, MAX_CONCURRENCY, payloadOf, platformsLine, sameDraft, usageLine, type BuildDraft } from "./build-capacity-model"

// How many builds this server runs at once and what its build daemons may use (decision n86). Builds beyond the
// limit wait for a free slot, and the deployment says how many are ahead.
export function BuildCapacitySection({ server, canManage }: { server: Server; canManage: boolean }) {
  const initial = draftFrom(server.build)
  const form = useAppForm({
    defaultValues: payloadOf(initial),
    onSubmit: async ({ value }) => {
      const next = await api.patch<Server>(`/servers/${server.id}`, { build: value })
      setCached(`/servers/${server.id}`, next)
      void invalidate("/servers")
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const draft: BuildDraft = { concurrency: values.concurrency, cpus: values.cpus, memoryMb: values.memory_mb }
  const save = saveForm(form, { note: "Limits apply once no build is running on this server." })
  const cores = server.facts?.cpu_cores ?? null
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
        onSubmit={(event) => {
          event.preventDefault()
          if (!canManage) return
          const found = Object.entries(checkDraft(draft))
          if (found.length > 0) showFieldErrors(form, Object.fromEntries(found.map(([path, message]) => [path.replace("build/", ""), message])))
          else void save(event)
        }}
      >
        <form.AppField name="concurrency">
          {(field) => (
            <field.Number
              label="Builds at once"
              description={`Leave empty for automatic: ${autoConcurrency(cores)} for this server (half its CPU cores, 1 to 8).`}
              min={1}
              max={MAX_CONCURRENCY}
              step={1}
              format={{ useGrouping: false }}
              disabled={!canManage}
            />
          )}
        </form.AppField>
        <form.AppField name="cpus">
          {(field) => (
            <field.Number label="CPU limit" description="For each build engine on this server. Leave empty for no limit." min={0.1} step={0.001} buttonStep={0.5} unit="cores" format={{ useGrouping: false, maximumFractionDigits: 3 }} disabled={!canManage} />
          )}
        </form.AppField>
        <form.AppField name="memory_mb">
          {(field) => <field.Number label="Memory limit" description="For each build engine on this server. Leave empty for no limit." min={512} step={1} buttonStep={512} unit="MB" format={{ useGrouping: false }} disabled={!canManage} />}
        </form.AppField>
        <SaveBar canEdit={canManage} dirty={!sameDraft(draft, initial)} pending={saving} primary onDiscard={() => form.reset()} />
      </form>
    </Section>
  )
}
