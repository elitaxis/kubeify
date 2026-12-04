"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ItemList, Org } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"

const SHARED = "shared"

/** The org a server or cluster is dedicated to, as words. */
export function dedicationLabel(orgId: string | null | undefined, orgs: readonly Org[]): string {
  if (!orgId) return "Shared by every org"
  return orgs.find((o) => o.id === orgId)?.name ?? "Another org"
}

// Dedicating a server or cluster to one org (instance admins). Only on a
// dedicated target may that org's runtime policy turn off the host-escape
// rules; everywhere else they apply whatever the org's policy says.
export function DedicationSection({
  kind,
  name,
  path,
  orgId,
  canManage,
  controlPlane = false,
  onSaved,
}: {
  kind: "server" | "cluster"
  name: string
  path: string
  orgId: string | null | undefined
  canManage: boolean
  controlPlane?: boolean
  onSaved: () => Promise<unknown>
}) {
  const orgs = useApi<ItemList<Org>>(canManage ? "/instance/orgs" : null)
  const list = orgs.data?.items ?? []
  const [choice, setChoice] = useState<string>(orgId ?? SHARED)
  const [saving, setSaving] = useState(false)
  const dirty = choice !== (orgId ?? SHARED)
  const options = [{ value: SHARED, label: "Shared by every org" }, ...list.map((o) => ({ value: o.id, label: o.name }))]
  return (
    <Section
      id="dedication"
      title="Dedication"
      layout="aside"
      description={
        kind === "server"
          ? "A server dedicated to one org runs only that org’s apps and builds. Only there may the org’s runtime policy allow privileged containers, host paths or the host network."
          : "A cluster dedicated to one org takes only that org’s environments. Only there may the org’s runtime policy allow privileged pods, host paths or the host network."
      }
    >
      {canManage ? (
        <div className={shared.form}>
          <FormField label="Dedicated to" description={`Changing it is refused while another org has ${kind === "server" ? "apps on this server" : "environments on this cluster"}.`}>
            <SelectInput value={choice} onValueChange={(value: string | null) => setChoice(value ?? SHARED)} options={options} aria-label="Dedicated to" />
          </FormField>
          {controlPlane && choice !== SHARED ? (
            <Notice tone="warning" title="This is the control-plane server">
              Its org’s admins could run privileged containers next to Kubeify itself and take over the instance. Dedicate it only to an org whose admins are instance admins.
            </Notice>
          ) : null}
          <div className={shared.formActions}>
            <Button
              variant="primary"
              disabled={!dirty || saving}
              aria-busy={saving || undefined}
              onClick={async () => {
                setSaving(true)
                try {
                  await api.put(`${path}/dedication`, { org_id: choice === SHARED ? null : choice })
                  notify.success(choice === SHARED ? `${name} is shared again` : `${name} is dedicated to ${dedicationLabel(choice, list)}`)
                  await onSaved()
                } catch (caught) {
                  const busy = caught instanceof ApiError && caught.status === 409
                  notify.error(busy ? "Another org still uses it" : "Couldn’t save", { description: errorMessage(caught) })
                } finally {
                  setSaving(false)
                }
              }}
            >
              Save
            </Button>
          </div>
        </div>
      ) : (
        <p className={shared.muted}>{orgId ? "Dedicated to one org." : "Shared by every org."}</p>
      )}
    </Section>
  )
}
