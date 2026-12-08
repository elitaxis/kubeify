"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { CheckboxField, FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ItemList, Org } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"

const SHARED = "shared"

/** The org a server or cluster is exclusive to, as words. */
export function dedicationLabel(orgId: string | null | undefined, orgs: readonly Org[]): string {
  if (!orgId) return "Shared by every org"
  return orgs.find((o) => o.id === orgId)?.name ?? "Another org"
}

// Making a server or cluster exclusive to one org (instance admins). Only on
// an exclusive target may that org's runtime policy turn off the host-escape
// rules; everywhere else they apply whatever the org's policy says. The API
// calls this "dedication"; the UI says "exclusive" so it never reads like a
// dedicated build server.
export function DedicationSection({
  kind,
  name,
  path,
  orgId,
  canManage,
  controlPlane = false,
  cluster,
  onSaved,
}: {
  kind: "server" | "cluster"
  name: string
  path: string
  orgId: string | null | undefined
  canManage: boolean
  controlPlane?: boolean
  /** The cluster a server is a node of: whether it's exclusive is set there. */
  cluster?: { id: string; name: string } | null
  onSaved: () => Promise<unknown>
}) {
  const orgs = useApi<ItemList<Org>>(canManage ? "/instance/orgs" : null)
  const list = orgs.data?.items ?? []
  const [choice, setChoice] = useState<string>(orgId ?? SHARED)
  const [saving, setSaving] = useState(false)
  // Set when the API asks to acknowledge that the org it's exclusive to could use
  // host-level access here (its workloads may have changed the host).
  const [hostAccess, setHostAccess] = useState<string | null>(null)
  const [acknowledged, setAcknowledged] = useState(false)
  const dirty = choice !== (orgId ?? SHARED)
  const options = [{ value: SHARED, label: "Shared by every org" }, ...list.map((o) => ({ value: o.id, label: o.name }))]
  return (
    <Section
      id="dedication"
      title="Exclusive use"
      layout="aside"
      description={
        kind === "server"
          ? "A server exclusive to one org runs only that org’s apps and builds. Only there may the org’s runtime policy allow privileged containers, host paths or the host network."
          : "A cluster exclusive to one org takes only that org’s environments. Only there may the org’s runtime policy allow privileged pods, host paths or the host network."
      }
    >
      {cluster ? (
        <p className={shared.muted}>
          {orgId ? "Exclusive to one org" : "Shared by every org"}, set on the cluster{" "}
          <Link className="link" href={`/servers/clusters/${cluster.id}` as Route} translate="no">
            {cluster.name}
          </Link>
          . A node follows its cluster.
        </p>
      ) : canManage ? (
        <div className={shared.form}>
          <FormField
            label="Exclusive to"
            description={`Changing it is refused while another org has ${kind === "server" ? "apps or builds on this server" : "environments on this cluster or apps on its servers"}, and while the org it’s exclusive to runs privileged or host-access workloads here.`}
          >
            <SelectInput
              value={choice}
              onValueChange={(value: string | null) => {
                setChoice(value ?? SHARED)
                setHostAccess(null)
                setAcknowledged(false)
              }}
              options={options}
              aria-label="Exclusive to"
            />
          </FormField>
          {hostAccess ? (
            <Notice tone="warning" title="Its org could change the host itself">
              {hostAccess}
              <CheckboxField
                label={kind === "server" ? "The server was reprovisioned, or I accept the risk" : "The nodes were reprovisioned, or I accept the risk"}
                description="Recorded in the audit log."
                checked={acknowledged}
                onCheckedChange={setAcknowledged}
              />
            </Notice>
          ) : null}
          {controlPlane && choice !== SHARED ? (
            <Notice tone="warning" title="This is the control-plane server">
              Its org’s admins could run privileged containers next to Kubeify itself and take over the instance. Make it exclusive only to an org whose admins are instance admins.
            </Notice>
          ) : null}
          <div className={shared.formActions}>
            <Button
              variant="primary"
              disabled={!dirty || saving || (hostAccess !== null && !acknowledged)}
              aria-busy={saving || undefined}
              onClick={async () => {
                setSaving(true)
                try {
                  await api.put(`${path}/dedication`, {
                    org_id: choice === SHARED ? null : choice,
                    acknowledge_host_access: hostAccess !== null && acknowledged,
                  })
                  notify.success(choice === SHARED ? `${name} is shared again` : `${name} is now exclusive to ${dedicationLabel(choice, list)}`)
                  setHostAccess(null)
                  setAcknowledged(false)
                  await onSaved()
                } catch (caught) {
                  if (caught instanceof ApiError && caught.reason === "host_access_acknowledgement_required") {
                    setHostAccess(errorMessage(caught))
                    return
                  }
                  const title =
                    caught instanceof ApiError && caught.status === 409
                      ? caught.reason === "relaxed_workloads_present" || caught.reason === "builds_running"
                        ? "Its org still runs work here"
                        : "It is still in use"
                      : "Couldn’t save"
                  notify.error(title, { description: errorMessage(caught) })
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
        <p className={shared.muted}>{orgId ? "Exclusive to one org." : "Shared by every org."}</p>
      )}
    </Section>
  )
}
