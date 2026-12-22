"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { CheckboxField, FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ItemList, Org } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"

const SHARED = "shared"

/** The organization a server or cluster is exclusive to, as words. */
export function dedicationLabel(orgId: string | null | undefined, orgs: readonly Org[]): string {
  if (!orgId) return "Shared by every organization"
  return orgs.find((o) => o.id === orgId)?.name ?? "Another organization"
}

// Making a server or cluster exclusive to one organization (Kubeify admins). Only on
// an exclusive target may that organization's safety rules turn off the host-escape
// rules; everywhere else they apply whatever its rules say. The API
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
  const options = [{ value: SHARED, label: "Shared by every organization" }, ...list.map((o) => ({ value: o.id, label: o.name }))]
  return (
    <Section
      id="dedication"
      title="Exclusive use"
      layout="aside"
      description={
        kind === "server"
          ? "When exclusive to one organization, only its apps and builds run here. That is also what lets its safety rules give apps full control of the server."
          : "When exclusive to one organization, only its environments deploy here. That is also what lets its safety rules give apps full control of the servers."
      }
    >
      {cluster ? (
        <p className={shared.muted}>
          {orgId ? "Exclusive to one organization" : "Shared by every organization"}, set on the cluster{" "}
          <Link className="link" href={`/servers/clusters/${cluster.id}` as Route} translate="no">
            {cluster.name}
          </Link>
          . A server follows its cluster.
        </p>
      ) : canManage ? (
        <form
          className={shared.form}
          onSubmit={async (event) => {
            event.preventDefault()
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
                    ? "Its organization still runs work here"
                    : "It’s still in use"
                  : "Couldn’t save"
              notify.error(title, { description: errorMessage(caught) })
            } finally {
              setSaving(false)
            }
          }}
        >
          <FormField
            label="Exclusive to"
            description={`Can’t change while another organization has ${kind === "server" ? "apps or builds on this server" : "environments on this cluster or apps on its servers"}, or while this organization has apps here with full control of the server.`}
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
            <Notice tone="warning" title="This organization’s apps could have changed the server itself">
              {hostAccess}
              <CheckboxField
                label={kind === "server" ? "The server was set up again, or I accept the risk" : "The servers were set up again, or I accept the risk"}
                description="Recorded in the audit log."
                checked={acknowledged}
                onCheckedChange={setAcknowledged}
              />
            </Notice>
          ) : null}
          {controlPlane && choice !== SHARED ? (
            <Notice tone="warning" title="This is the main Kubeify server">
              That organization’s admins could run apps with full control of the server next to Kubeify itself and take over this Kubeify. Make it exclusive only to an organization whose admins are Kubeify admins.
            </Notice>
          ) : null}
          <SaveBar
            dirty={dirty}
            primary
            saveDisabled={hostAccess !== null && !acknowledged}
            pending={saving}
            onDiscard={() => {
              setChoice(orgId ?? SHARED)
              setHostAccess(null)
              setAcknowledged(false)
            }}
          />
        </form>
      ) : (
        <p className={shared.muted}>{orgId ? "Exclusive to one organization." : "Shared by every organization."}</p>
      )}
    </Section>
  )
}
