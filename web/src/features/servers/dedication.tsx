import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Notice } from "@/components/ui/notice"
import { SaveBar } from "@/components/ui/save-bar"
import { Section } from "@/components/ui/section"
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

const needsAcknowledgement = (error: unknown) => error instanceof ApiError && error.reason === "host_access_acknowledgement_required"

// The notice says it when the host needs acknowledging; anything else is said on the save row.
const errorsFor = (error: unknown): Record<string, string> => (needsAcknowledgement(error) ? { host_access: errorMessage(error) } : {})

// Making a server or cluster exclusive to one organization (Kubeify admins). Only on
// an exclusive target may that organization's safety rules turn off the host-escape
// rules; everywhere else they apply whatever its rules say. The API
// calls this "dedication"; the UI says "exclusive" so it never reads like a
// dedicated build server.
export function DedicationSection({
  kind,
  path,
  orgId,
  canManage,
  controlPlane = false,
  cluster,
  onSaved,
}: {
  kind: "server" | "cluster"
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
  // Set when the API asks to acknowledge that the org it's exclusive to could use
  // host-level access here (its workloads may have changed the host).
  const [hostAccess, setHostAccess] = useState<string | null>(null)
  const form = useAppForm({
    defaultValues: { org_id: orgId ?? SHARED, acknowledge_host_access: false },
    onSubmit: async ({ value }) => {
      try {
        await api.put(`${path}/dedication`, {
          org_id: value.org_id === SHARED ? null : value.org_id,
          acknowledge_host_access: hostAccess !== null && value.acknowledge_host_access,
        })
      } catch (caught) {
        if (needsAcknowledgement(caught)) setHostAccess(errorMessage(caught))
        throw caught
      }
      setHostAccess(null)
      form.setFieldValue("acknowledge_host_access", false)
      void onSaved()
    },
  })
  const { org_id: choice, acknowledge_host_access: acknowledged } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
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
          <Link className="link" to="/servers/clusters/$clusterId" params={{ clusterId: cluster.id }} translate="no">
            {cluster.name}
          </Link>
          . A server follows its cluster.
        </p>
      ) : canManage ? (
        <form
          className={shared.form}
          onSubmit={saveForm(form, { errorsFor })}
        >
          <form.AppField
            name="org_id"
            listeners={{
              onChange: () => {
                setHostAccess(null)
                form.setFieldValue("acknowledge_host_access", false)
              },
            }}
          >
            {(field) => (
              <field.Select
                label="Exclusive to"
                description={`Can’t change while another organization has ${kind === "server" ? "apps or builds on this server" : "environments on this cluster or apps on its servers"}, or while this organization has apps here with full control of the server.`}
                fallback={SHARED}
                options={options}
                aria-label="Exclusive to"
              />
            )}
          </form.AppField>
          {hostAccess ? (
            <Notice tone="warning" title="This organization’s apps could have changed the server itself">
              {hostAccess}
              <form.AppField name="acknowledge_host_access">
                {(field) => (
                  <field.Checkbox label={kind === "server" ? "The server was set up again, or I accept the risk" : "The servers were set up again, or I accept the risk"} description="Recorded in the audit log." />
                )}
              </form.AppField>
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
              form.reset()
              setHostAccess(null)
            }}
          />
        </form>
      ) : (
        <p className={shared.muted}>{orgId ? "Exclusive to one organization." : "Shared by every organization."}</p>
      )}
    </Section>
  )
}
