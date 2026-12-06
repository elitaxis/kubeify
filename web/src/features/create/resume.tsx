"use client"

import { RotateCw } from "lucide-react"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { RefusalNotice } from "@/features/deploy-controls/trigger"
import { useResourceLinks } from "@/features/resources/links"
import { useResource } from "@/features/resources/resource-screen"
import { apiKey, useApi } from "@/lib/data"
import type { DeploymentRequestList } from "@/lib/api/types"
import { navigate } from "@/lib/navigation"
import { continueSteps, usePendingSteps, type Bound, type StepKey } from "./flow"
import type { Refusal } from "@/features/deploy-controls/model"
import { plural } from "@/lib/format"
import styles from "./create.module.css"

// A resource that was created but never deployed, opened again: Resume continues where the add panel stopped
// (variables still to set this session, then deploy #1), bound to this resource and its environment.
export function ResumeStrip() {
  const { resource, environment, perms } = useResource()
  const router = useRouter()
  const links = useResourceLinks()
  const pending = usePendingSteps(resource.id)
  const requestsKey = apiKey(`/orgs/${resource.org_id}/deployment-requests`, { resource_id: resource.id, state: "pending,approved", limit: 10 })
  const requests = useApi<DeploymentRequestList>(requestsKey)
  const [state, setState] = useState<{ running: boolean; error: string | null; refusal: Refusal | null }>({ running: false, error: null, refusal: null })
  const neverDeployed = !resource.current_deployment_id && !resource.release?.latest
  const bound = useMemo<Bound>(
    () => ({ id: resource.id, slug: resource.slug, name: resource.name, orgId: resource.org_id, environmentId: resource.environment_id, environmentName: environment?.name ?? "" }),
    [resource.id, resource.slug, resource.name, resource.org_id, resource.environment_id, environment?.name],
  )
  if (resource.kind === "volume" || !resource.spec.source || !neverDeployed || !perms.can("deploy:create")) return null
  if (!requests.data || requests.data.items.length > 0) return null

  const from: StepKey = pending?.failed === "variables" && pending.variables ? "variables" : "deploy"
  const label = from === "variables" && pending?.variables ? `Resume: set ${plural(pending.variables.count, "variable")}` : "Resume: start deploy #1"
  const run = async () => {
    setState({ running: true, error: null, refusal: null })
    const result = await continueSteps(bound, from, from === "variables" ? (pending?.variables ?? null) : null, true, () => {})
    if ("failed" in result) {
      setState({ running: false, error: result.error, refusal: null })
      return
    }
    if (result.outcome.kind === "refused") {
      setState({ running: false, error: null, refusal: result.outcome.refusal })
      return
    }
    setState({ running: false, error: null, refusal: null })
    if (result.outcome.kind === "deployment") navigate(router, links.deployment(resource.id, result.outcome.deployment.id))
    else navigate(router, links.tab(resource.id, "deployments"))
  }

  return (
    <div className={styles.resume} data-resume="">
      <p className={styles.resumeText}>
        <strong>{resource.name} hasn’t been deployed yet.</strong>{" "}
        {from === "variables" ? "Setting its variables failed; Resume sets them, then starts deploy #1." : `Resume starts deploy #1${environment?.protected ? ", which waits for approval" : ""}.`}
      </p>
      <Button variant="secondary" onClick={run} disabled={state.running} aria-busy={state.running || undefined} data-resume-button="">
        <RotateCw aria-hidden="true" />
        {label}
      </Button>
      {state.error ? (
        <p className={styles.dangerText} role="alert">
          {state.error}
        </p>
      ) : null}
      {state.refusal ? <RefusalNotice refusal={state.refusal} environment={environment?.name} /> : null}
    </div>
  )
}
