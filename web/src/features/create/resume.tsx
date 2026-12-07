"use client"

import { RotateCw } from "lucide-react"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField } from "@/components/ui/forms"
import type { Refusal } from "@/features/deploy-controls/model"
import { RefusalNotice } from "@/features/deploy-controls/trigger"
import { useResourceLinks } from "@/features/resources/links"
import { useResource } from "@/features/resources/resource-screen"
import type { DeploymentRequestList } from "@/lib/api/types"
import { apiKey, useApi } from "@/lib/data"
import { plural } from "@/lib/format"
import { navigate } from "@/lib/navigation"
import { dotenvNames } from "./model"
import { continueSteps, splitVariables, usePendingSteps, type Bound, type StepKey, type Variables } from "./flow"
import styles from "./create.module.css"

// A resource that was created but never deployed, opened again: Resume continues where the add panel stopped,
// bound to this resource and its environment. Variables still to set are known by name only after a reload (their
// values were never stored): then it says which, and offers to paste them again or to deploy without them.
export function ResumeStrip() {
  const { resource, environment, perms } = useResource()
  const router = useRouter()
  const links = useResourceLinks()
  const pending = usePendingSteps(resource.id)
  const requestsKey = apiKey(`/orgs/${resource.org_id}/deployment-requests`, { resource_id: resource.id, state: "pending,approved", limit: 10 })
  const requests = useApi<DeploymentRequestList>(requestsKey)
  const [state, setState] = useState<{ running: boolean; error: string | null; refusal: Refusal | null }>({ running: false, error: null, refusal: null })
  const [pasted, setPasted] = useState<string | null>(null)
  const neverDeployed = !resource.current_deployment_id && !resource.release?.latest
  const bound = useMemo<Bound>(
    () => ({ id: resource.id, slug: resource.slug, name: resource.name, orgId: resource.org_id, environmentId: resource.environment_id, environmentName: environment?.name ?? "" }),
    [resource.id, resource.slug, resource.name, resource.org_id, resource.environment_id, environment?.name],
  )
  if (resource.kind === "volume" || !resource.spec.source || !neverDeployed || !perms.can("deploy:create")) return null
  if (!requests.data || requests.data.items.length > 0) return null

  const variablesLeft = pending?.failed === "variables" ? pending.names : []
  // Paste again: the values are gone (a reload), or the server refused them as they were.
  const lostValues = variablesLeft.length > 0 && (!pending?.variables || pending.permanent)
  const refusedText = pending?.permanent && pending.variables ? pending.variables.docs.map((doc) => doc.text).join("\n") : null
  const canWrite = perms.can("env:write")

  const run = async (from: StepKey, variables: Variables | null) => {
    setState({ running: true, error: null, refusal: null })
    const result = await continueSteps(bound, from, variables, true, () => {})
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

  const text = pasted ?? refusedText ?? ""
  // Pasted again, each variable keeps how it was stored: a secret stays a secret.
  // For a compose stack, a name that wasn't among the original ones is a secret too: only a use known to be outside
  // environment makes a compose variable plain, and Resume can't see the file's uses.
  const compose = resource.spec.source?.type === "compose"
  const extra = compose ? dotenvNames(text).filter((name) => !(pending?.names ?? []).includes(name)) : []
  const repasted = splitVariables(text, [...(pending?.secretNames ?? []), ...extra])
  const unchanged = refusedText !== null && text === refusedText
  return (
    <div className={styles.resume} data-resume="">
      {lostValues ? (
        <>
          <p className={styles.resumeText}>
            <strong>
              {resource.name} hasn’t been deployed yet, and {plural(variablesLeft.length, "variable")} {variablesLeft.length === 1 ? "wasn’t" : "weren’t"} set:
            </strong>{" "}
            <span className="mono">{variablesLeft.join(", ")}</span>.{" "}
            {pending?.permanent ? "The server refused them as they were; correct them below." : "Their values weren’t kept after the page reloaded."}
          </p>
          {canWrite ? (
            <FormField label="Paste them again (KEY=value, one per line)">
              <textarea className={styles.code} value={text} onChange={(event) => setPasted(event.target.value)} spellCheck={false} name="resume-variables" rows={3} placeholder={variablesLeft.map((name) => `${name}=`).join("\n")} />
            </FormField>
          ) : null}
          <div className={styles.resumeActions}>
            {canWrite ? (
              <Button variant="secondary" onClick={() => run("variables", repasted)} disabled={state.running || !repasted || unchanged} aria-busy={state.running || undefined} data-resume-button="">
                <RotateCw aria-hidden="true" />
                Set {repasted ? plural(repasted.count, "variable") : "them"} and deploy #1
              </Button>
            ) : null}
            <Button variant="ghost" onClick={() => run("deploy", null)} disabled={state.running}>
              Deploy without them
            </Button>
          </div>
        </>
      ) : (
        <>
          <p className={styles.resumeText}>
            <strong>{resource.name} hasn’t been deployed yet.</strong>{" "}
            {variablesLeft.length ? "Setting its variables failed; Resume sets them, then starts deploy #1." : `Resume starts deploy #1${environment?.protected ? ", which waits for approval" : ""}.`}
          </p>
          <Button
            variant="secondary"
            onClick={() => run(variablesLeft.length ? "variables" : "deploy", variablesLeft.length ? (pending?.variables ?? null) : null)}
            disabled={state.running}
            aria-busy={state.running || undefined}
            data-resume-button=""
          >
            <RotateCw aria-hidden="true" />
            {variablesLeft.length ? `Resume: set ${plural(variablesLeft.length, "variable")}` : "Resume: start deploy #1"}
          </Button>
        </>
      )}
      {state.error ? (
        <p className={styles.dangerText} role="alert">
          {state.error}
        </p>
      ) : null}
      {state.refusal ? <RefusalNotice refusal={state.refusal} environment={environment?.name} /> : null}
    </div>
  )
}
