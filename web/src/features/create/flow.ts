"use client"

import { useCallback, useRef, useState, useSyncExternalStore } from "react"
import { controlRefusal, triggerRelease, type Refusal } from "@/features/deploy-controls/model"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Deployment, DeploymentRequest } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { plural } from "@/lib/format"

export type StepKey = "create" | "variables" | "deploy"
export type StepState = "waiting" | "running" | "done" | "failed"

export interface StepView {
  key: StepKey
  label: string
  state: StepState
}

// The resource a flow made, with the environment it lives in. Resume and every later step use these, never the
// environment the canvas shows now.
export interface Bound {
  id: string
  slug: string
  name: string
  orgId: string
  environmentId: string
  environmentName: string
}

export interface Variables {
  text: string
  count: number
  secret?: boolean
}

export type Outcome =
  | { kind: "deployment"; deployment: Deployment }
  | { kind: "request"; request: DeploymentRequest }
  | { kind: "refused"; refusal: Refusal }
  // Created without a deploy: the person can't deploy here (or it's a volume).
  | { kind: "created" }

export interface FlowPlan {
  orgId: string
  environmentId: string
  environmentName: string
  name: string
  create: () => Promise<{ id: string; slug: string; name: string }>
  variables?: Variables | null
  deploy: boolean
}

export interface FlowState {
  phase: "idle" | "running" | "failed" | "done"
  bound: Bound | null
  steps: StepView[]
  failed: StepKey | null
  // What went wrong at the failed step, in plain words.
  error: string | null
  // Field errors from the create step (nothing was created).
  fieldErrors: FieldErrors
  outcome: Outcome | null
}

const idle: FlowState = { phase: "idle", bound: null, steps: [], failed: null, error: null, fieldErrors: {}, outcome: null }

export function stepLabels(name: string, variables: Variables | null | undefined, deploy: boolean): StepView[] {
  return [
    { key: "create", label: `Create ${name}`, state: "waiting" },
    ...(variables && variables.count > 0 ? [{ key: "variables" as const, label: `Set ${plural(variables.count, "variable")}`, state: "waiting" as const }] : []),
    ...(deploy ? [{ key: "deploy" as const, label: "Start deploy #1", state: "waiting" as const }] : []),
  ]
}

// ---- What's left to do for a created resource, kept for the session ----
// A step after create failed: the panel offers Resume, and so does the resource's own panel after closing and
// reopening it (the server only knows it was never deployed; the variables still to set live here).
interface Pending {
  environmentId: string
  variables: Variables | null
  failed: StepKey
}

const pending = new Map<string, Pending>()
const deployKeys = new Map<string, string>()
const listeners = new Set<() => void>()
let version = 0

function changed() {
  version += 1
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function usePendingSteps(resourceId: string): Pending | null {
  useSyncExternalStore(subscribe, () => version, () => 0)
  return pending.get(resourceId) ?? null
}

function setPending(id: string, value: Pending | null) {
  if (value) pending.set(id, value)
  else pending.delete(id)
  changed()
}

async function refresh(bound: Bound) {
  await invalidate(`/environments/${bound.environmentId}/resources`, `/resources/${bound.id}`, (key) => key.startsWith(`/orgs/${bound.orgId}/deployment-requests`))
}

// Runs the remaining steps for a created resource: variables (if any), then deploy. Shared by the add panel and
// the resource panel's Resume.
export async function continueSteps(
  bound: Bound,
  from: StepKey,
  variables: Variables | null,
  deploy: boolean,
  onStep: (key: StepKey, state: StepState) => void,
): Promise<{ outcome: Outcome } | { failed: StepKey; error: string }> {
  if (from !== "deploy" && variables && variables.count > 0) {
    onStep("variables", "running")
    try {
      await api.post(`/resources/${bound.id}/variables/import`, { dotenv: variables.text, overwrite: true, secret: Boolean(variables.secret) })
      onStep("variables", "done")
    } catch (caught) {
      onStep("variables", "failed")
      setPending(bound.id, { environmentId: bound.environmentId, variables, failed: "variables" })
      return { failed: "variables", error: errorMessage(caught) }
    }
  }
  if (!deploy) {
    setPending(bound.id, null)
    await refresh(bound)
    return { outcome: { kind: "created" } }
  }
  onStep("deploy", "running")
  try {
    // A Resume after a lost answer (a timeout, a dropped connection) sends the same key, so it gets the deploy the
    // first try may have started instead of a second one.
    const key = deployKeys.get(bound.id) ?? crypto.randomUUID()
    deployKeys.set(bound.id, key)
    const outcome = await triggerRelease(`/resources/${bound.id}/deploy`, { idempotency_key: key })
    deployKeys.delete(bound.id)
    onStep("deploy", "done")
    setPending(bound.id, null)
    await refresh(bound)
    return { outcome }
  } catch (caught) {
    const refusal = controlRefusal(caught)
    const answered = caught instanceof ApiError && caught.status < 500
    if (answered) deployKeys.delete(bound.id)
    onStep("deploy", "failed")
    setPending(bound.id, { environmentId: bound.environmentId, variables: null, failed: "deploy" })
    await refresh(bound)
    if (refusal) return { outcome: { kind: "refused", refusal } }
    return { failed: "deploy", error: errorMessage(caught) }
  }
}

export function useCreateFlow() {
  const [state, setState] = useState<FlowState>(idle)
  const plan = useRef<FlowPlan | null>(null)
  const running = useRef(false)

  const mark = useCallback((key: StepKey, value: StepState) => {
    setState((current) => ({ ...current, steps: current.steps.map((step) => (step.key === key ? { ...step, state: value } : step)) }))
  }, [])

  const finish = useCallback((bound: Bound, result: Awaited<ReturnType<typeof continueSteps>>) => {
    if ("outcome" in result) {
      setState((current) => ({ ...current, phase: result.outcome.kind === "refused" ? "failed" : "done", failed: result.outcome.kind === "refused" ? "deploy" : null, error: null, outcome: result.outcome, bound }))
      return result.outcome
    }
    setState((current) => ({ ...current, phase: "failed", failed: result.failed, error: result.error, bound }))
    return null
  }, [])

  const start = useCallback(
    async (next: FlowPlan): Promise<{ bound: Bound; outcome: Outcome } | null> => {
      if (running.current) return null
      running.current = true
      plan.current = next
      setState({ ...idle, phase: "running", steps: stepLabels(next.name, next.variables, next.deploy) })
      try {
        mark("create", "running")
        let created: { id: string; slug: string; name: string }
        try {
          created = await next.create()
        } catch (caught) {
          const fieldErrors = pathErrors(caught)
          setState((current) => ({
            ...current,
            phase: "failed",
            failed: "create",
            error: Object.keys(fieldErrors).length ? "Some fields need a look." : errorMessage(caught),
            fieldErrors,
            steps: current.steps.map((step) => (step.key === "create" ? { ...step, state: "failed" } : step)),
          }))
          return null
        }
        mark("create", "done")
        const bound: Bound = { id: created.id, slug: created.slug, name: created.name, orgId: next.orgId, environmentId: next.environmentId, environmentName: next.environmentName }
        setState((current) => ({ ...current, bound }))
        // Its tile appears now, whatever happens to the later steps.
        void invalidate(`/environments/${bound.environmentId}/resources`)
        const result = await continueSteps(bound, "variables", next.variables ?? null, next.deploy, mark)
        const outcome = finish(bound, result)
        return outcome ? { bound, outcome } : null
      } finally {
        running.current = false
      }
    },
    [mark, finish],
  )

  const resume = useCallback(async (): Promise<{ bound: Bound; outcome: Outcome } | null> => {
    const bound = state.bound
    const current = plan.current
    if (!bound || !current || !state.failed || state.failed === "create" || running.current) return null
    running.current = true
    setState((value) => ({ ...value, phase: "running", error: null, outcome: null }))
    try {
      const result = await continueSteps(bound, state.failed, current.variables ?? null, current.deploy, mark)
      const outcome = finish(bound, result)
      return outcome ? { bound, outcome } : null
    } finally {
      running.current = false
    }
  }, [state.bound, state.failed, mark, finish])

  const reset = useCallback(() => {
    if (running.current) return
    plan.current = null
    setState(idle)
  }, [])

  return { state, start, resume, reset }
}
