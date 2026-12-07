"use client"

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react"
import { controlRefusal, triggerRelease, type Refusal } from "@/features/deploy-controls/model"
import { pathErrors, type FieldErrors } from "@/features/resources/spec-fields"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Deployment, DeploymentRequest } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { plural } from "@/lib/format"
import { dotenvNames } from "./model"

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

// Variables to import, as .env documents: secret ones and plain ones go in separate imports (a compose file may
// only use secrets in `environment`).
export interface Variables {
  docs: { text: string; secret: boolean }[]
  count: number
}

export function plainVariables(text: string): Variables | null {
  const count = dotenvNames(text).length
  return count ? { docs: [{ text, secret: false }], count } : null
}

// The lines of a pasted .env, split by which names are secrets.
export function splitVariables(text: string, secretNames: readonly string[]): Variables | null {
  const secret: string[] = []
  const plain: string[] = []
  for (const line of text.split("\n")) {
    const name = dotenvNames(line)[0]
    if (!name) continue
    ;(secretNames.includes(name) ? secret : plain).push(line)
  }
  const docs = [
    ...(secret.length ? [{ text: secret.join("\n"), secret: true }] : []),
    ...(plain.length ? [{ text: plain.join("\n"), secret: false }] : []),
  ]
  const count = dotenvNames(text).length
  return count ? { docs, count } : null
}

// The same variables, compared: what Resume holds back when the server refused them as they were.
export function variablesKey(variables: Variables | null | undefined): string {
  return variables ? variables.docs.map((doc) => `${doc.secret ? "s" : "p"}\u0001${doc.text}`).join("\u0000") : ""
}

function variableNames(variables: Variables): { names: string[]; secretNames: string[] } {
  const names: string[] = []
  const secretNames: string[] = []
  for (const doc of variables.docs) {
    for (const name of dotenvNames(doc.text)) {
      if (names.includes(name)) continue
      names.push(name)
      if (doc.secret) secretNames.push(name)
    }
  }
  return { names, secretNames }
}

// The server refused the content (a malformed .env, a reference cycle): sending it again won't help. A lost
// session, a rate limit, a timeout, a server error or a 409 (a variable of that name written at the same moment)
// may pass on the next try.
function refusedContent(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false
  return [400, 422].includes(error.status) || error.problem.code === "invalid_input"
}

function transientMessage(error: unknown, step: StepKey): string {
  const base = errorMessage(error)
  if (!(error instanceof ApiError)) return `The connection dropped. ${base}`
  if (error.status === 401) return "Your session expired: sign in again in another tab, then Resume."
  if (error.status === 408) return `The request timed out. ${base}`
  if (error.status === 429) return "Too many requests right now (rate limited): wait a moment, then Resume."
  if (error.status === 409 && step === "variables") return "A variable of the same name was being saved at the same moment. Resume tries again."
  if (error.status >= 500) return `The server had an error (${error.status}). ${base}`
  return base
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
  // The server refused the variables as sent: Resume waits until they're changed.
  refusedVariables: string | null
}

const idle: FlowState = { phase: "idle", bound: null, steps: [], failed: null, error: null, fieldErrors: {}, outcome: null, refusedVariables: null }

export function stepLabels(name: string, variables: Variables | null | undefined, deploy: boolean): StepView[] {
  return [
    { key: "create", label: `Create ${name}`, state: "waiting" },
    ...(variables && variables.count > 0 ? [{ key: "variables" as const, label: `Set ${plural(variables.count, "variable")}`, state: "waiting" as const }] : []),
    ...(deploy ? [{ key: "deploy" as const, label: "Start deploy #1", state: "waiting" as const }] : []),
  ]
}

// ---- What's left to do for a created resource ----
// A step after create failed: the panel offers Resume, and so does the resource's own panel after closing and
// reopening it. Variable values stay in memory only (they may be secrets); the step and the variable names are kept
// in this tab's session storage, so after a reload Resume can say which variables weren't set.
export interface Pending {
  environmentId: string
  failed: StepKey
  names: string[]
  // Which of those names were secrets (names only, never values).
  secretNames: string[]
  // The server refused the variables as sent: sending them again won't help.
  permanent: boolean
  // This session's pasted text; null after a reload.
  variables: Variables | null
}

const memory = new Map<string, Variables>()
const deployKeys = new Map<string, string>()
const listeners = new Set<() => void>()
let version = 0
const storageKey = (id: string) => `kubeify-create-pending:${id}`

function changed() {
  version += 1
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

function readStored(id: string): string | null {
  try {
    return sessionStorage.getItem(storageKey(id))
  } catch {
    return null
  }
}

export function usePendingSteps(resourceId: string): Pending | null {
  const raw = useSyncExternalStore(
    subscribe,
    () => `${version}\u0000${readStored(resourceId) ?? ""}`,
    () => "",
  )
  return useMemo(() => {
    const stored = raw.split("\u0000")[1]
    if (!stored) return null
    try {
      const value = JSON.parse(stored) as Omit<Pending, "variables">
      return { ...value, variables: memory.get(resourceId) ?? null }
    } catch {
      return null
    }
  }, [raw, resourceId])
}

function setPending(id: string, value: { environmentId: string; failed: StepKey; variables: Variables | null; permanent?: boolean } | null) {
  try {
    if (value) {
      const { names, secretNames } = value.variables ? variableNames(value.variables) : { names: [], secretNames: [] }
      sessionStorage.setItem(storageKey(id), JSON.stringify({ environmentId: value.environmentId, failed: value.failed, names, secretNames, permanent: Boolean(value.permanent) }))
    } else sessionStorage.removeItem(storageKey(id))
  } catch {
    // Without storage, Resume after a reload just offers deploy #1.
  }
  if (value?.variables) memory.set(id, value.variables)
  else memory.delete(id)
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
): Promise<{ outcome: Outcome } | { failed: StepKey; error: string; permanent: boolean }> {
  if (from !== "deploy" && variables && variables.count > 0) {
    onStep("variables", "running")
    try {
      for (const doc of variables.docs) await api.post(`/resources/${bound.id}/variables/import`, { dotenv: doc.text, overwrite: true, secret: doc.secret })
      onStep("variables", "done")
    } catch (caught) {
      onStep("variables", "failed")
      const permanent = refusedContent(caught)
      setPending(bound.id, { environmentId: bound.environmentId, variables, failed: "variables", permanent })
      // A refusal in the server's own words (which line); anything else says what happened.
      const error = permanent ? (caught instanceof ApiError && caught.problem.detail ? caught.problem.detail : errorMessage(caught)) : transientMessage(caught, "variables")
      return { failed: "variables", error, permanent }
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
    return { failed: "deploy", error: answered ? errorMessage(caught) : transientMessage(caught, "deploy"), permanent: false }
  }
}

// What happened to a flow whose panel was left while it ran: it ended (an outcome) or a step failed.
export type AwayResult = { outcome: Outcome } | { failed: StepKey; error: string }

// `onAway` hears how a flow ended when the panel that started it is gone by then (closed, or another resource
// opened): the view isn't changed for it.
export function useCreateFlow(onAway?: (bound: Bound, result: AwayResult) => void) {
  const [state, setState] = useState<FlowState>(idle)
  const plan = useRef<FlowPlan | null>(null)
  const running = useRef(false)
  const mounted = useRef(true)
  const away = useRef(onAway)
  useEffect(() => {
    away.current = onAway
  })
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const mark = useCallback((key: StepKey, value: StepState) => {
    setState((current) => ({ ...current, steps: current.steps.map((step) => (step.key === key ? { ...step, state: value } : step)) }))
  }, [])

  const finish = useCallback((bound: Bound, result: Awaited<ReturnType<typeof continueSteps>>) => {
    if (!mounted.current) away.current?.(bound, "outcome" in result ? result : { failed: result.failed, error: result.error })
    if ("outcome" in result) {
      setState((current) => ({ ...current, phase: result.outcome.kind === "refused" ? "failed" : "done", failed: result.outcome.kind === "refused" ? "deploy" : null, error: null, outcome: result.outcome, bound }))
      return result.outcome
    }
    setState((current) => ({
      ...current,
      phase: "failed",
      failed: result.failed,
      error: result.error,
      bound,
      refusedVariables: result.permanent && result.failed === "variables" ? variablesKey(plan.current?.variables) : null,
    }))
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
          // A 409 here is the name (its slug) already taken in the environment: say so at the name, to rename and
          // create again. Nothing was created, so there's nothing to resume.
          const taken = caught instanceof ApiError && caught.status === 409
          const fieldErrors = taken ? { name: `That name is taken in ${next.environmentName}. Choose another.` } : pathErrors(caught)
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

  // Continues from the failed step. `variables` replaces what was pasted (corrected after the server refused it).
  const resume = useCallback(async (options: { variables?: Variables | null } = {}): Promise<{ bound: Bound; outcome: Outcome } | null> => {
    const bound = state.bound
    const current = plan.current
    if (!bound || !current || !state.failed || state.failed === "create" || running.current) return null
    if (options.variables !== undefined) current.variables = options.variables
    const variables = current.variables ?? null
    if (state.failed === "variables" && state.refusedVariables !== null && variablesKey(variables) === state.refusedVariables) return null
    running.current = true
    setState((value) => ({ ...value, phase: "running", error: null, outcome: null, refusedVariables: null }))
    try {
      const result = await continueSteps(bound, state.failed, variables, current.deploy, mark)
      const outcome = finish(bound, result)
      return outcome ? { bound, outcome } : null
    } finally {
      running.current = false
    }
  }, [state.bound, state.failed, state.refusedVariables, mark, finish])

  const reset = useCallback(() => {
    if (running.current) return
    plan.current = null
    setState(idle)
  }, [])

  return { state, start, resume, reset }
}
