"use client"

import type { Environment, Project, Resource } from "@/lib/api/types"
import type { AwayResult, Bound, Outcome, useCreateFlow } from "./flow"
import type { GhostDraft, MoreOptions } from "./parts"

// What every step of the add panel gets from it.
export interface StepContext {
  project: Project
  environment: Environment
  environments: readonly Environment[]
  resources: readonly Resource[]
  can: { create: boolean; deploy: boolean; envWrite: boolean; providerManage: boolean }
  // Permissions are still loading: `can` reads false until they're in.
  permsLoading: boolean
  phone: boolean
  flow: ReturnType<typeof useCreateFlow>
  switchEnvironment: (slug: string) => void
  setGhost: (draft: GhostDraft | null) => void
  // Opens the created resource in the panel (its Deployments tab with the deploy, or Overview).
  finish: (bound: Bound, outcome: Outcome, options?: { tab?: string; hash?: string }) => void
  finishAway: (bound: Bound, result: AwayResult) => void
  // The full form with what's been entered so far: short values in its URL, `stash` (a pasted compose file) in
  // session storage on the click, `note` for what won't carry over.
  more: (prefill: Record<string, string | null | undefined>, options?: { stash?: Record<string, string | null | undefined>; note?: string | null }) => MoreOptions
  // Goes to another step of the add panel (replacing the history entry).
  goto: (step: "list" | "github" | "git" | "image" | "compose" | "database" | "volume", extra?: { repo?: string; engine?: string }) => void
}

// "Creates docs in staging and starts deploy #1." and its variants, by what the person may do here.
export function deploySummary(name: string, ctx: Pick<StepContext, "environment" | "can">, what = "starts deploy #1"): { label: string; summary: string } {
  const env = ctx.environment.name
  if (!ctx.can.deploy) return { label: `Create ${name || "it"}`, summary: `Creates ${name || "it"} in ${env}. Deploying here needs deploy:create; someone who has it starts the first deploy.` }
  if (ctx.environment.protected) return { label: "Request deploy", summary: `Creates ${name || "it"} in ${env} and asks for approval; ${env} is protected.` }
  return { label: "Deploy", summary: `Creates ${name || "it"} in ${env} and ${what}.` }
}
