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

// "Creates docs in staging, then deploys it." and its variants, by what the person may do here.
export function deploySummary(name: string, ctx: Pick<StepContext, "environment" | "can">, what = "then deploys it"): { label: string; summary: string } {
  const env = ctx.environment.name
  const it = name || "it"
  if (!ctx.can.deploy) return { label: `Create ${it}`, summary: `Creates ${it} in ${env}. Someone who can deploy starts it.` }
  if (ctx.environment.protected) return { label: "Request deploy", summary: `Creates ${it} in ${env}. Its deploy waits for approval.` }
  return { label: "Deploy", summary: `Creates ${it} in ${env}, ${what}.` }
}
