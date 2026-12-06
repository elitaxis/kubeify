"use client"

import type { Route } from "next"
import type { Environment, Project, Resource } from "@/lib/api/types"
import type { Bound, Outcome, useCreateFlow } from "./flow"
import type { GhostDraft } from "./parts"

// What every step of the add panel gets from it.
export interface StepContext {
  project: Project
  environment: Environment
  environments: readonly Environment[]
  resources: readonly Resource[]
  can: { create: boolean; deploy: boolean; envWrite: boolean; providerManage: boolean }
  phone: boolean
  flow: ReturnType<typeof useCreateFlow>
  switchEnvironment: (slug: string) => void
  setGhost: (draft: GhostDraft | null) => void
  // Opens the created resource in the panel (its Deployments tab with the deploy, or Overview).
  finish: (bound: Bound, outcome: Outcome, options?: { tab?: string; hash?: string }) => void
  // The full form with what's been entered so far.
  moreHref: (prefill: Record<string, string | null | undefined>) => Route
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
