import { useEffect, useState } from "react"
import type { Tone } from "@/components/ui/status"
import { apiFetch } from "@/lib/api"
import type { Environment, ItemList, Resource } from "@/lib/api/types"
import { plural } from "@/lib/format"
import { linkTo, type AppLink } from "@/lib/links"

export function newResourceLink(projectId: string, environment: Environment, kind?: string): AppLink {
  return linkTo({ to: "/projects/$projectId/new", params: { projectId }, search: { environment: environment.slug, kind } })
}

export function environmentLink(projectId: string, environment: Environment): AppLink {
  return linkTo({ to: "/projects/$projectId", params: { projectId }, search: { environment: environment.slug } })
}

// An environment's state in one sentence, as the environment switcher and canvas header show it.
export interface EnvironmentSummary {
  tone: Tone
  status: string
  detail?: string
}

// One summary per environment: the worst state among its resources leads.
export function summarize(resources: readonly Resource[] | undefined): EnvironmentSummary {
  if (!resources) return { tone: "idle", status: "Loading…" }
  const live = resources.filter((item) => item.kind !== "volume")
  if (live.length === 0) return { tone: "idle", status: resources.length ? "Storage only" : "No resources", detail: resources.length ? plural(resources.length, "resource") : undefined }
  const states = live.map((item) => item.status?.state)
  const count = (state: string) => states.filter((value) => value === state).length
  const detail = plural(resources.length, "resource")
  if (count("failed")) return { tone: "danger", status: `${count("failed")} failing`, detail }
  if (count("degraded")) return { tone: "warning", status: `${count("degraded")} partly working`, detail }
  if (count("running") === live.length) return { tone: "success", status: "All running", detail }
  const notDeployed = live.filter((item) => !item.current_deployment_id).length
  if (notDeployed === live.length) return { tone: "idle", status: "Not deployed yet", detail }
  return { tone: "idle", status: `${count("running")} of ${live.length} running`, detail }
}

// Every environment's resource list, refreshed together for the environment switcher.
export function useAllResources(environments: readonly Environment[]) {
  const [byEnv, setByEnv] = useState<Record<string, Resource[]>>({})
  const ids = environments.map((env) => env.id).join(",")
  useEffect(() => {
    if (!ids) return
    let cancelled = false
    const load = async () => {
      const entries = await Promise.all(
        ids.split(",").map(async (id) => {
          try {
            return [id, (await apiFetch<ItemList<Resource>>(`/environments/${id}/resources`)).items] as const
          } catch {
            return [id, undefined] as const
          }
        }),
      )
      if (!cancelled) setByEnv(Object.fromEntries(entries.filter((entry): entry is readonly [string, Resource[]] => entry[1] !== undefined)))
    }
    const first = window.setTimeout(load, 0)
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void load()
    }, 30_000)
    return () => {
      cancelled = true
      window.clearTimeout(first)
      window.clearInterval(timer)
    }
  }, [ids])
  return byEnv
}
