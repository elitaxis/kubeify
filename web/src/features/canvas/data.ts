"use client"

import { useEffect, useMemo, useState } from "react"
import { inFlight, kindLabel, resourceStatus, shortCommit } from "@/features/resources/model"
import { apiFetch } from "@/lib/api"
import type { DeploymentRequest, DeploymentState, Resource } from "@/lib/api/types"
import { formatRelative } from "@/lib/format"
import { edgesFromReferences, shortImage, STAGES, type CanvasNode, type Edge } from "./model"
import { stageFromState } from "./tile"

interface VariableRefs {
  items: { references: string[] }[]
}

// Edges come from variable references: each resource's own variables are read once per change of the
// environment's resources (N small requests). References inside secret values aren't reported by the API,
// so a secret DATABASE_URL draws no edge. People without env:read see no edges for that resource.
export function useReferenceEdges(resources: readonly Resource[]): { edges: Edge[]; ready: boolean } {
  const [refs, setRefs] = useState<{ key: string; byId: Record<string, string[]> } | null>(null)
  const ids = resources.filter((item) => item.kind !== "volume")
  const key = ids.map((item) => `${item.id}:${item.updated_at}`).join(",")
  useEffect(() => {
    if (!key) return
    let cancelled = false
    void Promise.all(
      ids.map(async (item) => {
        try {
          const list = await apiFetch<VariableRefs>(`/resources/${item.id}/variables`)
          return [item.id, list.items.flatMap((variable) => variable.references)] as const
        } catch {
          return [item.id, [] as string[]] as const
        }
      }),
    ).then((entries) => {
      if (!cancelled) setRefs({ key, byId: Object.fromEntries(entries) })
    })
    return () => {
      cancelled = true
    }
    // `ids` is derived from `key`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  const edges = useMemo(() => (refs ? edgesFromReferences(resources, refs.byId) : []), [refs, resources])
  return { edges, ready: !key || refs?.key === key }
}

// What's running, in one mono line: the image's tag, else the commit.
export function tileMeta(resource: Resource): string {
  const image = resource.release?.current?.image ?? (resource.spec.source?.type === "image" ? resource.spec.source.image : null)
  if (image) return shortImage(image)
  const commit = shortCommit(resource.release?.current?.commit)
  if (commit) return commit
  const source = resource.spec.source
  if (!source) return resource.kind === "volume" ? `${resource.spec.storage_mb ?? "—"} MB` : "No source"
  if (source.type === "compose") return "Compose stack"
  return source.type === "git" ? source.url.replace(/^https?:\/\//, "") : "Dockerfile"
}

export function shortAge(iso: string, now = Date.now()): string {
  const minutes = Math.max(0, Math.round((now - Date.parse(iso)) / 60_000))
  if (minutes < 1) return "now"
  if (minutes < 60) return `${minutes} min`
  const hours = Math.round(minutes / 60)
  return hours < 24 ? `${hours} h` : `${Math.round(hours / 24)} d`
}

export function toNode(resource: Resource, request: DeploymentRequest | undefined, now: number): CanvasNode {
  const status = resourceStatus(resource)
  const latest = resource.release?.latest
  const flying = latest && inFlight(latest.state as DeploymentState) ? latest : null
  const stage = flying ? stageFromState(flying.state) : 0
  return {
    id: resource.id,
    slug: resource.slug,
    name: resource.name,
    kind: resource.kind,
    kindLabel: kindLabel[resource.kind],
    meta: tileMeta(resource),
    ago: resource.release?.current?.deployed_at ? formatRelative(resource.release.current.deployed_at, now || undefined) : undefined,
    tone: status.tone,
    status: status.label,
    pending: request ? { age: shortAge(request.created_at, now || Date.now()) } : undefined,
    deploymentId: flying?.deployment_id,
    progress: flying
      ? { number: flying.number, stage, done: STAGES.map((_, index) => index < stage), startedAt: Date.parse(flying.created_at ?? new Date().toISOString()) }
      : undefined,
  }
}
