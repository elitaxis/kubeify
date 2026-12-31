import { useMemo } from "react"
import { inFlight, kindLabel, resourceStatus, shortCommit } from "@/features/resources/model"
import { useApiMany } from "@/lib/data"
import type { DeploymentRequest, DeploymentState, DomainList, Resource } from "@/lib/api/types"
import { formatRelative } from "@/lib/format"
import { edgesFromReferences, shortImage, STAGES, type CanvasNode, type Edge } from "./model"
import { stageFromState } from "./tile"
import { composeServiceNames } from "@/features/create/model"
import { domainsKey, exposure, exposureLabel, needsDomainsForExposure, routed } from "@/features/resources/address"

// A stack's services, when they're known: from its pasted file. A repository's file is only read at deploy, so
// its tile lists none. Parsed once per file.
const servicesOf = new Map<string, string[] | undefined>()
export function stackServices(resource: Resource): string[] | undefined {
  const source = resource.spec.source
  if (source?.type !== "compose" || !source.inline) return undefined
  if (!servicesOf.has(source.inline)) {
    if (servicesOf.size > 50) servicesOf.clear()
    const names = composeServiceNames(source.inline)
    servicesOf.set(source.inline, names.length ? names : undefined)
  }
  return servicesOf.get(source.inline)
}

interface VariableRefs {
  items: { references: string[] }[]
}

// Edges come from variable references: each resource's own variables (`/resources/{id}/variables`, the same
// cache entries the Environment tab reads and invalidates), four requests at a time, each fetched once until
// something changes it. References inside secret values aren't reported by the API, so a secret DATABASE_URL
// draws no edge; people without env:read see no edges for that resource. `enabled` false (the phone list,
// which draws no edges) fetches nothing.
export function useReferenceEdges(resources: readonly Resource[], enabled = true): { edges: Edge[] } {
  const keys = useMemo(() => (enabled ? resources.filter((item) => item.kind !== "volume").map((item) => `/resources/${item.id}/variables`) : []), [resources, enabled])
  const snapshots = useApiMany<VariableRefs>(keys)
  const byId: Record<string, string[]> = {}
  for (const resource of resources) {
    const items = snapshots.get(`/resources/${resource.id}/variables`)?.data?.items
    if (items) byId[resource.id] = items.flatMap((variable) => variable.references)
  }
  const signature = JSON.stringify(byId)
  // eslint-disable-next-line react-hooks/exhaustive-deps -- `signature` stands for `byId`
  const edges = useMemo(() => edgesFromReferences(resources, byId), [resources, signature])
  return { edges }
}

// Each app's and service's public address for its tile: the resource's resolved exposure (decision n56). Only a
// resource without one (from a control plane older than this page) needs its `/resources/{id}/domains` (the cache
// entry the panel's header and Domains tab read and invalidate), four requests at a time. `enabled` false (the
// phone list) fetches nothing.
export function useTileAddresses(resources: readonly Resource[], enabled = true): Readonly<Record<string, CanvasNode["address"]>> {
  const keys = useMemo(
    () => (enabled ? resources.filter((item) => routed(item) && item.server_id && needsDomainsForExposure(item)).map((item) => domainsKey(item.id)) : []),
    [resources, enabled],
  )
  const snapshots = useApiMany<DomainList>(keys)
  const out: Record<string, CanvasNode["address"]> = {}
  if (!enabled) return out
  for (const resource of resources) {
    if (!routed(resource)) continue
    const list = needsDomainsForExposure(resource) && resource.server_id ? snapshots.get(domainsKey(resource.id))?.data : { domains: [] }
    if (!list) continue
    const reach = exposure(resource, list)
    out[resource.id] =
      "domain" in reach
        ? {
            host: `${reach.domain.hostname}${reach.domain.path_prefix === "/" ? "" : reach.domain.path_prefix}`,
            ...(reach.kind === "tailscale-domain" ? { kind: "tailscale" as const, mayBePublic: reach.domain.may_be_public ?? false } : { kind: "public" as const }),
          }
        : { kind: reach.kind === "private" ? "private" : "exposed", label: exposureLabel(reach) }
  }
  return out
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
  if (source.type === "image") return shortImage(source.image)
  if (source.type === "git") return `${source.url.replace(/^https?:\/\//, "").replace(/\.git$/, "")}@${source.ref ?? "main"}`
  const repo = source.repository
  if (repo.type === "github") return `${repo.repository}@${repo.ref ?? "main"}`
  return `${repo.url.replace(/^https?:\/\//, "").replace(/\.git$/, "")}@${repo.ref ?? "main"}`
}

export function shortAge(iso: string, now = Date.now()): string {
  const minutes = Math.max(0, Math.round((now - Date.parse(iso)) / 60_000))
  if (minutes < 1) return "now"
  if (minutes < 60) return `${minutes} min`
  const hours = Math.round(minutes / 60)
  return hours < 24 ? `${hours} h` : `${Math.round(hours / 24)} d`
}

// When the deploy started running. The list's release summary only carries `created_at` today; the events
// stream's snapshot (which the tile switches to as soon as it answers) has `started_at`.
function startedAt(latest: { created_at?: string | null; started_at?: string | null }): number {
  return Date.parse(latest.started_at ?? latest.created_at ?? new Date(0).toISOString())
}

export function toNode(
  resource: Resource,
  request: DeploymentRequest | undefined,
  now: number,
  address?: CanvasNode["address"],
  vulnerabilities?: CanvasNode["vulnerabilities"],
): CanvasNode {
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
    address,
    tone: status.tone,
    status: status.label,
    services: stackServices(resource),
    pending: request ? { age: shortAge(request.created_at, now || Date.now()) } : undefined,
    vulnerabilities: vulnerabilities && vulnerabilities.critical + vulnerabilities.high > 0 ? vulnerabilities : undefined,
    deploymentId: flying?.deployment_id,
    progress: flying
      ? { number: flying.number, stage, done: STAGES.map((_, index) => index < stage), startedAt: startedAt(flying) }
      : undefined,
  }
}
