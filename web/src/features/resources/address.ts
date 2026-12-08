"use client"

import { useState } from "react"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Domain, Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"

export { exposure, exposureLabel, publicDomain, type Exposure } from "./exposure"

// Where a resource answers. Every app is private by default (decision n56): only the other resources of its
// environment reach it, by its slug and port, until someone generates a domain or adds their own.

// Apps and services are the kinds that get domains; databases have their own public switch.
export function routed(resource: Pick<Resource, "kind">): boolean {
  return resource.kind === "app" || resource.kind === "service"
}

export function domainsKey(resourceId: string): string {
  return `/resources/${resourceId}/domains`
}

// The address other resources of the environment use: the slug (its name on the environment's network, and its
// Kubernetes Service) and the first port. Null without a port (nothing listens) or for a compose stack, whose
// services each have their own name.
export function privateAddress(resource: Pick<Resource, "kind" | "slug" | "spec">): string | null {
  if (!routed(resource) || resource.spec.source?.type === "compose") return null
  const ports = resource.spec.ports ?? []
  const port = ports.find((item) => (item.protocol ?? "tcp") === "tcp") ?? ports[0]
  return port ? `${resource.slug}:${port.container_port}` : null
}

// One click to publish under a generated name (`POST /resources/{id}/domains/generate`).
export function useGenerateDomain(resource: Pick<Resource, "id" | "org_id">): { generate: () => Promise<void>; generating: boolean } {
  const [generating, setGenerating] = useState(false)
  const generate = async () => {
    setGenerating(true)
    try {
      const domain = await api.post<Domain>(`/resources/${resource.id}/domains/generate`)
      notify.success(`Published at ${domain.hostname}`, { description: "The edge router picks it up within seconds." })
      await invalidate(domainsKey(resource.id), `/orgs/${resource.org_id}/certificates/status`)
    } catch (caught) {
      notify.error("Couldn’t generate a domain", { description: errorMessage(caught) })
    } finally {
      setGenerating(false)
    }
  }
  return { generate, generating }
}
