import { useState } from "react"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Domain, Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { isTailscaleOnly } from "./exposure"
import { accessState } from "./tailscale"

export { exposure, exposureLabel, isTailscaleOnly, isWildcard, needsDomainsForExposure, servicesPhrase, shownDomain, type Exposure } from "./exposure"

// Where a resource answers. Every app is private by default (decision n56): only the other resources of its
// environment reach it, by its slug and port, until someone generates a domain or adds their own.

// Apps and services are the kinds that get domains; databases have their own public switch.
export function routed(resource: Pick<Resource, "kind">): boolean {
  return resource.kind === "app" || resource.kind === "service"
}

export function domainsKey(resourceId: string): string {
  return `/resources/${resourceId}/domains`
}

// After a domain of the resource is added, changed or removed: its list, the certificates' state, and the resource
// itself in its own key and its environment's list, which carry its resolved exposure (header, Overview, canvas).
export function refreshDomains(resource: Pick<Resource, "id" | "org_id" | "environment_id">): Promise<void> {
  const own = `/resources/${resource.id}`
  return invalidate(
    domainsKey(resource.id),
    `/orgs/${resource.org_id}/certificates/status`,
    (key) => key === own,
    `/environments/${resource.environment_id}/resources`,
  )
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

// One click to publish under a generated name (`POST /resources/{id}/domains/generate`). The toast can undo it:
// that removes the name like Remove on the Domains tab, so the app is private again and, if its environment
// publishes every app, stays out of that until someone generates a name for it again (a removed name stays removed,
// decision n55). An app the button could publish had no generated name, so that's the state it goes back to.
export function useGenerateDomain(resource: Pick<Resource, "id" | "org_id" | "environment_id">): { generate: () => Promise<void>; generating: boolean } {
  const [generating, setGenerating] = useState(false)
  const refresh = () => refreshDomains(resource)
  const undo = async (domain: Domain) => {
    try {
      await api.delete(`/domains/${domain.id}`)
      announce(`${domain.hostname} removed`)
    } catch (caught) {
      notify.error(`Couldn’t remove ${domain.hostname}`, { description: errorMessage(caught) })
    }
    await refresh()
  }
  const generate = async () => {
    setGenerating(true)
    try {
      const domain = await api.post<Domain>(`/resources/${resource.id}/domains/generate`)
      const tailnet = isTailscaleOnly(domain)
      const action = { label: "Undo", onAction: () => void undo(domain) }
      // A name nobody can open (or that may still be public) doesn't "work within seconds": what is wrong instead.
      if (tailnet && domain.access_problem) {
        const { label } = accessState(domain.access_problem)
        notify.warning(`Added ${domain.hostname}`, { description: `${label}. ${domain.access_problem.message.replaceAll("`", "")}`, action })
      } else {
        notify.success(tailnet ? `Added ${domain.hostname}` : `Published at ${domain.hostname}`, {
          description: tailnet ? "Only devices on your Tailscale network can open it, within seconds." : "It starts working within seconds.",
          action,
        })
      }
      await refresh()
    } catch (caught) {
      notify.error("Couldn’t generate a domain", { description: errorMessage(caught) })
    } finally {
      setGenerating(false)
    }
  }
  return { generate, generating }
}
