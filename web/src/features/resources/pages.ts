import { linkTo, type AppLink } from "@/lib/links"

// A resource's pages, by the name of their tab. Any other name is its overview.
const TAB_PAGES = {
  deployments: "/resources/$resourceId/deployments",
  domains: "/resources/$resourceId/domains",
  logs: "/resources/$resourceId/logs",
  terminal: "/resources/$resourceId/terminal",
  environment: "/resources/$resourceId/environment",
  security: "/resources/$resourceId/security",
  settings: "/resources/$resourceId/settings",
} as const

export function resourceLink(id: string, tab?: string, hash?: string): AppLink {
  const to = tab && Object.hasOwn(TAB_PAGES, tab) ? TAB_PAGES[tab as keyof typeof TAB_PAGES] : "/resources/$resourceId"
  return linkTo({ to, params: { resourceId: id }, hash })
}

export function deploymentLink(resourceId: string, deploymentId: string): AppLink {
  return linkTo({ to: "/resources/$resourceId/deployments/$deploymentId", params: { resourceId, deploymentId } })
}
