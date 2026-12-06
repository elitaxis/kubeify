"use client"

import type { Route } from "next"
import { createContext, use, type ReactNode } from "react"
import { deploymentHref, resourceHref } from "./model"

// Where a resource's tabs and deployments open. On their own pages these are the /resources routes;
// inside the project canvas the panel provides links that keep the canvas (and its environment) around.
export interface ResourceLinks {
  tab: (resourceId: string, tab?: string) => Route
  deployment: (resourceId: string, deploymentId: string) => Route
  // The resource's own page (the panel's way to everything it cuts short).
  fullPage: (resourceId: string, tab?: string) => Route
}

const pageLinks: ResourceLinks = {
  tab: (resourceId, tab) => resourceHref(resourceId, tab && tab !== "overview" ? tab : undefined),
  deployment: deploymentHref,
  fullPage: (resourceId, tab) => resourceHref(resourceId, tab && tab !== "overview" ? tab : undefined),
}

const LinksContext = createContext<ResourceLinks>(pageLinks)

export function ResourceLinksProvider({ links, children }: { links: ResourceLinks; children: ReactNode }) {
  return <LinksContext value={links}>{children}</LinksContext>
}

export function useResourceLinks(): ResourceLinks {
  return use(LinksContext)
}
