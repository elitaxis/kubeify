"use client"

import { ResourcePage } from "@/features/resources/tab-pages"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { resourceId } = useRouteParams("/resources/[resourceId]/deployments")
  return <ResourcePage key={resourceId} resourceId={resourceId} tab="deployments" />
}
