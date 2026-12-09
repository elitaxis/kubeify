"use client"

import { DeploymentPage } from "@/features/resources/tab-pages"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { resourceId, deploymentId } = useRouteParams("/resources/[resourceId]/deployments/[deploymentId]")
  return <DeploymentPage key={`${resourceId}/${deploymentId}`} resourceId={resourceId} deploymentId={deploymentId} />
}
