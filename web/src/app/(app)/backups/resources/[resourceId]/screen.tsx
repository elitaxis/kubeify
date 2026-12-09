"use client"

import { ResourceBackupsScreen } from "@/features/backups/resource-backups"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { resourceId } = useRouteParams("/backups/resources/[resourceId]")
  return <ResourceBackupsScreen key={resourceId} resourceId={resourceId} />
}
