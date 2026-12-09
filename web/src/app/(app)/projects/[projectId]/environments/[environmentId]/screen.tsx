"use client"

import { EnvironmentSettingsScreen } from "@/features/deploy-controls/environment-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { projectId, environmentId } = useRouteParams("/projects/[projectId]/environments/[environmentId]")
  return <EnvironmentSettingsScreen key={`${projectId}/${environmentId}`} projectId={projectId} environmentId={environmentId} />
}
