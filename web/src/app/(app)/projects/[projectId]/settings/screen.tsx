"use client"

import { ProjectSettingsScreen } from "@/features/projects/project-settings-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { projectId } = useRouteParams("/projects/[projectId]/settings")
  return <ProjectSettingsScreen key={projectId} projectId={projectId} />
}
