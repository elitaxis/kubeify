"use client"

import { ProjectActivityScreen } from "@/features/activity/project-activity"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { projectId } = useRouteParams("/projects/[projectId]/activity")
  return <ProjectActivityScreen key={projectId} projectId={projectId} />
}
