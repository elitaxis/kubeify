"use client"

import { ProjectNotificationsScreen } from "@/features/notifications/project-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { projectId } = useRouteParams("/projects/[projectId]/notifications")
  return <ProjectNotificationsScreen key={projectId} projectId={projectId} />
}
