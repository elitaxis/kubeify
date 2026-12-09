"use client"

import { ProjectPolicyScreen } from "@/features/deploy-controls/runtime-policy"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { projectId } = useRouteParams("/projects/[projectId]/policy")
  return <ProjectPolicyScreen key={projectId} projectId={projectId} />
}
