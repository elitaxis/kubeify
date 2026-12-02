"use client"

import type { ProjectDetail, ScopeView } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"

// "Organization", "Project larchwood" or "larchwood / production", resolved from cached project details.
export function ScopeLabel({ scope }: { scope: ScopeView }) {
  const { projects } = useWorkspace()
  const needsDetail = scope.type === "environment" && scope.project_id
  const detail = useApi<ProjectDetail>(needsDetail ? `/projects/${scope.project_id}` : null)
  if (scope.type === "org") return <>Organization</>
  const project = projects.find((item) => item.id === scope.project_id)?.name ?? detail.data?.project.name ?? "Project"
  if (scope.type === "project") return <span translate="no">{project}</span>
  const environment = detail.data?.environments.find((env) => env.id === scope.environment_id)?.name ?? "environment"
  return (
    <span translate="no">
      {project} / {environment}
    </span>
  )
}

export function scopeSortKey(scope: ScopeView): string {
  return `${scope.type === "org" ? 0 : scope.type === "project" ? 1 : 2}${scope.project_id ?? ""}${scope.environment_id ?? ""}`
}
