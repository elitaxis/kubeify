"use client"

import type { Route } from "next"
import { useState } from "react"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { SettingsColumn } from "@/components/ui/settings-column"
import { SkeletonLines } from "@/components/ui/skeleton"
import { PreviewSettingsSection } from "@/features/github/previews"
import { EnvironmentDomains } from "@/features/resources/environment-domains"
import { LoadError } from "@/features/shared/load-error"
import { ApiError } from "@/lib/api"
import type { ProjectDetail } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useLocationParams } from "@/lib/location"
import { usePermissions } from "@/lib/workspace"
import { DeployControls } from "./environment-controls"

const tabs = [
  { value: "controls", label: "Deploy controls" },
  { value: "previews", label: "Previews" },
  { value: "domains", label: "Domains" },
]

export function EnvironmentSettingsScreen({ projectId, environmentId }: { projectId: string; environmentId: string }) {
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const environment = detail.data?.environments.find((env) => env.id === environmentId)
  const perms = usePermissions({ orgId: project?.org_id, projectId, environmentId })
  const { query, ready } = useLocationParams()
  const [chosen, setChosen] = useState<string | null>(null)
  const asked = query.get("tab")
  const tab = chosen ?? (asked === "previews" || asked === "domains" ? asked : "controls")
  const trail = [
    { label: "Projects", href: "/projects" as Route },
    ...(project ? [{ label: project.name, href: `/projects/${project.id}` as Route }] : []),
    ...(project && environment ? [{ label: environment.name, href: `/projects/${project.id}?environment=${encodeURIComponent(environment.slug)}` as Route, locked: environment.protected }] : []),
  ]

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title="Environment settings" trail={trail} />
        {missing ? <Notice title="This project doesn’t exist, or you don’t have access to it." /> : <LoadError error={detail.error} onRetry={() => detail.reload()} what="the environment" />}
      </>
    )
  }
  if (detail.data && !environment) {
    return (
      <>
        <PageHeader title="Environment settings" trail={trail} />
        <Notice title="This environment doesn’t exist, or it was deleted." />
      </>
    )
  }
  if (!environment || !ready || perms.loading) {
    return (
      <>
        <PageHeader title="Environment settings" trail={trail} />
        <SkeletonLines lines={8} label="Loading environment settings…" />
      </>
    )
  }

  return (
    <>
      <PageHeader title={`${environment.name} settings`} crumb="Settings" trail={trail} />
      <ResourceTabs
        label={`${environment.name} settings`}
        tabs={tabs}
        value={tab}
        onValueChange={(next) => {
          setChosen(next)
          const url = new URL(window.location.href)
          if (next === "previews" || next === "domains") url.searchParams.set("tab", next)
          else url.searchParams.delete("tab")
          window.history.replaceState(window.history.state, "", url)
        }}
      >
        {(value) =>
          value !== tab ? null : (
            <SettingsColumn>
              {value === "domains" ? (
                <EnvironmentDomains environment={environment} canEdit={perms.can("domain:manage")} />
              ) : value === "previews" ? (
                <PreviewSettingsSection environment={environment} canEdit={perms.can("settings:manage")} canReadSecrets={perms.can("env:read_secret")} />
              ) : (
                <DeployControls environment={environment} canEdit={perms.can("settings:manage")} />
              )}
            </SettingsColumn>
          )
        }
      </ResourceTabs>
    </>
  )
}
