"use client"

import { DeploymentScreen, DeploymentsTab } from "./deployments-tab"
import { EnvironmentTab } from "./environment-tab"
import { LogsTab } from "./logs-tab"
import { OverviewTab } from "./overview-tab"
import { ResourceScreen, useResourceData, ResourceProvider, type ResourceTab } from "./resource-screen"
import { SettingsTab } from "./settings-tab"
import { TerminalTab } from "./terminal-tab"
import { PageHeader } from "@/components/ui/page-header"
import { SkeletonLines } from "@/components/ui/skeleton"
import { LoadError } from "@/features/shared/load-error"
import type { Route } from "next"
import type { ReactElement } from "react"
import styles from "./resources.module.css"

function DomainsTab() {
  return <p className={styles.later}>Domains and TLS arrive in Phase 5.</p>
}

const panels: Record<ResourceTab, () => ReactElement> = {
  overview: OverviewTab,
  deployments: DeploymentsTab,
  logs: LogsTab,
  terminal: TerminalTab,
  environment: EnvironmentTab,
  domains: DomainsTab,
  settings: SettingsTab,
}

export function ResourcePage({ resourceId, tab }: { resourceId: string; tab: ResourceTab }) {
  const Panel = panels[tab]
  return (
    <ResourceScreen resourceId={resourceId} tab={tab}>
      <Panel />
    </ResourceScreen>
  )
}

// A deployment's own page: the resource header is replaced by the deploy's, without the tabs.
export function DeploymentPage({ resourceId, deploymentId }: { resourceId: string; deploymentId: string }) {
  const { detail, value } = useResourceData(resourceId)
  if (!value) {
    return (
      <>
        <PageHeader title="Deploy" trail={[{ label: "Projects", href: "/projects" as Route }]} />
        {detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="this resource" /> : <SkeletonLines lines={6} label="Loading deployment…" />}
      </>
    )
  }
  return (
    <ResourceProvider value={value}>
      <DeploymentScreen deploymentId={deploymentId} />
    </ResourceProvider>
  )
}
