"use client"

import { X } from "lucide-react"
import { useLayoutEffect, type RefObject } from "react"
import { buttonClass } from "@/components/ui/button-class"
import { SkeletonLines } from "@/components/ui/skeleton"
import { PanelDeploymentsTab } from "@/features/resources/deployments-tab"
import { DomainsTab } from "@/features/resources/domains-tab"
import { EnvironmentTab } from "@/features/resources/environment-tab"
import { LogsTab } from "@/features/resources/logs-tab"
import { OverviewTab } from "@/features/resources/overview-tab"
import { ResourceFrame, useResourceData, type PanelChrome } from "@/features/resources/resource-screen"
import { SettingsTab } from "@/features/resources/settings-tab"
import { TerminalTab } from "@/features/resources/terminal-tab"
import { LoadError } from "@/features/shared/load-error"
import { applyPendingFocus, type PendingFocus } from "./focus"
import styles from "@/features/resources/resources.module.css"

// The open resource beside the canvas, with the same seven tabs and content as its own page.
export function ResourcePanel({
  pendingFocus,
  resourceId,
  tab,
  deploymentId,
  chrome,
  onSelectDeployment,
}: {
  pendingFocus: RefObject<PendingFocus>
  resourceId: string
  tab: string
  deploymentId: string | null
  chrome: PanelChrome
  onSelectDeployment: (id: string) => void
}) {
  const { detail, value } = useResourceData(resourceId)
  // Opening focuses the heading once the resource has loaded (the loading heading holds it meanwhile).
  useLayoutEffect(() => {
    applyPendingFocus(pendingFocus)
  })
  if (!value) {
    return (
      <div className={styles.panelHead}>
        <div className={styles.panelRow}>
          <h2 id={chrome.headingId} tabIndex={-1} className={styles.panelTitle} data-panel-heading="loading">
            {detail.error ? "Couldn’t load this resource" : "Loading…"}
          </h2>
          <div className={styles.panelWindow}>
            <button type="button" className={buttonClass({ variant: "ghost", iconOnly: true })} aria-label="Close panel" onClick={chrome.onClose}>
              <X aria-hidden="true" />
            </button>
          </div>
        </div>
        <div className={styles.panelLoading}>{detail.error ? <LoadError error={detail.error} onRetry={() => detail.reload()} what="this resource" /> : <SkeletonLines lines={6} label="Loading resource…" />}</div>
      </div>
    )
  }
  return (
    <ResourceFrame value={value} tab={tab} panel={chrome}>
      {(current) => (current === tab ? <PanelTab tab={tab} deploymentId={deploymentId} onSelectDeployment={onSelectDeployment} /> : null)}
    </ResourceFrame>
  )
}

function PanelTab({ tab, deploymentId, onSelectDeployment }: { tab: string; deploymentId: string | null; onSelectDeployment: (id: string) => void }) {
  switch (tab) {
    case "deployments":
      return <PanelDeploymentsTab selectedId={deploymentId} onSelect={onSelectDeployment} />
    case "logs":
      return <LogsTab />
    case "terminal":
      return <TerminalTab />
    case "environment":
      return <EnvironmentTab />
    case "domains":
      return <DomainsTab />
    case "settings":
      return <SettingsTab />
    default:
      return <OverviewTab />
  }
}
