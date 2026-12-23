"use client"

import type { ReactNode } from "react"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, type ResourceTab } from "@/components/ui/resource-tabs"
import { useWorkspace } from "@/lib/workspace"
import { backupRoutes } from "./model"

export type BackupsTab = "overview" | "destinations" | "kubeify"

export function backupsTabs(instanceAdmin: boolean): ResourceTab[] {
  return [
    { value: "overview", label: "Overview", href: backupRoutes.overview },
    { value: "destinations", label: "Destinations", href: backupRoutes.destinations },
    ...(instanceAdmin ? [{ value: "kubeify", label: "Kubeify", href: backupRoutes.kubeify }] : []),
  ]
}

// The sidebar's Backups section: one header, then Overview, Destinations and (Kubeify admins) Kubeify, which holds Kubeify’s own backups.
export function BackupsFrame({ tab, status, actions, children }: { tab: BackupsTab; status?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  const { instanceAdmin } = useWorkspace()
  return (
    <>
      <PageHeader title="Backups" status={status} actions={actions} />
      <ResourceTabs label="Backups" tabs={backupsTabs(instanceAdmin)} value={tab}>
        {(current) => (current === tab ? children : null)}
      </ResourceTabs>
    </>
  )
}
