"use client"

import type { Route } from "next"
import { useMemo } from "react"
import { PageHeader } from "@/components/ui/page-header"
import { AuditLog } from "@/features/audit/audit-log"
import type { ItemList, Membership } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { SkeletonLines } from "@/components/ui/skeleton"
import { SettingsBody } from "./settings-body"
import { RequireInstanceAdmin } from "./instance-gate"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function OrgAuditScreen() {
  const { org } = useWorkspace()
  const members = useApi<ItemList<Membership>>(org ? `/orgs/${org.id}/members` : null)
  const actors = useMemo(() => {
    const seen = new Map<string, string>()
    for (const item of members.data?.items ?? []) seen.set(item.user.id, item.user.display_name || item.user.email)
    return [...seen.entries()].map(([id, label]) => ({ id, label })).sort((a, b) => a.label.localeCompare(b.label))
  }, [members.data])
  return (
    <>
      <PageHeader title="Audit log" trail={trail} />
      <SettingsBody>{org ? <AuditLog basePath={`/orgs/${org.id}/audit`} actors={actors} /> : <SkeletonLines lines={5} />}</SettingsBody>
    </>
  )
}

export function InstanceAuditScreen() {
  return (
    <>
      <PageHeader title="Instance audit log" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <AuditLog basePath="/instance/audit" />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
