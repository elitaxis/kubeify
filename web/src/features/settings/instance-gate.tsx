"use client"

import type { ReactNode } from "react"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { useWorkspace } from "@/lib/workspace"

// Instance settings are for instance admins; others see why instead of a broken page.
export function RequireInstanceAdmin({ children }: { children: ReactNode }) {
  const { instanceAdmin } = useWorkspace()
  if (!instanceAdmin) return <Notice title="Only instance admins can see this.">Instance settings apply to every org on this Kubeify.</Notice>
  return children
}

// Gates on an instance permission the API grants this person (from /me/permissions), so the page
// matches what the API allows rather than the session's admin flag.
export function RequireInstancePermission({ permission, title, reason, children }: { permission: string; title: string; reason: string; children: ReactNode }) {
  const { permissions } = useWorkspace()
  if (permissions.loading) return <SkeletonLines lines={4} label="Checking your access…" />
  if (!permissions.data?.instance_permissions.includes(permission)) return <Notice title={title}>{reason}</Notice>
  return children
}
