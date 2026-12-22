"use client"

import type { ReactNode } from "react"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { useWorkspace } from "@/lib/workspace"

// Kubeify-wide settings are for Kubeify admins; others see why instead of a broken page.
export function RequireInstanceAdmin({ children }: { children: ReactNode }) {
  const { instanceAdmin } = useWorkspace()
  if (!instanceAdmin) return <Notice title="Only Kubeify admins can see this.">These settings apply to every organization on this Kubeify.</Notice>
  return children
}

// Gates on a Kubeify-wide permission the API grants this person (from /me/permissions), so the page
// matches what the API allows rather than the session's admin flag.
export function RequireInstancePermission({ permission, title, reason, children }: { permission: string; title: string; reason: string; children: ReactNode }) {
  const { permissions } = useWorkspace()
  if (permissions.loading) return <SkeletonLines lines={4} label="Checking your access…" />
  if (!permissions.data?.instance_permissions.includes(permission)) return <Notice title={title}>{reason}</Notice>
  return children
}
