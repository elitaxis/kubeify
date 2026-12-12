"use client"

import type { ReactNode } from "react"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { ApiError } from "@/lib/api"
import { isReason } from "@/lib/api/messages"
import { groupLine, leavesCustomerDomains, leftAtCloudflare, type LeftGroup } from "./left-at-cloudflare"

// What a refused disconnect or org deletion would leave at Cloudflare, and whether billed customer domains whose
// removal can no longer succeed are among it.
export interface LeftBehind {
  groups: LeftGroup[]
  billed: boolean
}

// The refusal's structured list (`left_at_cloudflare`), never its detail text.
export function leftBehindFrom(caught: unknown, stuckReason: string): LeftBehind {
  const groups = caught instanceof ApiError ? leftAtCloudflare(caught.problem.left_at_cloudflare) : []
  return { groups, billed: isReason(caught, stuckReason) || leavesCustomerDomains(groups) }
}

// The second step after a refusal: "… anyway" leaves everything listed at Cloudflare as it is. Rendered while
// `left` is set; its own state, so closing the first dialog never closes this one.
export function LeaveAtCloudflareConfirm({
  left,
  title,
  description,
  resourceName,
  resourceKind,
  actionLabel,
  onClose,
  onConfirm,
}: {
  left: LeftBehind
  title: ReactNode
  description: string
  resourceName: string
  resourceKind: string
  actionLabel: string
  onClose: () => void
  onConfirm: () => Promise<void>
}) {
  return (
    <DestructiveConfirm
      trigger={false}
      open
      onOpenChange={(open) => !open && onClose()}
      title={title}
      resourceName={resourceName}
      resourceKind={resourceKind}
      actionLabel={actionLabel}
      description={description}
      consequences={[
        ...(left.groups.length ? left.groups.map((g) => groupLine(g)) : ["Kubeify’s DNS records, SSL rules or certificates stay at Cloudflare."]),
        "They stay there as they are (listed with their Cloudflare IDs in the audit log); remove them in Cloudflare’s dashboard when you no longer need them.",
        ...(left.billed ? ["Customer domains left there keep being billed by Cloudflare and keep sending their visitors to your servers until removed."] : []),
      ]}
      onConfirm={onConfirm}
    />
  )
}
