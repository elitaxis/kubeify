"use client"

import { useCallback, type ReactNode } from "react"
import { actorLabel } from "@/features/github/origin"
import type { ItemList, Membership } from "@/lib/api/types"
import { useApi } from "@/lib/data"

interface Started {
  requested_by?: string | null
  requested_label: string
}

// Who started a deploy, by the person's name where the org's member list has it (the email stays in a
// tooltip). The list holds who the caller may see, always including themselves; anyone else keeps the label
// the API recorded (an email, or a GitHub login).
export function useActorName(orgId: string | undefined): (item: Started) => ReactNode {
  const members = useApi<ItemList<Membership>>(orgId ? `/orgs/${orgId}/members` : null)
  const items = members.data?.items
  return useCallback(
    (item: Started) => {
      const user = item.requested_by ? items?.find((member) => member.user.id === item.requested_by)?.user : undefined
      if (user?.display_name) return <span title={user.email}>{user.display_name}</span>
      return actorLabel(item.requested_label)
    },
    [items],
  )
}
