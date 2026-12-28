import { useLocation } from "@tanstack/react-router"
import { useEffect, useMemo } from "react"
import { sortAttention, type AttentionEntry } from "@/components/shell/attention"
import type { AttentionList } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { attentionKey, toEntries } from "./model"

// The org's attention list, shared by the sidebar, the sub-navigation and the Overview (one cached key). There
// is no org-wide event stream, so it polls once a minute while the page is visible, again when it becomes
// visible, whenever a change invalidates the org's keys, and on moving to another page when the last answer is
// older than a few seconds (so a dot goes soon after the thing is fixed).
export const ATTENTION_POLL_MS = 60_000
const REFRESH_ON_NAVIGATION_MS = 10_000

export function useAttention(): { entries: AttentionEntry[]; loading: boolean; error: unknown; updatedAt?: number } {
  const { org } = useWorkspace()
  const key = org ? attentionKey(org.id) : null
  const list = useApi<AttentionList>(key)
  usePolling(key, ATTENTION_POLL_MS)
  const pathname = useLocation({ select: (location) => location.pathname })
  const updatedAt = list.updatedAt
  useEffect(() => {
    if (key && updatedAt && Date.now() - updatedAt > REFRESH_ON_NAVIGATION_MS) void invalidate(key)
    // Only on navigation: `updatedAt` is read, not watched.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname, key])
  const entries = useMemo(() => sortAttention(toEntries(list.data?.items ?? [])), [list.data])
  return { entries, loading: list.loading && !list.data, error: list.error, updatedAt: list.updatedAt }
}
