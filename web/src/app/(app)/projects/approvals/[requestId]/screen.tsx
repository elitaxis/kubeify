"use client"

import { RequestScreen } from "@/features/deploy-controls/requests"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { requestId } = useRouteParams("/projects/approvals/[requestId]")
  return <RequestScreen key={requestId} requestId={requestId} />
}
