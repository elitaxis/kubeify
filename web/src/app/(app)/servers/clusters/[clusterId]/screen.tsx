"use client"

import { ClusterScreen } from "@/features/clusters/cluster-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { clusterId } = useRouteParams("/servers/clusters/[clusterId]")
  return <ClusterScreen key={clusterId} clusterId={clusterId} />
}
