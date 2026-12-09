"use client"

import { ServerScreen } from "@/features/servers/server-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { serverId } = useRouteParams("/servers/[serverId]/workloads")
  return <ServerScreen key={serverId} serverId={serverId} tab="workloads" />
}
