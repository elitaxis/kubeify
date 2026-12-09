"use client"

import { RoleScreen } from "@/features/settings/roles-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { roleId } = useRouteParams("/settings/roles/[roleId]")
  return <RoleScreen key={roleId} roleId={roleId} />
}
