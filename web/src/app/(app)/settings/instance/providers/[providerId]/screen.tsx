"use client"

import { ProviderScreen } from "@/features/instance/providers-screen"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { providerId } = useRouteParams("/settings/instance/providers/[providerId]")
  return <ProviderScreen key={providerId} providerId={providerId} />
}
