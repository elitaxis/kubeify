"use client"

import { GithubAppScreen } from "@/features/github/github-settings"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { appId } = useRouteParams("/settings/integrations/github/[appId]")
  return <GithubAppScreen key={appId} appId={appId} />
}
