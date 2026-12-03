import type { Metadata } from "next"
import { GithubAppsScreen } from "@/features/github/github-settings"

export const metadata: Metadata = { title: "GitHub" }

export default function Page() {
  return <GithubAppsScreen />
}
