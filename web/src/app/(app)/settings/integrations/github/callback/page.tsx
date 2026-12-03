import type { Metadata } from "next"
import { GithubCallbackScreen } from "@/features/github/github-settings"

export const metadata: Metadata = { title: "Connect GitHub" }

export default function Page() {
  return <GithubCallbackScreen />
}
