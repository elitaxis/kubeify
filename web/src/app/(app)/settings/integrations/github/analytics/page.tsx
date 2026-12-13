import type { Metadata } from "next"
import { RunnerAnalyticsScreen } from "@/features/github/runner-analytics"

export const metadata: Metadata = { title: "CI analytics" }

export default function Page() {
  return <RunnerAnalyticsScreen />
}
