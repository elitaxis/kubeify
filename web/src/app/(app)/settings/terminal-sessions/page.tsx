import type { Metadata } from "next"
import { TerminalSessionsScreen } from "@/features/operations/settings-screens"

export const metadata: Metadata = { title: "Terminal sessions" }

export default function Page() {
  return <TerminalSessionsScreen />
}
