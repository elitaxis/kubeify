import type { Metadata } from "next"
import { OperationsScreen } from "@/features/operations/settings-screens"

export const metadata: Metadata = { title: "Terminals and logs" }

export default function Page() {
  return <OperationsScreen />
}
