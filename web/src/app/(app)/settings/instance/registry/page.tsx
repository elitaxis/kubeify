import type { Metadata } from "next"
import { InstanceRegistryScreen } from "@/features/operations/settings-screens"

export const metadata: Metadata = { title: "Registry" }

export default function Page() {
  return <InstanceRegistryScreen />
}
