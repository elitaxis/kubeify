import type { Metadata } from "next"
import { ProviderScreen } from "@/features/instance/providers-screen"

export const metadata: Metadata = { title: "Add provider" }

export default function Page() {
  return <ProviderScreen providerId={null} />
}
