import type { Metadata } from "next"
import { ProvidersScreen } from "@/features/instance/providers-screen"

export const metadata: Metadata = { title: "Sign-in providers" }

export default function Page() {
  return <ProvidersScreen />
}
