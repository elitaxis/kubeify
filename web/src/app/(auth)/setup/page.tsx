import type { Metadata } from "next"
import { SetupScreen } from "@/features/auth/setup-screen"

export const metadata: Metadata = { title: "Set up Kubeify" }

export default function Page() {
  return <SetupScreen />
}
