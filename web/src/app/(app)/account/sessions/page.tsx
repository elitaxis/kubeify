import type { Metadata } from "next"
import { SessionsScreen } from "@/features/account/sessions-tokens"

export const metadata: Metadata = { title: "Sessions" }

export default function Page() {
  return <SessionsScreen />
}
