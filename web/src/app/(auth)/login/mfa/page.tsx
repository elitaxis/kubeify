import type { Metadata } from "next"
import { MfaScreen } from "@/features/auth/mfa-screen"

export const metadata: Metadata = { title: "Confirm it’s you" }

export default function Page() {
  return <MfaScreen />
}
