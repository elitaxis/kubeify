import type { Metadata } from "next"
import { InviteScreen } from "@/features/auth/recovery-screens"

export const metadata: Metadata = { title: "Invite" }

export default function Page() {
  return <InviteScreen />
}
