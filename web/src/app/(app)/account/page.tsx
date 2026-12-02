import type { Metadata } from "next"
import { ProfileScreen } from "@/features/account/profile-screen"

export const metadata: Metadata = { title: "Account" }

export default function Page() {
  return <ProfileScreen />
}
