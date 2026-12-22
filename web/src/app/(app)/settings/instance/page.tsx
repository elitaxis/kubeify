import type { Metadata } from "next"
import { AccessScreen } from "@/features/instance/access-screen"

export const metadata: Metadata = { title: "Sign-in and sign-up" }

export default function Page() {
  return <AccessScreen />
}
