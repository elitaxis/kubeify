import type { Metadata } from "next"
import { SignupScreen } from "@/features/auth/recovery-screens"

export const metadata: Metadata = { title: "Create your account" }

export default function Page() {
  return <SignupScreen />
}
