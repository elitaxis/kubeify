import type { Metadata } from "next"
import { ForgotPasswordScreen } from "@/features/auth/recovery-screens"

export const metadata: Metadata = { title: "Reset your password" }

export default function Page() {
  return <ForgotPasswordScreen />
}
