import type { Metadata } from "next"
import { SignInMock } from "@/gallery/screens/auth"

export const metadata: Metadata = { title: "Sign in (mock)" }

export default function MockPage() {
  return <SignInMock />
}
