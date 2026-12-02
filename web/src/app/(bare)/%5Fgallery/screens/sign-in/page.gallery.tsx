import type { Metadata } from "next"
import { SignInMock } from "@/gallery/screens/auth"

export const metadata: Metadata = { title: "Sign In (Mock)" }

export default function MockPage() {
  return <SignInMock />
}
