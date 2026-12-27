import type { Metadata } from "next"
import { Suspense } from "react"
import { ConsentScreen } from "@/features/auth/consent-screen"

export const metadata: Metadata = { title: "Connect an app" }

export default function Page() {
  return (
    <Suspense>
      <ConsentScreen />
    </Suspense>
  )
}
