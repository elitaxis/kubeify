import type { Metadata } from "next"
import { Suspense } from "react"
import { ServersScreen } from "@/features/servers/servers-screen"

export const metadata: Metadata = { title: "Servers" }

export default function Page() {
  return (
    <Suspense>
      <ServersScreen />
    </Suspense>
  )
}
