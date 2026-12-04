import type { Metadata } from "next"
import { Suspense } from "react"
import { DestinationsScreen } from "@/features/backups/destinations"

export const metadata: Metadata = { title: "Backup destinations" }

export default function Page() {
  return (
    <Suspense>
      <DestinationsScreen />
    </Suspense>
  )
}
