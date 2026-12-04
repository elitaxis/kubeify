import type { Metadata } from "next"
import { Suspense } from "react"
import { ResourceBackupsScreen } from "@/features/backups/resource-backups"

export const metadata: Metadata = { title: "Resource backups" }

export default async function Page({ params }: PageProps<"/backups/resources/[resourceId]">) {
  const { resourceId } = await params
  return (
    <Suspense>
      <ResourceBackupsScreen resourceId={resourceId} />
    </Suspense>
  )
}
