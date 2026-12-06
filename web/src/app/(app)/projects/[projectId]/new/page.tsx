import type { Metadata } from "next"
import { Suspense } from "react"
import { NewResourceScreen } from "@/features/resources/new-resource-screen"

export const metadata: Metadata = { title: "New resource" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/new">) {
  const { projectId } = await params
  return (
    <Suspense>
      <NewResourceScreen projectId={projectId} />
    </Suspense>
  )
}
