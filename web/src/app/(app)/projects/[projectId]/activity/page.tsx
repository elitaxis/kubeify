import type { Metadata } from "next"
import { Suspense } from "react"
import { ProjectActivityScreen } from "@/features/activity/project-activity"

export const metadata: Metadata = { title: "Activity" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/activity">) {
  const { projectId } = await params
  return (
    <Suspense>
      <ProjectActivityScreen projectId={projectId} />
    </Suspense>
  )
}
