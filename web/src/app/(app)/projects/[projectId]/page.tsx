import type { Metadata } from "next"
import { Suspense } from "react"
import { ProjectCanvasScreen } from "@/features/canvas/canvas-screen"

export const metadata: Metadata = { title: "Project" }

export default async function Page({ params }: PageProps<"/projects/[projectId]">) {
  const { projectId } = await params
  return (
    <Suspense>
      <ProjectCanvasScreen projectId={projectId} />
    </Suspense>
  )
}
