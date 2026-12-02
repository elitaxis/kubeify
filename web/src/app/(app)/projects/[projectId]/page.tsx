import type { Metadata } from "next"
import { ProjectScreen } from "@/features/projects/project-screen"

export const metadata: Metadata = { title: "Project" }

export default async function Page({ params }: PageProps<"/projects/[projectId]">) {
  const { projectId } = await params
  return <ProjectScreen projectId={projectId} />
}
