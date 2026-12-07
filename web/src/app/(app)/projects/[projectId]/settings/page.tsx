import type { Metadata } from "next"
import { ProjectSettingsScreen } from "@/features/projects/project-settings-screen"

export const metadata: Metadata = { title: "Project settings" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/settings">) {
  const { projectId } = await params
  return <ProjectSettingsScreen projectId={projectId} />
}
