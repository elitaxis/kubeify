import type { Metadata } from "next"
import { ProjectNotificationsScreen } from "@/features/notifications/project-screen"

export const metadata: Metadata = { title: "Notifications" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/notifications">) {
  const { projectId } = await params
  return <ProjectNotificationsScreen projectId={projectId} />
}
