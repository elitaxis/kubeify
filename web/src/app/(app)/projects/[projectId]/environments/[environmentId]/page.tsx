import type { Metadata } from "next"
import { EnvironmentSettingsScreen } from "@/features/deploy-controls/environment-screen"

export const metadata: Metadata = { title: "Environment settings" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/environments/[environmentId]">) {
  const { projectId, environmentId } = await params
  return <EnvironmentSettingsScreen projectId={projectId} environmentId={environmentId} />
}
