import type { Metadata } from "next"
import { DeploymentPage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Deploy" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/deployments/[deploymentId]">) {
  const { resourceId, deploymentId } = await params
  return <DeploymentPage resourceId={resourceId} deploymentId={deploymentId} />
}
