import type { Metadata } from "next"
import { ProjectPolicyScreen } from "@/features/deploy-controls/runtime-policy"

export const metadata: Metadata = { title: "Runtime policy and quota" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/policy">) {
  const { projectId } = await params
  return <ProjectPolicyScreen projectId={projectId} />
}
