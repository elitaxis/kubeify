import type { Metadata } from "next"
import { NewResourceScreen } from "@/features/resources/new-resource-screen"

export const metadata: Metadata = { title: "New resource" }

export default async function Page({ params }: PageProps<"/projects/[projectId]/new">) {
  const { projectId } = await params
  return <NewResourceScreen projectId={projectId} />
}
