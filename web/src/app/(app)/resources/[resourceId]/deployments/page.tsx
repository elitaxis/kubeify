import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Deployments" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/deployments">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="deployments" />
}
