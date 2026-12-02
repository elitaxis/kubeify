import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Resource" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="overview" />
}
