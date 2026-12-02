import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Logs" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/logs">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="logs" />
}
