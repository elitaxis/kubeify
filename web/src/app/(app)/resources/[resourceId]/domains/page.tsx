import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Domains" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/domains">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="domains" />
}
