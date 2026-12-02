import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Environment" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/environment">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="environment" />
}
