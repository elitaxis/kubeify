import type { Metadata } from "next"
import { ResourcePage } from "@/features/resources/tab-pages"

export const metadata: Metadata = { title: "Settings" }

export default async function Page({ params }: PageProps<"/resources/[resourceId]/settings">) {
  const { resourceId } = await params
  return <ResourcePage resourceId={resourceId} tab="settings" />
}
