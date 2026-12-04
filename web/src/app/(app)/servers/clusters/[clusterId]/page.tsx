import type { Metadata } from "next"
import { ClusterScreen } from "@/features/clusters/cluster-screen"

export const metadata: Metadata = { title: "Cluster" }

export default async function Page({ params }: PageProps<"/servers/clusters/[clusterId]">) {
  const { clusterId } = await params
  return <ClusterScreen clusterId={clusterId} />
}
