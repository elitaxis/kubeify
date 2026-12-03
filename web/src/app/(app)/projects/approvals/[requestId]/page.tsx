import type { Metadata } from "next"
import { RequestScreen } from "@/features/deploy-controls/requests"

export const metadata: Metadata = { title: "Deployment request" }

export default async function Page({ params }: PageProps<"/projects/approvals/[requestId]">) {
  const { requestId } = await params
  return <RequestScreen requestId={requestId} />
}
