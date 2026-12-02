import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Servers" }

export default function ServersPage() {
  return (
    <>
      <PageHeader title="Servers" />
      <EmptyState
        id="servers-empty"
        title="No servers connected"
        action={{ label: "Add server", unavailableReason: "Server enrollment arrives in a later release." }}
      >
        Connect a server running Docker, or a Kubernetes cluster.
      </EmptyState>
    </>
  )
}
