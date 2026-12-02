import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Servers" }

export default function ServersPage() {
  return (
    <>
      <PageHeader title="Servers" description="The machines that build and run your apps, with their health and pending updates." />
      <EmptyState
        id="servers-empty"
        title="No Servers Connected"
        seed={3.4}
        steps={[
          "Generate a single-use join command here.",
          "Run it on the new server. It installs the Kubeify agent and enrolls over an encrypted private network.",
          "The server appears here with its health and updates.",
        ]}
        action={{
          label: "Add Server",
          unavailableReason: "Server enrollment arrives in a later release.",
        }}
      >
        <p>Connect a server running Docker, or a Kubernetes cluster, and Kubeify manages it for you.</p>
      </EmptyState>
    </>
  )
}
