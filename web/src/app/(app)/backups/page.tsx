import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Backups" }

export default function BackupsPage() {
  return (
    <>
      <PageHeader title="Backups" description="Scheduled, encrypted copies of your data and of Kubeify itself, each one test-restored." />
      <EmptyState
        id="backups-empty"
        title="No Backups Configured"
        seed={5.1}
        steps={[
          "Add a destination: S3-compatible storage, SFTP, or another Kubeify server.",
          "Choose what to back up: databases, volumes, or this Kubeify instance.",
          "Set a schedule and how many copies to keep.",
        ]}
        action={{
          label: "Add Destination",
          unavailableReason: "Backups arrive in a later release.",
        }}
      >
        <p>Backups are encrypted before they leave the server, and each one can be test-restored automatically.</p>
      </EmptyState>
    </>
  )
}
