import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Backups" }

export default function BackupsPage() {
  return (
    <>
      <PageHeader title="Backups" />
      <EmptyState
        id="backups-empty"
        title="No backups configured"
        action={{ label: "Add destination", unavailableReason: "Backups arrive in a later release." }}
      >
        Add S3-compatible storage, SFTP, or another Kubeify server to keep encrypted copies.
      </EmptyState>
    </>
  )
}
