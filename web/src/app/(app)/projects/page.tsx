import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Projects" }

export default function ProjectsPage() {
  return (
    <>
      <PageHeader title="Projects" />
      <EmptyState
        id="projects-empty"
        title="No projects yet"
        action={{ label: "New project", unavailableReason: "Available once accounts and servers are set up." }}
      >
        A project holds the environments, apps and databases for one product.
      </EmptyState>
    </>
  )
}
