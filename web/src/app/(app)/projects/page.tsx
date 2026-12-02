import type { Metadata } from "next"
import { EmptyState } from "@/components/ui/empty-state"
import { PageHeader } from "@/components/ui/page-header"

export const metadata: Metadata = { title: "Projects" }

export default function ProjectsPage() {
  return (
    <>
      <PageHeader title="Projects" description="Everything you deploy lives in a project, split into environments like production and staging." />
      <EmptyState
        id="projects-empty"
        title="No Projects Yet"
        seed={1}
        steps={[
          "Create a project for one product or team.",
          "Add environments to it, like production and staging.",
          "Deploy apps, databases and scheduled jobs into each environment.",
        ]}
        action={{
          label: "Create Project",
          unavailableReason: "Available once accounts and servers are set up.",
        }}
      >
        <p>A project groups the environments, apps and databases that belong together, with its own members and one Activity feed.</p>
      </EmptyState>
    </>
  )
}
