"use client"

import { Plus } from "lucide-react"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { SearchInput, Segmented } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import { mockRoutes, projects, type SampleProject } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "@/features/shared/screens.module.css"

const columns: Column<SampleProject>[] = [
  { key: "name", header: "Name", cell: (row) => <StackedCell primary={<span translate="no">{row.name}</span>} secondary={row.repo} />, sortValue: (row) => row.name },
  { key: "environments", header: "Environments", cell: (row) => row.environments, muted: true, hideOnNarrow: true },
  { key: "resources", header: "Resources", cell: (row) => row.resources, align: "end", sortValue: (row) => row.resources, hideOnNarrow: true },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} /> },
  { key: "deploy", header: "Last deploy", cell: (row) => row.lastDeploy, align: "end", muted: true, sortValue: (row) => row.lastDeployMinutes, hideOnNarrow: true },
]

const attention = new Set(["warning", "danger"])

export function ProjectsMock() {
  const [query, setQuery] = useState("")
  const [scope, setScope] = useState<string | null>("all")
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return projects.filter(
      (project) => (scope !== "attention" || attention.has(project.tone)) && (!needle || `${project.name} ${project.repo}`.toLowerCase().includes(needle)),
    )
  }, [query, scope])
  return (
    <>
      <PageHeader
        title="Projects"
        topbarEnd={<SampleTag />}
        meta={
          <>
            <span>4 projects</span>
            <span>24 resources</span>
            <span>
              <Status tone="warning" label="1 needs attention" />
            </span>
          </>
        }
        actions={
          <Button variant="primary">
            <Plus aria-hidden="true" />
            New project
          </Button>
        }
      />
      <div>
        <div className={styles.toolbar}>
          <SearchInput className={styles.filter} aria-label="Filter projects" placeholder="Filter projects" value={query} onValueChange={(value: string) => setQuery(value)} name="filter" />
          <span className="hide-narrow">
            <Segmented
              aria-label="Show"
              value={scope}
              onValueChange={(value) => setScope(typeof value === "string" ? value : "all")}
              options={[
                { value: "all", label: "All" },
                { value: "attention", label: "Needs attention" },
              ]}
            />
          </span>
        </div>
        <DataTable label="Projects" columns={columns} rows={rows} rowKey={(row) => row.name} rowHref={() => mockRoutes.project} empty="No projects match this filter." />
      </div>
    </>
  )
}
